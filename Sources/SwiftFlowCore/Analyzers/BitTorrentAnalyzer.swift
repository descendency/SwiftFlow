import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// BitTorrent: peers over TCP, trackers over HTTP, and the distributed hash
// table over UDP.
// ─────────────────────────────────────────────────────────────────────

extension Data {
    fileprivate var hexText: String { map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined() }
}

/// Reports the handshake of two peers. The flow record tells what they then sent each other.
///
/// It is recognized on every port. Peers that encrypt their connection are not.
public struct BitTorrentConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = []
    /// The extended handshake is read up to this size.
    private static let maxKept = 16_384

    private struct Stream: Sendable {
        var queue = ByteQueue()
        var handshake: BitTorrentHandshake?
        /// Bytes to come of a message that is not read.
        var left = 0
        var pieceBytes = 0
        var isLost = false
    }

    private let id: TCPConnectionID
    private var client = Stream()
    private var server = Stream()
    private var start: Duration?
    private var hasReported = false
    private var later = ProtocolDetails()

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool { BitTorrentHandshake.looksLikeHandshake(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public var connectionDetails: ProtocolDetails {
        var all = later
        if client.pieceBytes > 0 { all.add("bittorrent.sentBytes", String(client.pieceBytes)) }
        if server.pieceBytes > 0 { all.add("bittorrent.receivedBytes", String(server.pieceBytes)) }
        return all
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            if start == nil { start = now }
            var stream = Stream()
            if side == .clientToServer { swap(&stream, &client) } else { swap(&stream, &server) }
            read(data, &stream)
            if side == .clientToServer { client = stream } else { server = stream }
            return client.handshake != nil && server.handshake != nil ? report(at: now) : []
        case .gap(let side, let count):
            if side == .clientToServer { Self.skip(count, &client) } else { Self.skip(count, &server) }
            return []
        case .closed: return report(at: now)
        }
    }

    private static func skip(_ count: Int, _ stream: inout Stream) {
        // Most bytes are in blocks of files, whose length is known.
        if stream.left >= count, stream.queue.isEmpty { stream.left -= count } else { stream = Stream(handshake: stream.handshake, pieceBytes: stream.pieceBytes, isLost: true) }
    }

    private mutating func read(_ data: Data, _ stream: inout Stream) {
        guard !stream.isLost else { return }
        let passed = min(stream.left, data.count)
        stream.left -= passed
        guard passed < data.count else { return }
        stream.queue.append(data.dropFirst(passed))
        if stream.handshake == nil {
            guard let handshake = BitTorrentHandshake.parse(stream.queue.unread) else {
                if stream.queue.count >= BitTorrentHandshake.size { stream = Stream(isLost: true) }
                return
            }
            stream.handshake = handshake
            stream.queue.removeFirst(BitTorrentHandshake.size)
        }
        while let message = BitTorrentMessage(stream.queue.unread) {
            guard message.length <= BitTorrentMessage.maximumLength else {
                stream.queue.removeAll()
                stream.isLost = true
                return
            }
            let size = 4 + message.length
            if message.type == 20, size <= Self.maxKept {
                guard stream.queue.count >= size else { return }
                readExtended(stream.queue.unread.dropFirst(5).prefix(message.length - 1))
            }
            if message.type == 7 { stream.pieceBytes += max(0, message.length - 9) }
            later.add("bittorrent.message", message.name)
            stream.left = max(0, size - stream.queue.count)
            stream.queue.removeFirst(size)
        }
    }

    /// The first message of an extension tells the version of the program and its other extensions.
    private mutating func readExtended(_ data: Data) {
        guard data.first == 0, let (value, _) = Bencode.parse(Data(data.dropFirst())) else { return }
        later.add("bittorrent.client", value["v"]?.text)
        if case .dictionary(let names)? = value["m"] { later.add("bittorrent.extension", names.keys.sorted()) }
    }

    private mutating func report(at now: Duration) -> [Transaction] {
        guard !hasReported, let start, let first = client.handshake ?? server.handshake else { return [] }
        hasReported = true
        let hash = first.infoHash.hexText
        var (buffers, details) = ([TransactionField.bitTorrentHash: Array(hash.utf8)], ProtocolDetails())
        if let client = client.handshake {
            buffers[.bitTorrentPeer] = Array(Self.text(client.peerID).utf8)
            if let name = client.client { buffers[.bitTorrentClient] = Array(name.utf8) }
            details.add("clientExtension", client.extensions)
        }
        guard let answer = server.handshake else {
            return [transaction("HANDSHAKE \(hash)", nil, .unanswered, start, nil, buffers, details)]
        }
        details.add("serverExtension", answer.extensions)
        details.add("server", answer.client)
        details.add("serverPeer", Self.text(answer.peerID))
        let isSame = client.handshake == nil || answer.infoHash == first.infoHash
        return [
            transaction(
                "HANDSHAKE \(hash)", isSame ? answer.client ?? "accepted" : "other torrent \(answer.infoHash.hexText)", isSame ? .ok : .error, start,
                now - min(start, now), buffers, details)
        ]
    }

    private func transaction(
        _ query: String, _ response: String?, _ status: Transaction.Status, _ start: Duration, _ latency: Duration?,
        _ buffers: [TransactionField: [UInt8]], _ details: ProtocolDetails
    ) -> Transaction {
        Transaction(
            type: "bittorrent", transport: .tcp, client: id.client, server: id.server, start: start, latency: latency, status: status,
            query: query, response: response, bytesOut: client.handshake == nil ? 0 : BitTorrentHandshake.size,
            bytesIn: server.handshake == nil ? 0 : BitTorrentHandshake.size, buffers: buffers, details: details)
    }

    /// The ID of a peer as text if it is text.
    fileprivate static func text(_ id: Data) -> String {
        id.allSatisfy { (0x21...0x7E).contains($0) } ? String(decoding: id, as: UTF8.self) : id.hexText
    }
}

// MARK: - Trackers

extension Transaction {
    /// What a client told a tracker with this HTTP request, or `nil` if it was for something else.
    /// The URL can have the key of a user, and is left out.
    func trackerTransaction(answer: CompletedHTTPMessage?) -> Transaction? {
        guard type == "http", let target = buffers[.httpUri], target.contains(0x3F),
            let request = BitTorrentAnnounce.parse(String(decoding: target, as: UTF8.self))
        else { return nil }
        let reply = answer.flatMap { $0.head.decodedBody(Data($0.body), maximumLength: 1 << 20) }.flatMap { BitTorrentTrackerReply($0) }
        // A page with the same query is not a tracker.
        if status == .ok, reply == nil { return nil }
        let hash = request.infoHashes[0].hexText
        let others = request.infoHashes.count - 1
        var details = ProtocolDetails()
        details.add("event", request.event)
        details.add("uploaded", request.uploaded.map(String.init))
        details.add("downloaded", request.downloaded.map(String.init))
        details.add("left", request.left.map(String.init))
        details.add("peerPort", request.port.map(String.init))
        details.add("torrent", request.infoHashes.map(\.hexText))
        details.add("warning", reply?.warning)
        details.add("interval", reply?.interval.map(String.init))
        details.add("complete", reply?.complete.map(String.init))
        details.add("incomplete", reply?.incomplete.map(String.init))
        var fields: [TransactionField: [UInt8]] = [.bitTorrentHash: Array(hash.utf8)]
        if let peer = request.peerID {
            fields[.bitTorrentPeer] = Array(BitTorrentConnectionAnalyzer.text(peer).utf8)
            if let client = BitTorrentHandshake.client(ofPeer: peer) { fields[.bitTorrentClient] = Array(client.utf8) }
        }
        let result = reply.map { $0.failure.map { "failure: \($0)" } ?? (request.isScrape ? "\($0.torrentCount) torrents" : "\($0.peerCount) peers") }
        return Transaction(
            type: "bittorrent-tracker", transport: transport, client: client, server: server, start: start, latency: latency,
            status: reply?.failure != nil ? .error : status, query: "\(request.isScrape ? "SCRAPE" : "ANNOUNCE") \(hash)\(others > 0 ? " and \(others) more" : "")",
            response: result ?? response, bytesOut: bytesOut, bytesIn: bytesIn, uid: uid, buffers: fields, details: details)
    }
}

// MARK: - Distributed hash table

extension ProtocolMessage {
    init(_ message: BitTorrentDHTMessage) {
        self.init(type: "bittorrent", role: .request, id: message.transactionID.hexText)
        switch message.body {
        case .query(let name, let target):
            text = "DHT \(name)" + (target.map { " \($0.hexText)" } ?? "")
            if name == "get_peers" || name == "announce_peer" { set(.bitTorrentHash, target?.hexText) }
            set(.bitTorrentPeer, message.nodeID?.hexText)
        case .reply(let nodes, let peers):
            role = .reply
            text = peers > 0 ? "\(peers) peers" : nodes > 0 ? "\(nodes) nodes" : "OK"
            details.add("server", message.nodeID?.hexText)
        case .error(let code, let reason):
            role = .reply
            text = "\(code) \(reason)"
            isError = true
        }
    }
}

// MARK: - Datagrams without a layer

/// Reports the datagrams of NetBIOS, and pairs the messages of the hash table of BitTorrent,
/// which has no port of its own.
struct PeerDatagramTracker: Sendable {
    private var matcher: TransactionMatcher
    private static let netBIOSPort: UInt16 = 138

    init(maxPending: Int) { matcher = TransactionMatcher(maxPending: maxPending) }

    /// What a datagram says, `nil` for other protocols.
    func message(_ payload: Data, from source: FlowEndpoint, to destination: FlowEndpoint) -> ProtocolMessage? {
        if destination.port == Self.netBIOSPort || source.port == Self.netBIOSPort {
            return NetBIOSDatagram.parse(payload).map { ProtocolMessage($0) }
        }
        return BitTorrentDHTMessage.parse(payload).map { ProtocolMessage($0) }
    }

    mutating func observe(_ message: ProtocolMessage, _ place: MessagePlace, at now: Duration) -> [Transaction] {
        matcher.expire(at: now) + matcher.observe(message, place, at: now)
    }

    mutating func flush() -> [Transaction] { matcher.flush() }
}
