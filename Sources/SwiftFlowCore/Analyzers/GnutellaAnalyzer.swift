import Foundation
import SwiftPacketCore

/// Reports how two programs of Gnutella connect, and the searches that pass through, with the
/// first files found. The flow record tells the other messages.
///
/// Many programs compress what follows the handshake, which is not read.
public struct GnutellaConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [6346, 6347]

    private struct Stream: Sendable {
        var queue = ByteQueue()
        /// The lines that the side still has to send, two for the one that connects.
        var handshakes: Int
        var isCompressed = false
        var isLost = false
    }

    private let id: TCPConnectionID
    private var client = Stream(handshakes: 2)
    private var server = Stream(handshakes: 1)
    private var matcher = TransactionMatcher(maxPending: 1024)
    private var later = ProtocolDetails()

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool { GnutellaHandshake.looksLikeHandshake(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public var connectionDetails: ProtocolDetails { later }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            var (stream, out) = (Stream(handshakes: 0), matcher.expire(at: now))
            if side == .clientToServer { swap(&stream, &client) } else { swap(&stream, &server) }
            if !stream.isLost {
                stream.queue.append(data)
                read(&stream, side, at: now, into: &out)
            }
            if stream.isLost { stream.queue.removeAll() }
            if side == .clientToServer { client = stream } else { server = stream }
            return out
        case .gap(let side, _):
            // Nothing marks the start of a message.
            if side == .clientToServer { client = Stream(handshakes: 0, isLost: true) } else { server = Stream(handshakes: 0, isLost: true) }
            return []
        case .closed: return matcher.flush()
        }
    }

    private mutating func read(_ stream: inout Stream, _ side: StreamDirection, at now: Duration, into out: inout [Transaction]) {
        let isClient = side == .clientToServer
        func place(_ bytes: Int) -> MessagePlace {
            MessagePlace(transport: .tcp, source: isClient ? id.client : id.server, destination: isClient ? id.server : id.client, bytes: bytes)
        }
        while !stream.queue.isEmpty {
            if stream.handshakes > 0 {
                switch GnutellaHandshake.parse(stream.queue.unread) {
                case .incomplete: return
                case .malformed: return stream.isLost = true
                case .handshake(let handshake):
                    stream.queue.removeFirst(handshake.bytesConsumed)
                    // Version 0.4 has no third step.
                    stream.handshakes = handshake.version == "0.4" ? 0 : stream.handshakes - 1
                    if handshake.header("Content-Encoding")?.lowercased().contains("deflate") == true { stream.isCompressed = true }
                    if let message = read(handshake, isClient) { out += matcher.observe(message, place(handshake.bytesConsumed), at: now) }
                }
                continue
            }
            if stream.isCompressed {
                later.add("gnutella.compression", isClient ? "client" : "server")
                return stream.isLost = true
            }
            switch GnutellaMessage.parse(stream.queue.unread) {
            case .incomplete: return
            case .malformed: return stream.isLost = true
            case .message(let message):
                stream.queue.removeFirst(message.bytesConsumed)
                if let content = read(message) { out += matcher.observe(content, place(message.bytesConsumed), at: now) }
            }
        }
    }

    private mutating func read(_ handshake: GnutellaHandshake, _ isClient: Bool) -> ProtocolMessage? {
        let agent = handshake.header("User-Agent")
        guard let status = handshake.status else {
            guard isClient else { return nil }
            var message = ProtocolMessage(type: "gnutella", role: .request, id: "connect", text: "CONNECT \(handshake.version ?? "")")
            message.set(.gnutellaAgent, agent)
            if let role = handshake.header("X-Ultrapeer") { message.details.add("role", role.lowercased() == "true" ? "ultrapeer" : "leaf") }
            return message
        }
        // The last word of the client ends what its first began.
        if isClient {
            if status != 200 { later.add("gnutella.clientStatus", String(status)) }
            return nil
        }
        var message = ProtocolMessage(type: "gnutella", role: .reply, id: "connect")
        message.text = handshake.firstLine.split(separator: " ", maxSplits: 1).dropFirst().first.map(String.init)
        message.isError = status != 200
        message.details.add("server", agent)
        return message
    }

    private mutating func read(_ message: GnutellaMessage) -> ProtocolMessage? {
        later.add("gnutella.message", message.kind)
        let id = message.id.map { String($0, radix: 16) }.joined(separator: ".")
        switch message.body {
        case .query(let text, _):
            // Some searches are for a hash, and have no words.
            var query = ProtocolMessage(type: "gnutella", role: .request, id: id, text: text.isEmpty ? "QUERY" : "QUERY \(text)", timeout: .seconds(60))
            query.isRemembered = true
            query.set(.gnutellaQuery, text)
            query.details.add("hops", String(message.hops))
            return query
        case .hits(let address, let port, let files):
            var hits = ProtocolMessage(type: "gnutella", role: .reply, id: id, text: "\(files.count) files")
            hits.isReportedAlone = false
            hits.details.add("host", "\(address):\(port)")
            hits.details.add("file", files.map(\.name))
            return hits
        case .bye(let code, let reason):
            later.add("gnutella.bye", "\(code) \(reason)")
            return nil
        default: return nil
        }
    }
}
