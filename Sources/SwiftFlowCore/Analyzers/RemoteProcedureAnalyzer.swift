import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// ONC RPC over TCP and UDP: the port mapper, MOUNT, NFS and every other
// program that it carries.
// ─────────────────────────────────────────────────────────────────────

/// Reports the calls of an ONC RPC connection with their replies.
///
/// A service gets its port from the port mapper, which can be any. The first call is recognized
/// by its content, so nothing has to follow what the port mapper says.
public struct RPCConnectionAnalyzer: ProtocolAnalyzer {
    /// The port mapper, and NFS, whose port is fixed.
    public static let defaultPorts: [UInt16] = [111, 2049]
    /// How much of a message is read. Files can be longer, and nothing is read from them.
    private static let maxMessage = 65_536
    private static let maxFragment = 1 << 26

    private struct Stream: Sendable {
        var mark = Data()
        /// The bytes of the message so far, as far as they are read.
        var message = Data()
        var messageBytes = 0
        /// What is left of the current part.
        var left = 0
        var isLast = false
        /// Bytes of the message are missing, so nothing behind them is at its place.
        var isCut = false
        /// The start of a message is not known.
        var isLost = false
    }

    private let id: TCPConnectionID
    private var client = Stream()
    private var server = Stream()
    private var reader = RemoteProcedureReader(maxPending: 1024)

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool {
        guard let mark = RPCRecordMark(data), mark.length >= (mark.isLast ? 40 : 1), mark.length <= maxFragment else { return false }
        return RPCMessage.looksLikeCall(data.dropFirst(RPCRecordMark.size))
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            // Taken out, so that its bytes have one owner.
            var (stream, out) = (Stream(), reader.expire(at: now))
            if side == .clientToServer { swap(&stream, &client) } else { swap(&stream, &server) }
            read(data, &stream, side, at: now, into: &out)
            if side == .clientToServer { client = stream } else { server = stream }
            return out
        case .gap(let side, let count):
            if side == .clientToServer { Self.skip(count, &client) } else { Self.skip(count, &server) }
            return []
        case .closed: return reader.flush()
        }
    }

    /// Lost bytes inside one part of a message leave the rest readable.
    private static func skip(_ count: Int, _ stream: inout Stream) {
        guard stream.left > count else {
            stream = Stream(isLost: true)
            return
        }
        stream.isCut = true
        stream.messageBytes += count
        stream.left -= count
    }

    private mutating func read(
        _ data: Data, _ stream: inout Stream, _ side: StreamDirection, at now: Duration, into out: inout [Transaction]
    ) {
        var rest = data[...]
        if stream.isLost {
            // A message often starts with a segment.
            guard Self.startsMessage(data) else { return }
            stream = Stream()
        }
        while !rest.isEmpty {
            if stream.left == 0 {
                let count = min(RPCRecordMark.size - stream.mark.count, rest.count)
                stream.mark.append(rest.prefix(count))
                rest = rest.dropFirst(count)
                guard let mark = RPCRecordMark(stream.mark) else { break }
                guard mark.length <= Self.maxFragment else {
                    stream = Stream(isLost: true)
                    return
                }
                stream.mark = Data()
                (stream.left, stream.isLast) = (mark.length, mark.isLast)
                stream.messageBytes += RPCRecordMark.size
            }
            let count = min(stream.left, rest.count)
            if !stream.isCut { stream.message.append(rest.prefix(min(count, Self.maxMessage - stream.message.count))) }
            stream.messageBytes += count
            stream.left -= count
            rest = rest.dropFirst(count)
            guard stream.left == 0, stream.isLast else { continue }
            let (message, bytes) = (stream.message, stream.messageBytes)
            stream = Stream()
            let isClient = side == .clientToServer
            out += reader.read(
                message,
                MessagePlace(
                    transport: .tcp, source: isClient ? id.client : id.server, destination: isClient ? id.server : id.client,
                    bytes: bytes), at: now)
        }
    }

    private static func startsMessage(_ data: Data) -> Bool {
        guard let mark = RPCRecordMark(data), mark.length <= maxFragment else { return false }
        let message = data.dropFirst(RPCRecordMark.size)
        return RPCMessage.looksLikeCall(message) || (mark.length >= 24 && RemoteProcedureReader.looksLikeReply(message))
    }
}

/// Reports the calls of ONC RPC over UDP with their replies. A call is recognized on every port,
/// and a reply by its call.
struct RPCDatagramTracker: Sendable {
    private var reader: RemoteProcedureReader

    init(maxPending: Int) { reader = RemoteProcedureReader(maxPending: maxPending) }

    /// Whether a datagram is a message of ONC RPC.
    func accepts(_ payload: Data, from source: FlowEndpoint, to destination: FlowEndpoint) -> Bool {
        guard payload.count >= 20 else { return false }
        let start = payload.startIndex
        // The type of the message is a call or a reply. Most other datagrams end here.
        guard payload[start + 4] == 0, payload[start + 5] == 0, payload[start + 6] == 0, payload[start + 7] < 2 else { return false }
        if payload[start + 7] == 0 { return RPCMessage.looksLikeCall(payload) }
        guard RemoteProcedureReader.looksLikeReply(payload) else { return false }
        return RPCConnectionAnalyzer.defaultPorts.contains(source.port) || reader.expects(replyIn: payload, from: source, to: destination)
    }

    /// The name of the service that a message belongs to, for a flow without one.
    func service(of payload: Data, from source: FlowEndpoint) -> String {
        if let call = RPCMessage.parse(payload)?.call { return RemoteProcedureReader.type(ofProgram: call.program) }
        return RemoteProcedureReader.type(ofPort: source.port)
    }

    mutating func observe(_ payload: Data, _ place: MessagePlace, at now: Duration) -> [Transaction] {
        reader.expire(at: now) + reader.read(payload, place, at: now)
    }

    mutating func flush() -> [Transaction] { reader.flush() }
}
