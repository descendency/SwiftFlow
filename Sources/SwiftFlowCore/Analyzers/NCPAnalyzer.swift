import Foundation
import SwiftPacketCore

/// Reports the requests to a NetWare server over TCP with their results.
public struct NCPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [524]

    private struct Stream: Sendable {
        var queue = ByteQueue()
        /// Bytes to come of a message that has been read.
        var left = 0
        var isLost = false
    }

    private let id: TCPConnectionID
    private var client = Stream()
    private var server = Stream()
    private var matcher = TransactionMatcher(maxPending: 256)

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool { NCPMessage.looksLikeNCP(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            var (stream, out) = (Stream(), matcher.expire(at: now))
            if side == .clientToServer { swap(&stream, &client) } else { swap(&stream, &server) }
            read(data, &stream, side, at: now, into: &out)
            if side == .clientToServer { client = stream } else { server = stream }
            return out
        case .gap(let side, let count):
            if side == .clientToServer { Self.skip(count, &client) } else { Self.skip(count, &server) }
            return []
        case .closed: return matcher.flush()
        }
    }

    private static func skip(_ count: Int, _ stream: inout Stream) {
        if stream.left >= count { stream.left -= count } else { stream = Stream(isLost: true) }
    }

    private mutating func read(
        _ data: Data, _ stream: inout Stream, _ side: StreamDirection, at now: Duration, into out: inout [Transaction]
    ) {
        if stream.isLost {
            // A message often starts with a segment.
            guard NCPMessage.looksLikeNCP(data) else { return }
            stream = Stream()
        }
        let passed = min(stream.left, data.count)
        stream.left -= passed
        guard passed < data.count else { return }
        stream.queue.append(data.dropFirst(passed))
        let isClient = side == .clientToServer
        while true {
            switch NCPMessage.parse(stream.queue.unread) {
            case .incomplete: return
            case .malformed:
                stream = Stream(isLost: true)
                return
            case .message(let message, let length):
                stream.left = max(0, length - stream.queue.count)
                stream.queue.removeFirst(length)
                guard let content = Self.content(message) else { continue }
                let place = MessagePlace(
                    transport: .tcp, source: isClient ? id.client : id.server, destination: isClient ? id.server : id.client, bytes: length)
                out += matcher.observe(content, place, at: now)
            }
        }
    }

    private static func content(_ message: NCPMessage) -> ProtocolMessage? {
        // The number of the connection is not known to the first request. Which side asks is told by
        // the message, since a capture can begin with an answer.
        var content = ProtocolMessage(type: "ncp", role: .request, id: String(message.sequence), timeout: .seconds(60))
        switch message.body {
        case .request(let function, let part):
            content.text = NCPMessage.name(ofFunction: function, part)
            content.set(.ncpFunction, "\(function)" + (part.map { ".\($0)" } ?? ""))
            content.set(.ncpUser, message.objectName)
        case .createConnection: content.text = "CREATE_CONNECTION"
        case .destroyConnection: content.text = "DESTROY_CONNECTION"
        case .reply(let code, _):
            content.role = .reply
            content.text = NCPMessage.meaning(ofCode: code) ?? "code 0x\(String(code, radix: 16))"
            content.isError = code != 0
        case .busy: content.role = .progress
        default: return nil
        }
        content.facts.add("type", number: message.type)
        content.facts.add("length", number: message.contentLength)
        return content
    }
}
