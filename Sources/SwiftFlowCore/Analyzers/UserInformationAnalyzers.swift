import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Who uses a computer: Ident and Finger.
// ─────────────────────────────────────────────────────────────────────

/// Reports what a server asks about the user of a connection (RFC 1413), and the answers.
public struct IdentConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [113]
    private static let maxPending = 64
    private static let maxLine = 1024

    private let id: TCPConnectionID
    private var client = ByteQueue()
    private var server = ByteQueue()
    private var matcher = TransactionMatcher(maxPending: maxPending)

    public init(connection: TCPConnectionID) { id = connection }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            let isClient = side == .clientToServer
            var (queue, out) = (ByteQueue(), [Transaction]())
            if isClient { swap(&queue, &client) } else { swap(&queue, &server) }
            queue.append(data)
            while let line = queue.takeLine() {
                let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .newlines)
                guard line.count <= Self.maxLine, let message = isClient ? Self.request(text) : Self.reply(text) else { continue }
                let place = MessagePlace(
                    transport: .tcp, source: isClient ? id.client : id.server, destination: isClient ? id.server : id.client, bytes: line.count)
                out += matcher.observe(message, place, at: now)
            }
            if queue.count > Self.maxLine { queue.removeAll() }
            if isClient { client = queue } else { server = queue }
            return out
        case .gap(let side, _):
            if side == .clientToServer { client.removeAll() } else { server.removeAll() }
            return []
        case .closed: return matcher.flush()
        }
    }

    private static func request(_ line: String) -> ProtocolMessage? {
        guard let request = IdentRequest.parse(line) else { return nil }
        let ports = "\(request.serverPort), \(request.clientPort)"
        return ProtocolMessage(type: "ident", role: .request, id: ports, text: "USER \(ports)", timeout: .seconds(180))
    }

    private static func reply(_ line: String) -> ProtocolMessage? {
        guard let reply = IdentReply.parse(line) else { return nil }
        var message = ProtocolMessage(type: "ident", role: .reply, id: "\(reply.request.serverPort), \(reply.request.clientPort)")
        switch reply.answer {
        case .user(let user, let system):
            message.text = "\(system) \(user)"
            message.set(.identUser, user)
            message.set(.identSystem, system)
        case .error(let error): (message.text, message.isError) = (error, true)
        }
        return message
    }
}

/// Reports what a client of Finger (RFC 1288) asks for, and how much the server tells.
public struct FingerConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [79]
    private static let maxLine = 1024
    /// An answer says at once that there is no such user.
    private static let maxOpening = 1024
    private static let refusals = ["no such user", "unknown user", "user not found"]

    private struct Request: Sendable {
        let request: FingerRequest
        let line: String
        let start: Duration
        let bytes: Int
    }

    private let id: TCPConnectionID
    private var client = ByteQueue()
    private var request: Request?
    private var opening = Data()
    private var lines = 0
    private var endsInLine = false
    private var received = 0
    private var lastAnswer: Duration?

    public init(connection: TCPConnectionID) { id = connection }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            // A connection has one request.
            guard request == nil, client.count <= Self.maxLine else { return [] }
            client.append(data)
            guard let line = client.takeLine() else { return [] }
            let text = String(decoding: line.prefix(Self.maxLine), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            request = Request(request: FingerRequest(text), line: text, start: now, bytes: line.count)
            client.removeAll()
        case .data(.serverToClient, let data):
            opening.append(data.prefix(Self.maxOpening - opening.count))
            received += data.count
            for byte in data where byte == 0x0A { lines += 1 }
            endsInLine = data.last != 0x0A
            lastAnswer = now
        case .gap(_, let count): received += count
        case .closed: return finish(at: now)
        }
        return []
    }

    private mutating func finish(at now: Duration) -> [Transaction] {
        guard let request else { return [] }
        self.request = nil
        let text = String(decoding: opening, as: UTF8.self).lowercased()
        let isRefused = Self.refusals.contains { text.contains($0) }
        let count = lines + (endsInLine ? 1 : 0)
        var (buffers, details) = ([TransactionField: [UInt8]](), ProtocolDetails())
        if !request.request.user.isEmpty { buffers[.fingerUser] = Array(request.request.user.utf8) }
        if !request.request.hosts.isEmpty { buffers[.fingerHost] = Array(request.request.hosts.joined(separator: "@").utf8) }
        if request.request.isVerbose { details.add("option", "verbose") }
        let start = min(request.start, lastAnswer ?? now)
        return [
            Transaction(
                type: "finger", transport: .tcp, client: id.client, server: id.server, start: start,
                latency: lastAnswer.map { $0 - start }, status: received == 0 ? .unanswered : isRefused ? .error : .ok,
                query: request.line.isEmpty ? "FINGER" : "FINGER \(request.line)",
                response: received == 0 ? nil : isRefused ? "no such user" : "\(count) lines", bytesOut: request.bytes,
                bytesIn: received, buffers: buffers, details: details)
        ]
    }
}
