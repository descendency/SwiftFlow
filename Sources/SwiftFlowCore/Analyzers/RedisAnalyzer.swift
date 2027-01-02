import Foundation
import SwiftPacketCore

/// Per-connection Redis RESP2 / RESP3 analyzer (port 6379, or by content) with FIFO pipelined
/// command/reply correlation.
public struct RESPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [6379]

    /// A command as an array of strings: `*2`, `$3`, `GET`, and so on.
    public static func matchesContent(_ data: Data) -> Bool {
        let start = [UInt8](data.prefix(24))
        guard start.first == UInt8(ascii: "*") else { return false }
        func digits(from index: Int) -> Int { start[index...].prefix { (0x30...0x39).contains($0) }.count }
        let count = digits(from: 1)
        guard count > 0, count < 8, start.dropFirst(1 + count).starts(with: [0x0D, 0x0A, 0x24]) else { return false }
        let length = digits(from: count + 4)
        return length > 0 && start.dropFirst(count + 4 + length).first == 0x0D
    }

    private struct PendingCommand: Sendable {
        enum Kind: Sendable { case other, reset, subscription(String) }

        let kind: Kind
        let summary: String
        let facts: ProtocolFacts
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var commands = RESPReader(readsCommands: true, textLimit: 8192)
    private var replies = RESPReader(readsCommands: false, textLimit: 128)
    /// Bytes were lost or made no sense, so reading resumes only at a
    /// delivery that looks like the start of a value.
    private var clientLost = false
    private var serverLost = false
    private var pending = ReplyQueue<PendingCommand>(capacity: 512)
    /// The channels and patterns, and the shard channels, that the client
    /// listens to.
    private var subscriptions = 0
    private var shardSubscriptions = 0
    private var isMonitoring = false
    private var later = ProtocolDetails()

    public var connectionDetails: ProtocolDetails { later }

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            if clientLost {
                guard let first = data.first, commands.canStart(with: first) else { return [] }
                clientLost = false
            }
            clientBuffer.append(data)
            while !clientBuffer.isEmpty {
                switch commands.next(in: &clientBuffer) {
                case .incomplete:
                    return []
                case .malformed:
                    loseClient()
                    return []
                case .value(let value):
                    // Redis does not answer an empty array.
                    guard !value.arguments.isEmpty || value.text != "[0 items]" else { continue }
                    pending.append(
                        PendingCommand(
                            kind: noteCommand(value.arguments), summary: Self.summary(of: value),
                            facts: Self.facts(of: value), start: now, bytesOut: value.bytes))
                }
            }
            return []

        case .data(.serverToClient, let data):
            if serverLost {
                guard let first = data.first, replies.canStart(with: first) else { return [] }
                serverLost = false
            }
            serverBuffer.append(data)
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                switch replies.next(in: &serverBuffer) {
                case .incomplete:
                    return out
                case .malformed:
                    return out + loseServer()
                case .value(let value):
                    if answersNoCommand(value) {
                        later.add("redis.type", value.kindNames)
                        let kind = value.elements.first ?? (value.isPush ? "push" : "monitor")
                        later.add("redis.message", kind)
                        continue
                    }
                    let command = pending.removeFirst()
                    if case .reset? = command?.kind, !value.isError {
                        (subscriptions, shardSubscriptions, isMonitoring) = (0, 0, false)
                    }
                    out.append(makeTransaction(command, reply: value, at: now))
                }
            }
            return out

        case .gap(.clientToServer, _):
            loseClient()
            return []
        case .gap(.serverToClient, _):
            return loseServer()
        case .closed:
            return unanswered()
        }
    }

    /// Notes a command after which the server sends messages by itself.
    private mutating func noteCommand(_ arguments: [String]) -> PendingCommand.Kind {
        // Few commands do that, so look at the first letter before the name.
        guard let name = arguments.first, let first = name.utf8.first,
            "mprsu".utf8.contains(first | 0x20)
        else { return .other }
        switch name.lowercased() {
        case "reset":
            return .reset
        case "monitor":
            isMonitoring = true
        case let name where Self.confirmations.contains(name):
            replies.keepsElements = true
            // Until the server confirms with the real number.
            switch name {
            case "subscribe", "psubscribe": subscriptions = max(1, subscriptions)
            case "ssubscribe": shardSubscriptions = max(1, shardSubscriptions)
            default: break
            }
            return .subscription(name)
        default:
            break
        }
        return .other
    }

    private static let confirmations: Set<String> = [
        "subscribe", "psubscribe", "ssubscribe", "unsubscribe", "punsubscribe", "sunsubscribe",
    ]

    /// Whether the server sent `value` by itself: a published message, a report
    /// to `MONITOR`, or a push. The confirmation of a subscription answers the
    /// command, but each further channel gets one more.
    private mutating func answersNoCommand(_ value: RESPReader.Value) -> Bool {
        if isMonitoring, value.elements.isEmpty, Self.isMonitorReport(value.text) { return true }
        guard let kind = value.elements.first else { return value.isPush }
        if Self.confirmations.contains(kind), value.elements.count == 3,
            let count = Int(value.elements[2])
        {
            let expected: String? =
                if case .subscription(let name)? = pending.first?.kind { name } else { nil }
            guard value.isPush || expected != nil || subscriptions + shardSubscriptions > 0 else {
                return false  // an ordinary array
            }
            if kind.hasPrefix("s") && kind != "subscribe" {
                shardSubscriptions = count
            } else {
                subscriptions = count
            }
            return expected != kind
        }
        guard !value.isPush else { return true }
        return switch kind {
        case "message": subscriptions > 0 && value.elements.count == 3
        case "pmessage": subscriptions > 0 && value.elements.count == 4
        case "smessage": shardSubscriptions > 0 && value.elements.count == 3
        default: false
        }
    }

    /// Whether `text` looks like `1700000000.123456 [0 10.0.0.9:41000] "GET" "a"`.
    private static func isMonitorReport(_ text: String) -> Bool {
        let parts = text.split(separator: " ", maxSplits: 2)
        guard parts.count == 3, parts[1].hasPrefix("["), let time = Double(parts[0]) else {
            return false
        }
        return time > 0 && parts[0].contains(".")
    }

    private mutating func loseClient() {
        clientBuffer.removeAll()
        commands.reset()
        clientLost = true
    }

    private mutating func loseServer() -> [Transaction] {
        serverBuffer.removeAll()
        replies.reset()
        serverLost = true
        return unanswered()
    }

    private mutating func unanswered() -> [Transaction] {
        pending.removeAll().map { cmd in
            Transaction(
                type: "redis",
                transport: .tcp,
                client: id.client,
                server: id.server,
                start: cmd.start,
                latency: nil,
                status: .unanswered,
                query: cmd.summary,
                response: nil,
                bytesOut: cmd.bytesOut,
                bytesIn: 0,
                buffers: [.dbQuery: Array(cmd.summary.utf8)],
                facts: [cmd.facts])
        }
    }

    private func makeTransaction(
        _ command: PendingCommand?, reply: RESPReader.Value, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if let command { buffers[.dbQuery] = Array(command.summary.utf8) }
        if reply.isError { buffers[.dbError] = Array(reply.text.utf8) }
        let start = command?.start ?? now
        var facts = command?.facts ?? ProtocolFacts()
        facts.add("reply", reply.text)
        return Transaction(
            type: "redis",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: command != nil ? max(.zero, now - start) : nil,
            status: command == nil ? .unmatched : (reply.isError ? .error : .ok),
            query: command?.summary,
            response: reply.text,
            bytesOut: command?.bytesOut ?? 0,
            bytesIn: reply.bytes,
            buffers: buffers,
            details: Self.details(of: reply),
            facts: [facts])
    }
    private static func details(of reply: RESPReader.Value) -> ProtocolDetails {
        var details = ProtocolDetails()
        details.add("type", reply.kindNames)
        return details
    }

    /// The name of the command and its first arguments.
    private static func facts(of value: RESPReader.Value) -> ProtocolFacts {
        var facts = ProtocolFacts()
        guard !value.arguments.isEmpty else { return facts }
        facts.add("argument", Array(redacted(value.arguments).prefix(8)))
        return facts
    }

    private static func summary(of value: RESPReader.Value) -> String {
        guard !value.arguments.isEmpty else { return value.text }
        let text = redacted(value.arguments).joined(separator: " ")
        return value.isTruncated && !text.hasSuffix("...") ? text + " ..." : text
    }

    /// The command with every password in it replaced by `***`.
    private static func redacted(_ arguments: [String]) -> [String] {
        // Few commands carry one, so look at the first letter before the name.
        switch arguments[0].utf8.first.map({ $0 | 0x20 }) {
        case UInt8(ascii: "a"), UInt8(ascii: "h"), UInt8(ascii: "c"), UInt8(ascii: "m"): break
        default: return arguments
        }
        var arguments = arguments
        func hide(_ index: Int) {
            if arguments.indices.contains(index) { arguments[index] = "***" }
        }
        switch arguments[0].uppercased() {
        case "AUTH":
            // AUTH password, or AUTH user password.
            if arguments.count > 3 { arguments.removeSubrange(3...) }
            hide(arguments.count > 2 ? 2 : 1)
        case "HELLO":
            for index in arguments.indices where arguments[index].uppercased() == "AUTH" {
                hide(index + 2)
            }
        case "CONFIG" where arguments.count > 2 && arguments[1].uppercased() == "SET":
            for index in stride(from: 2, to: arguments.count, by: 2) {
                let name = arguments[index].lowercased()
                if name.contains("pass") || name.contains("auth") { hide(index + 1) }
            }
        case "ACL" where arguments.count > 2 && arguments[1].uppercased() == "SETUSER":
            // Rules that add or remove a password or its hash.
            for index in arguments.indices.dropFirst(3) {
                if let kind = arguments[index].first, "><#!".contains(kind) {
                    arguments[index] = "\(kind)***"
                }
            }
        case "MIGRATE":
            for index in arguments.indices.dropFirst(6) {
                switch arguments[index].uppercased() {
                case "AUTH": hide(index + 1)
                case "AUTH2": hide(index + 2)
                case "KEYS": return arguments
                default: break
                }
            }
        default: break
        }
        return arguments
    }
}
