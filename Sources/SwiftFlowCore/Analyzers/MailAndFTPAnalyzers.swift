import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Stateful Mail & FTP analyzers (SMTP, IMAP, POP3, FTP) with STARTTLS /
// STLS / AUTH TLS protocol-upgrade handoff to `TLSConnectionAnalyzer`,
// plus `FTPDataChannelTracker` for PASV/EPSV/PORT data-channel linking
// and FTP-DATA file carving.
// ─────────────────────────────────────────────────────────────────────

/// Renders a command for a transaction's query with any credentials it
/// carries replaced by `***`, so passwords never reach a log.
private func redactedCommand(_ verb: String, _ arguments: String) -> String {
    guard !arguments.isEmpty else { return verb }
    switch verb {
    case "PASS":
        return "\(verb) ***"
    case "LOGIN", "AUTH", "AUTHENTICATE", "APOP":
        // Keep the first argument: the user name, or the SASL mechanism.
        let first: Substring
        if arguments.hasPrefix("\"") {
            var end = arguments.index(after: arguments.startIndex)
            while end < arguments.endIndex, arguments[end] != "\"" {
                if arguments[end] == "\\" { arguments.formIndex(after: &end) }
                if end < arguments.endIndex { arguments.formIndex(after: &end) }
            }
            if end < arguments.endIndex { arguments.formIndex(after: &end) }
            first = arguments[..<end]
        } else {
            first = arguments.prefix { $0 != " " }
        }
        return first.endIndex == arguments.endIndex ? "\(verb) \(first)" : "\(verb) \(first) ***"
    default:
        return "\(verb) \(arguments)"
    }
}

/// Whether the opening line is a `220` greeting that says it is FTP. SMTP
/// greets with the same code.
private func isFTPGreeting(_ data: Data) -> Bool {
    guard SMTPFramer.looksLikeSMTPGreeting(data) else { return false }
    let line = String(decoding: data.prefix { $0 != 0x0A }, as: UTF8.self).uppercased()
    return line.contains("FTP") && !line.contains("SMTP")
}

/// Per-connection SMTP analyzer (RFC 5321) with `STARTTLS` handoff to TLS.
public struct SMTPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [25, 587]

    public static func matchesContent(_ data: Data) -> Bool {
        SMTPFramer.looksLikeSMTPGreeting(data) && !isFTPGreeting(data)
    }

    /// The message being sent. Each command keeps its own copy, since the
    /// client may have moved on to the next message before the reply comes.
    private struct Envelope: Sendable {
        var heloDomain: String?
        var mailFrom: String?
        var rcptTo: [String] = []
    }

    private struct PendingCommand: Sendable {
        let verb: String
        let argument: String
        let start: Duration
        let bytesOut: Int
        let envelope: Envelope
    }

    /// What the client may send next when the server's go-ahead was lost.
    private enum PossibleContent: Sendable { case message, credentials }

    private static let verbs: Set<String> = [
        "EHLO", "HELO", "MAIL", "RCPT", "DATA", "BDAT", "RSET", "QUIT", "NOOP", "VRFY", "EXPN",
        "HELP", "AUTH", "STARTTLS",
    ]

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var greetingSeen = false
    private var inDataBody = false
    /// Part of the message is missing, which may include its end.
    private var bodyEndMayBeLost = false
    private var possibleContent: PossibleContent?
    /// Message bytes still to come after a `BDAT` command (RFC 3030).
    private var chunkBytesRemaining = 0
    /// The server asked for more credentials (`334`), so the client's next
    /// line is an answer, not a command.
    private var expectingAuthResponse = false
    private var envelope = Envelope()
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if let events = upgradedTLS?.handle(event, at: now) { return events }

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            return drainClient(at: now)

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            return drainServer(at: now)

        case .gap(.clientToServer, let length):
            clientBuffer.removeAll()
            chunkBytesRemaining = max(0, chunkBytesRemaining - length)
            bodyEndMayBeLost = inDataBody
            return []

        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            greetingSeen = true
            switch pending.last?.verb {
            case "DATA": possibleContent = .message
            case "AUTH": possibleContent = .credentials
            default: break
            }
            return unanswered(at: now)

        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        pending.removeAll().map { cmd in
            makeTransaction(cmd: cmd, code: nil, replyText: nil, bytesIn: 0, at: now)
        }
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        // Whatever follows STARTTLS is left for the TLS analyzer until the
        // server answers.
        while !clientBuffer.isEmpty, pending.last?.verb != "STARTTLS" {
            if chunkBytesRemaining > 0 {
                let skipped = min(chunkBytesRemaining, clientBuffer.count)
                clientBuffer.removeFirst(skipped)
                chunkBytesRemaining -= skipped
                continue
            }
            if expectingAuthResponse {
                guard clientBuffer.removeLine() else { break }
                expectingAuthResponse = false
                continue
            }
            if inDataBody {
                // Wait for `<CRLF>.<CRLF>` or leading `.<CRLF>`.
                let before = clientBuffer.count
                let endsBody = Self.isLoneDot(clientBuffer.unread)
                guard clientBuffer.removeLine() else { break }
                if endsBody {
                    inDataBody = false
                    bodyEndMayBeLost = false
                    pending.append(
                        PendingCommand(
                            verb: "DATA_END", argument: "", start: now,
                            bytesOut: before - clientBuffer.count, envelope: envelope))
                }
                continue
            }
            if let content = possibleContent {
                guard clientBuffer.unread.contains(0x0A) else { break }
                if case .command(let verb, _, _)? = SMTPFramer.parse(clientBuffer.unread),
                    Self.verbs.contains(verb)
                {
                    possibleContent = nil
                } else if content == .message {
                    possibleContent = nil
                    inDataBody = true
                    continue
                } else {
                    _ = clientBuffer.removeLine()
                    continue
                }
            }

            guard let msg = SMTPFramer.parse(clientBuffer.unread) else {
                if clientBuffer.removeLine() { continue }
                break
            }
            clientBuffer.removeFirst(msg.bytesConsumed)
            guard case let .command(verb, arg, consumed) = msg else { continue }

            switch verb {
            case "EHLO", "HELO":
                envelope.heloDomain = arg
            case "MAIL":
                envelope.mailFrom = Self.extractAddress(from: arg)
                envelope.rcptTo.removeAll()
            case "RCPT":
                if let addr = Self.extractAddress(from: arg), envelope.rcptTo.count < 1000 {
                    envelope.rcptTo.append(addr)
                }
            case "RSET":
                envelope.mailFrom = nil
                envelope.rcptTo.removeAll()
            case "BDAT":
                chunkBytesRemaining = arg.split(separator: " ").first.flatMap { Int($0) }.map { max(0, $0) } ?? 0
            default:
                break
            }

            pending.append(
                PendingCommand(
                    verb: verb, argument: arg, start: now, bytesOut: consumed, envelope: envelope))
        }
        return []
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !serverBuffer.isEmpty {
            guard let msg = SMTPFramer.parse(serverBuffer.unread) else {
                if serverBuffer.removeLine() { continue }
                break
            }
            serverBuffer.removeFirst(msg.bytesConsumed)
            guard case let .reply(code, isMultiline, text, consumed) = msg else { continue }
            if isMultiline { continue }

            if !greetingSeen && pending.isEmpty && code == 220 {
                greetingSeen = true
                continue
            }
            greetingSeen = true

            if pending.isEmpty, bodyEndMayBeLost {
                // It answers the message, so the message is over.
                inDataBody = false
                bodyEndMayBeLost = false
            }
            if code == 334, pending.first?.verb == "AUTH" {
                expectingAuthResponse = true
                continue  // the exchange ends with a later reply
            }
            guard let cmd = pending.removeFirst() else { continue }
            if cmd.verb == "DATA" && code == 354 {
                inDataBody = true
                out.append(makeTransaction(cmd: cmd, code: code, replyText: text, bytesIn: consumed, at: now))
                continue
            }

            out.append(makeTransaction(cmd: cmd, code: code, replyText: text, bytesIn: consumed, at: now))

            // RFC 3207: STARTTLS followed by 220 transitions the stream to TLS.
            if cmd.verb == "STARTTLS" && code == 220 {
                upgradedTLS = .takingOver(
                    id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                    at: now, into: &out)
                return out
            }
        }
        return out
    }

    private func makeTransaction(
        cmd: PendingCommand, code: Int?, replyText: String?, bytesIn: Int, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        let envelope = cmd.envelope
        if let helo = envelope.heloDomain { buffers[.mailHelo] = Array(helo.utf8) }
        if let from = envelope.mailFrom { buffers[.mailFrom] = Array(from.utf8) }
        if !envelope.rcptTo.isEmpty {
            buffers[.mailTo] = Array(envelope.rcptTo.joined(separator: ",").utf8)
        }

        let query = redactedCommand(cmd.verb, cmd.argument)
        let response: String? = code.map { c in
            let t = replyText ?? ""
            return t.isEmpty ? "\(c)" : "\(c) \(t)"
        }
        let status: Transaction.Status =
            if let code { code >= 400 ? .error : .ok } else { .unanswered }

        return Transaction(
            type: "smtp",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: cmd.start,
            latency: code != nil ? (now >= cmd.start ? now - cmd.start : .zero) : nil,
            status: status,
            query: query,
            response: response,
            bytesOut: cmd.bytesOut,
            bytesIn: bytesIn,
            buffers: buffers)
    }

    private static func extractAddress(from arg: String) -> String? {
        if let open = arg.firstIndex(of: "<"), let close = arg.firstIndex(of: ">"), open < close {
            return String(arg[arg.index(after: open)..<close])
        }
        if let colon = arg.firstIndex(of: ":") {
            let trimmed = arg[arg.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? nil : trimmed
        }
        return arg.isEmpty ? nil : arg
    }

    /// Whether the first line is the lone `.` that ends a message.
    fileprivate static func isLoneDot(_ data: Data) -> Bool {
        data.starts(with: [0x2E, 0x0D, 0x0A]) || data.starts(with: [0x2E, 0x0A])
    }
}

/// Per-connection IMAP4 analyzer (RFC 9051) with `STARTTLS` handoff to TLS.
public struct IMAPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [143]

    public static func matchesContent(_ data: Data) -> Bool {
        data.hasPrefix("* OK") || data.hasPrefix("* PREAUTH")
    }

    /// Where one direction stands in a line that embeds literals: `{n}` at
    /// the end of a line means `n` raw bytes follow, then the line goes on
    /// (RFC 9051 §4.3). Those bytes are message contents, never commands.
    private struct LiteralState: Sendable {
        private var bytesRemaining = 0
        private var lineContinues = false
        /// The sender waits for permission before the bytes (`{n}`, not
        /// `{n+}`), and none have come yet.
        private var awaitsPermission = false

        /// The other side answered the command instead of asking for the
        /// bytes, so they will not come.
        mutating func cancelIfWaiting() {
            guard awaitsPermission else { return }
            awaitsPermission = false
            lineContinues = false
            bytesRemaining = 0
        }

        /// Skips literal bytes and the rest of the line that held them.
        /// Returns `false` when more data is needed to get past it.
        mutating func skip(in buffer: inout ByteQueue) -> Bool {
            while lineContinues {
                let skipped = min(bytesRemaining, buffer.count)
                if !buffer.isEmpty { awaitsPermission = false }
                buffer.removeFirst(skipped)
                bytesRemaining -= skipped
                guard bytesRemaining == 0 else { return false }
                let rest = buffer.unread
                guard let lineFeed = rest.firstIndex(of: 0x0A) else { return false }
                note(line: rest[..<lineFeed])
                buffer.removeFirst(lineFeed - rest.startIndex + 1)
            }
            return true
        }

        /// Records whether `line` ends by announcing a literal.
        mutating func note(line: Data) {
            var text = line
            if text.last == 0x0A { text.removeLast() }
            if text.last == 0x0D { text.removeLast() }
            lineContinues = false
            guard text.last == UInt8(ascii: "}") else { return }
            text.removeLast()
            let isNonSynchronizing = text.last == UInt8(ascii: "+")
            if isNonSynchronizing { text.removeLast() }
            guard let open = text.lastIndex(of: UInt8(ascii: "{")),
                let length = Int(String(decoding: text[(open + 1)...], as: UTF8.self)), length >= 0
            else { return }
            bytesRemaining = length
            lineContinues = true
            awaitsPermission = !isNonSynchronizing
        }

        mutating func noteGap(_ length: Int) {
            bytesRemaining = max(0, bytesRemaining - length)
            awaitsPermission = false
        }
    }

    private struct PendingCommand: Sendable {
        let tag: String
        let command: String
        let arguments: String
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var clientLiteral = LiteralState()
    private var serverLiteral = LiteralState()
    /// The command that last announced a literal.
    private var literalTag: String?
    private var pendingByTag: [String: PendingCommand] = [:]
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if let events = upgradedTLS?.handle(event, at: now) { return events }

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            // Whatever follows STARTTLS is left for the TLS analyzer until the
            // server answers.
            while !clientBuffer.isEmpty,
                !pendingByTag.values.contains(where: { $0.command == "STARTTLS" }),
                clientLiteral.skip(in: &clientBuffer)
            {
                guard let msg = IMAPFramer.parse(clientBuffer.unread) else {
                    if clientBuffer.removeLine() { continue }
                    break
                }
                clientLiteral.note(line: clientBuffer.unread.prefix(msg.bytesConsumed))
                clientBuffer.removeFirst(msg.bytesConsumed)
                literalTag = msg.tag
                guard !msg.isUntagged && !msg.isContinuation else { continue }
                if pendingByTag.count < 256 {
                    pendingByTag[msg.tag] = PendingCommand(
                        tag: msg.tag,
                        command: msg.commandOrStatus,
                        arguments: msg.arguments,
                        start: now,
                        bytesOut: msg.bytesConsumed)
                }
            }
            return []

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            while !serverBuffer.isEmpty, serverLiteral.skip(in: &serverBuffer) {
                guard let msg = IMAPFramer.parse(serverBuffer.unread) else {
                    if serverBuffer.removeLine() { continue }
                    break
                }
                serverLiteral.note(line: serverBuffer.unread.prefix(msg.bytesConsumed))
                serverBuffer.removeFirst(msg.bytesConsumed)
                if msg.isUntagged || msg.isContinuation { continue }
                if msg.tag == literalTag { clientLiteral.cancelIfWaiting() }
                guard let cmd = pendingByTag.removeValue(forKey: msg.tag) else { continue }
                let ok = msg.commandOrStatus == "OK"
                let query = redactedCommand(cmd.command, cmd.arguments)
                let response =
                    msg.arguments.isEmpty
                    ? msg.commandOrStatus : "\(msg.commandOrStatus) \(msg.arguments)"
                out.append(
                    Transaction(
                        type: "imap",
                        transport: .tcp,
                        client: id.client,
                        server: id.server,
                        start: cmd.start,
                        latency: now >= cmd.start ? now - cmd.start : .zero,
                        status: ok ? .ok : .error,
                        query: query,
                        response: response,
                        bytesOut: cmd.bytesOut,
                        bytesIn: msg.bytesConsumed))
                if cmd.command == "STARTTLS" && ok {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
            }
            return out

        case .gap(.clientToServer, let length):
            clientBuffer.removeAll()
            clientLiteral.noteGap(length)
            return []
        case .gap(.serverToClient, let length):
            serverBuffer.removeAll()
            serverLiteral.noteGap(length)
            return []
        case .closed:
            let out = pendingByTag.values.sorted { $0.start < $1.start }.map { cmd in
                Transaction(
                    type: "imap",
                    transport: .tcp,
                    client: id.client,
                    server: id.server,
                    start: cmd.start,
                    latency: nil,
                    status: .unanswered,
                    query: redactedCommand(cmd.command, cmd.arguments),
                    response: nil,
                    bytesOut: cmd.bytesOut,
                    bytesIn: 0)
            }
            pendingByTag.removeAll()
            return out
        }
    }
}

/// Per-connection POP3 analyzer (RFC 1939) with `STLS` handoff to TLS.
public struct POP3ConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [110]

    public static func matchesContent(_ data: Data) -> Bool {
        data.hasPrefix("+OK")
    }

    private struct PendingCommand: Sendable {
        let verb: String
        let argument: String
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var greetingSeen = false
    private var inMultilineResponse = false
    /// Part of a multi-line response is missing, which may include its end.
    private var responseEndMayBeLost = false
    /// The server may have asked for credentials in bytes that were lost.
    private var mayBeSendingCredentials = false
    /// The server asked for more credentials (`+ `), so the client's next
    /// line is an answer, not a command.
    private var expectingAuthResponse = false
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if let events = upgradedTLS?.handle(event, at: now) { return events }

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            // Whatever follows STLS is left for the TLS analyzer until the
            // server answers.
            while !clientBuffer.isEmpty, pending.last?.verb != "STLS" {
                if expectingAuthResponse {
                    guard clientBuffer.removeLine() else { break }
                    expectingAuthResponse = false
                    continue
                }
                guard let msg = Self.parseCommand(clientBuffer.unread) else {
                    if clientBuffer.removeLine() { continue }
                    break
                }
                clientBuffer.removeFirst(msg.bytesConsumed)
                guard case let .command(verb, arg, consumed) = msg else { continue }
                if mayBeSendingCredentials {
                    guard Self.verbs.contains(verb) else { continue }
                    mayBeSendingCredentials = false
                }
                if responseEndMayBeLost {
                    // A client waits for the end before it goes on.
                    responseEndMayBeLost = false
                    inMultilineResponse = false
                }
                pending.append(
                    PendingCommand(verb: verb, argument: arg, start: now, bytesOut: consumed))
            }
            return []

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                if inMultilineResponse {
                    let endsResponse = SMTPConnectionAnalyzer.isLoneDot(serverBuffer.unread)
                    guard serverBuffer.removeLine() else { break }
                    if endsResponse {
                        inMultilineResponse = false
                        responseEndMayBeLost = false
                    }
                    continue
                }
                guard let msg = POP3Framer.parse(serverBuffer.unread) else {
                    let isContinuation =
                        serverBuffer.unread.first == UInt8(ascii: "+")
                        && pending.first?.verb == "AUTH"
                    guard serverBuffer.removeLine() else { break }
                    if isContinuation { expectingAuthResponse = true }
                    continue
                }
                serverBuffer.removeFirst(msg.bytesConsumed)
                guard case let .response(ok, text, consumed) = msg else { continue }
                if !greetingSeen && pending.isEmpty && ok {
                    greetingSeen = true
                    continue
                }
                greetingSeen = true
                guard let cmd = pending.removeFirst() else { continue }
                if ok {
                    switch cmd.verb {
                    case "RETR", "TOP", "CAPA": inMultilineResponse = true
                    // With a message number, these answer on one line.
                    case "LIST", "UIDL": inMultilineResponse = cmd.argument.isEmpty
                    default: break
                    }
                }
                let query = redactedCommand(cmd.verb, cmd.argument)
                let prefix = ok ? "+OK" : "-ERR"
                let response = text.isEmpty ? prefix : "\(prefix) \(text)"
                out.append(
                    Transaction(
                        type: "pop3",
                        transport: .tcp,
                        client: id.client,
                        server: id.server,
                        start: cmd.start,
                        latency: now >= cmd.start ? now - cmd.start : .zero,
                        status: ok ? .ok : .error,
                        query: query,
                        response: response,
                        bytesOut: cmd.bytesOut,
                        bytesIn: consumed))
                if cmd.verb == "STLS" && ok {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
            }
            return out

        case .gap(.clientToServer, _):
            clientBuffer.removeAll()
            return []
        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            greetingSeen = true
            responseEndMayBeLost = inMultilineResponse
            if pending.last?.verb == "AUTH" { mayBeSendingCredentials = true }
            return unanswered()
        case .closed:
            return unanswered()
        }
    }

    private static let verbs: Set<String> = [
        "USER", "PASS", "APOP", "AUTH", "STAT", "LIST", "RETR", "DELE", "NOOP", "RSET", "QUIT",
        "TOP", "UIDL", "CAPA", "STLS", "UTF8", "LANG",
    ]

    /// SwiftPacket reads commands of letters only, which leaves out `UTF8`
    /// (RFC 6856 §2.1).
    private static func parseCommand(_ data: Data) -> POP3Message? {
        if let message = POP3Framer.parse(data) { return message }
        guard let end = data.firstIndex(of: 0x0A) else { return nil }
        let line = String(decoding: data[..<end], as: UTF8.self)
        guard line.trimmingCharacters(in: .whitespacesAndNewlines).uppercased() == "UTF8" else {
            return nil
        }
        return .command(
            verb: "UTF8", argument: "", consumed: data.distance(from: data.startIndex, to: end) + 1)
    }

    private mutating func unanswered() -> [Transaction] {
        pending.removeAll().map { cmd in
            Transaction(
                type: "pop3",
                transport: .tcp,
                client: id.client,
                server: id.server,
                start: cmd.start,
                latency: nil,
                status: .unanswered,
                query: redactedCommand(cmd.verb, cmd.argument),
                response: nil,
                bytesOut: cmd.bytesOut,
                bytesIn: 0)
        }
    }
}

/// Per-connection FTP control-channel analyzer (RFC 959 / RFC 2428) with
/// `AUTH TLS` / `AUTH SSL` handoff to TLS and `PASV`/`EPSV`/`PORT` data-channel
/// endpoint extraction.
public struct FTPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [21]

    public static func matchesContent(_ data: Data) -> Bool { isFTPGreeting(data) }

    private struct PendingCommand: Sendable {
        let verb: String
        let argument: String
        let start: Duration
        let bytesOut: Int
        let portEndpoint: String?

        var requestsTLS: Bool {
            verb == "AUTH" && ["TLS", "SSL"].contains(argument.uppercased())
        }
        /// Whether the command moves data over a connection of its own.
        var isTransfer: Bool { FTPConnectionAnalyzer.transferCommands.contains(verb) }
    }

    /// The first reply to a transfer, which only says that it begins.
    private struct PreliminaryReply: Sendable {
        let code: Int
        let text: String
        let bytes: Int
    }

    static let transferCommands: Set<String> = [
        "RETR", "STOR", "APPE", "STOU", "LIST", "NLST", "MLSD",
    ]

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var greetingSeen = false
    private var currentUser: String?
    private var lastDataEndpoint: String?
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    /// The code of the multi-line reply being read; it ends at a line with
    /// the same code and no hyphen (RFC 959 §4.2).
    private var multilineCode: Int?
    /// What the server said first about the transfer it answers now.
    private var preliminary: PreliminaryReply?
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if let events = upgradedTLS?.handle(event, at: now) { return events }

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            // Whatever follows AUTH TLS is left for the TLS analyzer until the
            // server answers.
            while !clientBuffer.isEmpty, pending.last?.requestsTLS != true {
                guard let msg = FTPFramer.parse(clientBuffer.unread) else {
                    if clientBuffer.removeLine() { continue }
                    break
                }
                clientBuffer.removeFirst(msg.bytesConsumed)
                guard case let .command(verb, arg, consumed) = msg else { continue }
                if verb == "USER" { currentUser = arg }
                let portEp =
                    msg.passiveEndpoint.map { "\($0.address):\($0.port)" }
                    ?? (verb == "EPRT" ? Self.extendedEndpoint(arg) : nil)
                pending.append(
                    PendingCommand(
                        verb: verb, argument: arg, start: now,
                        bytesOut: consumed, portEndpoint: portEp))
            }
            return []

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                guard let msg = FTPFramer.parse(serverBuffer.unread) else {
                    if serverBuffer.removeLine() { continue }
                    break
                }
                serverBuffer.removeFirst(msg.bytesConsumed)
                guard case let .reply(code, isMultiline, text, consumed) = msg else { continue }
                if let open = multilineCode {
                    guard code == open, !isMultiline else { continue }
                    multilineCode = nil
                } else if isMultiline {
                    multilineCode = code
                    continue
                }
                if !greetingSeen && pending.isEmpty && code == 220 {
                    greetingSeen = true
                    continue
                }
                greetingSeen = true
                guard !pending.isEmpty else { continue }

                let advertisedEndpoint: String?
                if let ep = msg.passiveEndpoint {
                    advertisedEndpoint = "\(ep.address):\(ep.port)"
                } else if let port = msg.extendedPassivePort {
                    advertisedEndpoint = "\(id.server.address):\(port)"
                } else {
                    advertisedEndpoint = nil
                }
                if let advertisedEndpoint {
                    lastDataEndpoint = advertisedEndpoint
                }

                if (100..<200).contains(code) {
                    // Whether the transfer works shows in the reply after it.
                    if pending.first?.isTransfer == true, preliminary == nil {
                        preliminary = PreliminaryReply(code: code, text: text, bytes: consumed)
                    }
                    continue
                }

                let first = preliminary
                preliminary = nil
                guard let cmd = pending.removeFirst() else { continue }
                if let port = cmd.portEndpoint, code < 400 { lastDataEndpoint = port }
                let ep = advertisedEndpoint ?? cmd.portEndpoint
                    ?? (cmd.isTransfer ? lastDataEndpoint : nil)
                out.append(
                    makeTransaction(
                        cmd: cmd, code: code, text: text,
                        dataEndpoint: ep, bytesIn: consumed + (first?.bytes ?? 0), at: now))

                if cmd.requestsTLS && code == 234 {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
            }
            return out

        case .gap(.clientToServer, _):
            clientBuffer.removeAll()
            return []
        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            greetingSeen = true
            multilineCode = nil
            return unanswered(at: now)
        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        // Only the oldest command can have a first reply. How its transfer
        // ended is not known.
        var first = preliminary
        preliminary = nil
        return pending.removeAll().map { cmd in
            defer { first = nil }
            if let port = cmd.portEndpoint { lastDataEndpoint = port }
            return makeTransaction(
                cmd: cmd, code: first?.code, text: first?.text,
                dataEndpoint: cmd.portEndpoint ?? (first == nil ? nil : lastDataEndpoint),
                bytesIn: first?.bytes ?? 0, at: now)
        }
    }

    /// The endpoint in the argument of `EPRT`, such as `|2|2001:db8::1|5282|`
    /// (RFC 2428 §2).
    private static func extendedEndpoint(_ argument: String) -> String? {
        guard let delimiter = argument.first else { return nil }
        let fields = argument.split(separator: delimiter, omittingEmptySubsequences: false)
        guard fields.count == 5, let address = IPAddress(String(fields[2])),
            let port = UInt16(fields[3])
        else { return nil }
        return "\(address):\(port)"
    }

    private func makeTransaction(
        cmd: PendingCommand, code: Int?, text: String?, dataEndpoint: String?,
        bytesIn: Int, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .ftpCommand: Array(cmd.verb.utf8)
        ]
        if let user = currentUser { buffers[.ftpUser] = Array(user.utf8) }
        if !cmd.argument.isEmpty && (cmd.verb == "RETR" || cmd.verb == "STOR" || cmd.verb == "APPE" || cmd.verb == "DELE") {
            buffers[.ftpFilename] = Array(cmd.argument.utf8)
        }
        if let dataEndpoint {
            buffers[.ftpDataEndpoint] = Array(dataEndpoint.utf8)
        }
        let query = redactedCommand(cmd.verb, cmd.argument)
        let response: String? = code.map { c in
            let t = text ?? ""
            return t.isEmpty ? "\(c)" : "\(c) \(t)"
        }
        let status: Transaction.Status =
            if let code, code >= 200 { code >= 400 ? .error : .ok } else { .unanswered }
        return Transaction(
            type: "ftp",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: cmd.start,
            latency: status != .unanswered ? (now >= cmd.start ? now - cmd.start : .zero) : nil,
            status: status,
            query: query,
            response: response,
            bytesOut: cmd.bytesOut,
            bytesIn: bytesIn,
            buffers: buffers)
    }
}

/// Correlates FTP `PASV`/`EPSV`/`PORT` control-channel expectations with
/// subsequent `ftp-data` TCP connections, linking them to the control flow's
/// UID and streaming the transferred file through `FileHasher` for full
/// SHA-256/MD5 + MIME file carving.
///
/// The control connection reports a transfer once it is over, which is often
/// after the data connection has closed. Such a data connection is held until
/// then, and returned by ``noteControlTransaction(_:at:)``. Call ``flush()`` at
/// the end of a capture for those that no command claimed.
public struct FTPDataChannelTracker: Sendable {
    public struct Configuration: Sendable {
        public var expectationTimeout: Duration
        public var maxExpectedChannels: Int
        /// Whether transferred files get an MD5 as well as a SHA-256. When
        /// off, ``FileObject/md5`` is empty.
        public var computesMD5: Bool

        public init(
            expectationTimeout: Duration = .seconds(60),
            maxExpectedChannels: Int = 4096,
            computesMD5: Bool = true
        ) {
            self.expectationTimeout = expectationTimeout
            self.maxExpectedChannels = max(1, maxExpectedChannels)
            self.computesMD5 = computesMD5
        }
    }

    private struct Expectation: Sendable {
        var controlUID: String?
        var filename: String?
        var isUpload: Bool
        var createdAt: Duration
    }

    private struct ActiveTransfer: Sendable {
        let id: TCPConnectionID
        /// The endpoint the control connection named.
        let endpoint: FlowEndpoint
        var controlUID: String?
        var filename: String?
        var isUpload: Bool
        let start: Duration
        var hasher: FileHasher
        var bytesOut = 0
        var bytesIn = 0
        /// The command that used the connection is known.
        var isClaimed = false
        var end: Duration?

        mutating func claim(filename: String?, isUpload: Bool, controlUID: String?) {
            isClaimed = true
            self.isUpload = isUpload
            if let filename { self.filename = filename }
            if let controlUID { self.controlUID = controlUID }
        }

        mutating func receive(_ data: Data, from direction: StreamDirection) {
            if direction == .clientToServer {
                bytesOut += data.count
            } else {
                bytesIn += data.count
            }
            hasher.update(data)
        }
    }

    private let configuration: Configuration
    private var expected = LRUMap<FlowEndpoint, Expectation>()
    private var active: [TCPConnectionID: ActiveTransfer] = [:]
    private var activeByEndpoint: [FlowEndpoint: TCPConnectionID] = [:]
    /// Closed connections whose command is still to be reported.
    private var held = LRUMap<FlowEndpoint, ActiveTransfer>()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var expectedChannelCount: Int { expected.count }
    public var activeTransferCount: Int { active.count }

    /// Inspects an FTP control transaction for `PASV`/`EPSV`/`PORT`/`EPRT` or
    /// `RETR`/`STOR` data-channel metadata and records the expectation. Returns
    /// the `"ftp-data"` transaction of a connection that closed before.
    @discardableResult
    public mutating func noteControlTransaction(
        _ transaction: Transaction, at now: Duration
    ) -> [Transaction] {
        guard transaction.type == "ftp",
            let raw = transaction.bufferText(.ftpDataEndpoint),
            let endpoint = Self.parseEndpoint(raw)
        else { return [] }

        let cmd = transaction.bufferText(.ftpCommand)?.uppercased()
        let filename = transaction.bufferText(.ftpFilename)
        let isUpload = (cmd == "STOR" || cmd == "APPE" || cmd == "STOU")

        if let cmd, FTPConnectionAnalyzer.transferCommands.contains(cmd) {
            if var transfer = held.remove(endpoint) {
                transfer.claim(filename: filename, isUpload: isUpload, controlUID: transaction.uid)
                return [finalize(transfer, at: transfer.end ?? now)]
            }
            if let id = activeByEndpoint[endpoint], active[id]?.isClaimed == false {
                active[id]?.claim(
                    filename: filename, isUpload: isUpload, controlUID: transaction.uid)
                return []
            }
            // Without a name there is nothing to add to an expectation.
            if filename == nil { return [] }
        }

        if var existing = expected[endpoint] {
            if let uid = transaction.uid { existing.controlUID = uid }
            if let filename { existing.filename = filename }
            if cmd == "STOR" || cmd == "APPE" { existing.isUpload = true }
            if cmd == "RETR" { existing.isUpload = false }
            existing.createdAt = now
            expected.upsert(endpoint, value: existing)
            return []
        }

        // Sweep expired expectations before inserting.
        let timeout = configuration.expectationTimeout
        _ = expected.removeAll { now - $0.createdAt > timeout }
        if expected.count >= configuration.maxExpectedChannels {
            _ = expected.popLRU()
        }
        expected.upsert(
            endpoint,
            value: Expectation(
                controlUID: transaction.uid,
                filename: filename,
                isUpload: isUpload,
                createdAt: now))
        return []
    }

    /// Processes a TCP stream event, claiming any connection whose server or
    /// client endpoint matches an expected FTP data channel. Returns any
    /// completed `"ftp-data"` transaction (with carved `FileObject`).
    public mutating func observe(
        _ event: TCPStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .opened(let id):
            guard !expected.isEmpty else { return [] }
            var endpoint = id.server
            var matched = expected.remove(endpoint)
            if matched == nil {
                endpoint = id.client
                matched = expected.remove(endpoint)
            }
            guard let exp = matched, now - exp.createdAt <= configuration.expectationTimeout
            else { return [] }
            activeByEndpoint[endpoint] = id
            active[id] = ActiveTransfer(
                id: id,
                endpoint: endpoint,
                controlUID: exp.controlUID,
                filename: exp.filename,
                isUpload: exp.isUpload,
                start: now,
                hasher: FileHasher(computesMD5: configuration.computesMD5),
                isClaimed: exp.filename != nil)
            return []

        case .data(let id, let direction, let data):
            guard !active.isEmpty else { return [] }
            active[id]?.receive(data, from: direction)
            return []

        case .gap:
            return []

        case .closed(let id, _):
            guard !active.isEmpty, var transfer = active.removeValue(forKey: id) else { return [] }
            if activeByEndpoint[transfer.endpoint] == id {
                activeByEndpoint[transfer.endpoint] = nil
            }
            guard !transfer.isClaimed else { return [finalize(transfer, at: now)] }
            // Its command is reported after it, unless that was lost.
            let timeout = configuration.expectationTimeout
            var released = held.removeAll { now - ($0.end ?? now) > timeout }
            if let earlier = held.remove(transfer.endpoint) { released.append(earlier) }
            if held.count >= configuration.maxExpectedChannels, let oldest = held.popLRU()?.value {
                released.append(oldest)
            }
            transfer.end = now
            held.upsert(transfer.endpoint, value: transfer)
            return released.map { finalize($0, at: $0.end ?? now) }
        }
    }

    /// Returns the closed connections that still wait for their command.
    public mutating func flush() -> [Transaction] {
        held.removeAll { _ in true }.map { finalize($0, at: $0.end ?? $0.start) }
            .sorted { $0.start < $1.start }
    }

    /// Returns whether `id` is currently tracked as an FTP data channel.
    public func isTracking(_ id: TCPConnectionID) -> Bool {
        active[id] != nil
    }

    private func finalize(_ transfer: ActiveTransfer, at now: Duration) -> Transaction {
        let file = transfer.hasher.finalize(
            source: "FTP-DATA",
            fromClient: transfer.isUpload)
        var buffers: [TransactionField: [UInt8]] = [:]
        if let name = transfer.filename { buffers[.ftpFilename] = Array(name.utf8) }
        if let controlUID = transfer.controlUID {
            buffers[.ftpControlUID] = Array(controlUID.utf8)
        }
        var tx = Transaction(
            type: "ftp-data",
            transport: .tcp,
            client: transfer.id.client,
            server: transfer.id.server,
            start: transfer.start,
            latency: now >= transfer.start ? now - transfer.start : .zero,
            status: .ok,
            query: transfer.filename ?? (transfer.isUpload ? "STOR" : "RETR"),
            response: file.map { "\($0.totalBytes) bytes" },
            bytesOut: transfer.bytesOut,
            bytesIn: transfer.bytesIn,
            buffers: buffers)
        if let file { tx.files = [file] }
        return tx
    }

    private static func parseEndpoint(_ text: String) -> FlowEndpoint? {
        guard let lastColon = text.lastIndex(of: ":"),
            let port = UInt16(text[text.index(after: lastColon)...])
        else { return nil }
        var host = String(text[..<lastColon])
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        guard let ip = IPAddress(host) else { return nil }
        return FlowEndpoint(address: ip, port: port)
    }
}
