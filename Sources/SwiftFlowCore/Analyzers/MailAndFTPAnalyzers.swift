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
public struct SMTPConnectionAnalyzer: UpgradableAnalyzer, FileCarvingAnalyzer {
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
        var details = ProtocolDetails()
        /// The header of a message.
        var facts = ProtocolFacts()
        var files: [FileObject] = []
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
    private var message: MailCapture?
    private let fileOptions: FileOptions
    private var later = ProtocolDetails()
    /// Part of the message is missing, which may include its end.
    private var bodyEndMayBeLost = false
    private var possibleContent: PossibleContent?
    /// Message bytes still to come after a `BDAT` command (RFC 3030).
    private var chunkBytesRemaining = 0
    /// The server asked for more credentials (`334`), so the client's next
    /// line is an answer, not a command.
    private var expectingAuthResponse = false
    private var logins: NTLMLogins
    private var envelope = Envelope()
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    static let service = "smtp"
    var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.init(connection: connection, keyLog: keyLog, fileOptions: true)
    }

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, keyLog: nil, fileOptions: fileOptions)
    }

    init(connection: TCPConnectionID, keyLog: SSLKeyLog?, fileOptions: FileOptions) {
        self.id = connection
        self.keyLog = keyLog
        self.fileOptions = fileOptions
        logins = NTLMLogins(carrier: "smtp", client: connection.client, server: connection.server)
    }

    public var connectionDetails: ProtocolDetails {
        mutating get { later.adding(upgradedTLS?.connectionDetails ?? ProtocolDetails()) }
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {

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
            message?.lose()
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
        } + [logins.finish()].compactMap { $0 }
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        // Whatever follows STARTTLS is left for the TLS analyzer until the
        // server answers.
        while !clientBuffer.isEmpty, pending.last?.verb != "STARTTLS" {
            if chunkBytesRemaining > 0 {
                let skipped = min(chunkBytesRemaining, clientBuffer.count)
                message?.append(clientBuffer.unread.prefix(skipped))
                clientBuffer.removeFirst(skipped)
                chunkBytesRemaining -= skipped
                if chunkBytesRemaining == 0, isLastChunk {
                    isLastChunk = false
                    var commands = pending
                    finishMessage { commands.modifyLast($0) }
                    pending = commands
                }
                continue
            }
            if expectingAuthResponse {
                guard let line = clientBuffer.takeLine() else { break }
                expectingAuthResponse = false
                if line.first == UInt8(ascii: "*"), line.count <= 3 {
                    pending.modifyFirst { $0.details.add("auth", "cancelled") }
                } else if let unfinished = logins.ask(line: String(decoding: line, as: UTF8.self), at: now) {
                    out.append(unfinished)
                }
                continue
            }
            if inDataBody {
                // Wait for `<CRLF>.<CRLF>` or leading `.<CRLF>`.
                guard let line = clientBuffer.takeLine() else { break }
                if Self.isLoneDot(line) {
                    inDataBody = false
                    bodyEndMayBeLost = false
                    var command = PendingCommand(
                        verb: "DATA_END", argument: "", start: now, bytesOut: line.count, envelope: envelope)
                    finishMessage { $0(&command) }
                    pending.append(command)
                } else {
                    if message == nil { message = MailCapture(fileOptions: fileOptions) }
                    message?.append(line: line)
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
                    message = MailCapture(fileOptions: fileOptions)
                    message?.lose()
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
            case "AUTH":
                if let unfinished = logins.ask(line: arg, at: now) { out.append(unfinished) }
            case "RSET":
                envelope.mailFrom = nil
                envelope.rcptTo.removeAll()
            case "BDAT":
                let words = arg.split(separator: " ")
                chunkBytesRemaining = words.first.flatMap { Int($0) }.map { max(0, $0) } ?? 0
                isLastChunk = words.dropFirst().first?.uppercased() == "LAST"
                if message == nil { message = MailCapture(fileOptions: fileOptions) }
            default:
                break
            }

            var command = PendingCommand(
                verb: verb, argument: arg, start: now, bytesOut: consumed, envelope: envelope)
            if verb == "MAIL" || verb == "RCPT", let end = arg.lastIndex(of: ">") {
                command.details.add("parameter", arg[arg.index(after: end)...].split(separator: " ").lazy.map(String.init))
            }
            if verb == "BDAT", chunkBytesRemaining == 0, isLastChunk {
                isLastChunk = false
                finishMessage { $0(&command) }
            }
            pending.append(command)
        }
        return out
    }

    /// Whether the chunk that is arriving ends the message.
    private var isLastChunk = false

    /// Gives what the message says to the command that `apply` finds.
    private mutating func finishMessage(_ apply: ((inout PendingCommand) -> Void) -> Void) {
        guard let content = message?.finish(source: "SMTP", fromClient: true) else { return }
        message = nil
        apply {
            $0.files = content.files
            $0.details.add(content.details)
            $0.facts = content.facts
        }
    }

    /// Notes the extensions that a server offers, and codes of more detail.
    private mutating func note(_ code: Int, _ text: String) {
        let command = pending.first
        var details = ProtocolDetails()
        if command?.verb == "EHLO", code == 250 { details.add("offer", text) }
        let enhanced = text.prefix { $0 != " " }
        if enhanced.count >= 5, enhanced.count <= 11, let first = enhanced.first, "245".contains(first),
            enhanced.split(separator: ".", omittingEmptySubsequences: false).count == 3,
            enhanced.allSatisfy({ $0.isNumber || $0 == "." })
        {
            details.add("enhancedCode", String(enhanced))
        }
        if code == 334 {
            details.add("auth", "challenge")
            details.add("code", "334")
        }
        if !details.isEmpty { pending.modifyFirst { $0.details.add(details) } }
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
            note(code, text)
            if isMultiline { continue }
            if pending.isEmpty { later.add("smtp.code", "\(code)") }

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
                logins.challenge(line: text, at: now)
                continue  // the exchange ends with a later reply
            }
            guard var cmd = pending.removeFirst() else { continue }
            let login = cmd.verb == "AUTH" ? logins.end(isOK: code < 400, code: "\(code)", at: now) : nil
            if login != nil { cmd.details.add("auth", "ntlm") }
            defer { if let login { out.append(login) } }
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
            buffers: buffers, details: cmd.details, files: cmd.files, facts: cmd.facts.isEmpty ? [] : [cmd.facts])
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
public struct IMAPConnectionAnalyzer: UpgradableAnalyzer, FileCarvingAnalyzer {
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
        /// The message in the literal that is arriving, and whether that is all
        /// of it.
        private var message: MailCapture?
        private var isWhole = false
        private var isAppending = false
        /// The messages, and the other parts of lines with literals, since the
        /// last call of ``take()``.
        private var finished: [(MailCapture, isWhole: Bool)] = []
        private var lines: [Data] = []
        let fileOptions: FileOptions

        init(fileOptions: FileOptions) { self.fileOptions = fileOptions }

        mutating func take() -> (messages: [(MailCapture, isWhole: Bool)], lines: [Data]) {
            guard !finished.isEmpty || !lines.isEmpty else { return ([], []) }
            defer {
                finished = []
                lines = []
            }
            return (finished, lines)
        }

        /// Whether the literal after `text` is a message, or the header of one.
        private mutating func startMessage(after text: Data) {
            let end = String(decoding: text.suffix(256), as: UTF8.self).uppercased()
                .trimmingCharacters(in: CharacterSet(charactersIn: " ~(")) 
            isWhole = end.hasSuffix("BODY[]") || end.hasSuffix(" RFC822") || end.hasSuffix("(RFC822") || isAppending
            let isHeader = end.contains("BODY[HEADER") && end.hasSuffix("]") || end.hasSuffix("RFC822.HEADER")
            message = isWhole || isHeader ? MailCapture(fileOptions: fileOptions) : nil
        }

        /// The other side answered the command instead of asking for the
        /// bytes, so they will not come.
        mutating func cancelIfWaiting() {
            guard awaitsPermission else { return }
            awaitsPermission = false
            lineContinues = false
            bytesRemaining = 0
            message = nil
        }

        /// Skips literal bytes and the rest of the line that held them.
        /// Returns `false` when more data is needed to get past it.
        mutating func skip(in buffer: inout ByteQueue) -> Bool {
            while lineContinues {
                let skipped = min(bytesRemaining, buffer.count)
                if !buffer.isEmpty { awaitsPermission = false }
                message?.append(buffer.unread.prefix(skipped))
                buffer.removeFirst(skipped)
                bytesRemaining -= skipped
                guard bytesRemaining == 0 else { return false }
                let rest = buffer.unread
                guard let lineFeed = rest.firstIndex(of: 0x0A) else { return false }
                if let message { finished.append((message, isWhole)) }
                message = nil
                if lines.count < 64 { lines.append(Data(rest[..<lineFeed])) }
                note(line: rest[..<lineFeed])
                buffer.removeFirst(lineFeed - rest.startIndex + 1)
            }
            return true
        }

        /// Records whether `line` ends by announcing a literal.
        mutating func note(line: Data, isAppend: Bool? = nil) {
            if let isAppend { isAppending = isAppend }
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
            startMessage(after: text[..<open])
            awaitsPermission = !isNonSynchronizing
        }

        mutating func noteGap(_ length: Int) {
            bytesRemaining = max(0, bytesRemaining - length)
            message?.lose()
            awaitsPermission = false
        }
    }

    private struct PendingCommand: Sendable {
        let tag: String
        /// The place in the order of commands. Several can arrive at once.
        let number: Int
        let command: String
        let arguments: String
        let start: Duration
        let bytesOut: Int
        var details = ProtocolDetails()
        var files: [FileObject] = []
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var clientLiteral: LiteralState
    private var serverLiteral: LiteralState
    /// The command that last announced a literal.
    private var literalTag: String?
    private var pendingByTag: [String: PendingCommand] = [:]
    private var commandCount = 0
    static let service = "imap"
    var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536
    /// What the server said without a command to answer.
    private var later = ProtocolDetails()
    private var logins: NTLMLogins
    /// The command whose login goes on, once the server asked for more.
    private var loginTag: String?

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.init(connection: connection, keyLog: keyLog, fileOptions: true)
    }

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, keyLog: nil, fileOptions: fileOptions)
    }

    init(connection: TCPConnectionID, keyLog: SSLKeyLog?, fileOptions: FileOptions) {
        self.id = connection
        self.keyLog = keyLog
        clientLiteral = LiteralState(fileOptions: fileOptions)
        serverLiteral = LiteralState(fileOptions: fileOptions)
        logins = NTLMLogins(carrier: "imap", client: connection.client, server: connection.server)
    }

    public var connectionDetails: ProtocolDetails {
        mutating get { later.adding(upgradedTLS?.connectionDetails ?? ProtocolDetails()) }
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            var unfinished: [Transaction] = []
            // Whatever follows STARTTLS is left for the TLS analyzer until the
            // server answers.
            while !clientBuffer.isEmpty,
                !pendingByTag.values.contains(where: { $0.command == "STARTTLS" }),
                clientLiteral.skip(in: &clientBuffer)
            {
                if loginTag != nil {
                    // The next step of a login is a line of its own.
                    guard let line = clientBuffer.takeLine() else { break }
                    loginTag = nil
                    if let login = logins.ask(line: String(decoding: line, as: UTF8.self), at: now) { unfinished.append(login) }
                    continue
                }
                guard let msg = IMAPFramer.parse(clientBuffer.unread) else {
                    if clientBuffer.removeLine() { continue }
                    break
                }
                noteClientLiterals()
                clientLiteral.note(
                    line: clientBuffer.unread.prefix(msg.bytesConsumed), isAppend: msg.commandOrStatus == "APPEND")
                clientBuffer.removeFirst(msg.bytesConsumed)
                literalTag = msg.tag
                guard !msg.isUntagged && !msg.isContinuation else { continue }
                if pendingByTag.count < 256 {
                    commandCount += 1
                    var command = PendingCommand(
                        tag: msg.tag,
                        number: commandCount,
                        command: msg.commandOrStatus,
                        arguments: msg.arguments,
                        start: now,
                        bytesOut: msg.bytesConsumed)
                    if msg.commandOrStatus == "AUTHENTICATE", msg.arguments.contains(" ") {
                        command.details.add("auth", "initial-response")
                        if let login = logins.ask(line: msg.arguments, at: now) { unfinished.append(login) }
                    }
                    pendingByTag[msg.tag] = command
                }
            }
            noteClientLiterals()
            return unfinished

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
                noteServerLiterals()
                if msg.isContinuation, let command = pendingByTag.values.first(where: { $0.command == "AUTHENTICATE" }) {
                    loginTag = command.tag
                    if logins.isOpen {
                        logins.challenge(
                            line: String(decoding: serverBuffer.unread.prefix(msg.bytesConsumed), as: UTF8.self), at: now)
                    }
                }
                serverLiteral.note(line: serverBuffer.unread.prefix(msg.bytesConsumed))
                serverBuffer.removeFirst(msg.bytesConsumed)
                if msg.isUntagged { note(untagged: msg) }
                if msg.isUntagged || msg.isContinuation { continue }
                if msg.tag == literalTag { clientLiteral.cancelIfWaiting() }
                guard let cmd = pendingByTag.removeValue(forKey: msg.tag) else { continue }
                let ok = msg.commandOrStatus == "OK"
                var details = cmd.details
                details.add("code", bracketedCode(msg.arguments))
                var login: Transaction?
                if cmd.command == "AUTHENTICATE" {
                    loginTag = nil
                    login = logins.end(isOK: ok, code: msg.commandOrStatus, at: now)
                    if login != nil { details.add("auth", "ntlm") }
                }
                defer { if let login { out.append(login) } }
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
                        bytesIn: msg.bytesConsumed,
                        details: details,
                        files: cmd.files))
                if cmd.command == "STARTTLS" && ok {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
            }
            noteServerLiterals()
            return out

        case .gap(.clientToServer, let length):
            clientBuffer.removeAll()
            loginTag = nil
            clientLiteral.noteGap(length)
            return []
        case .gap(.serverToClient, let length):
            serverBuffer.removeAll()
            serverLiteral.noteGap(length)
            return []
        case .closed:
            let out = pendingByTag.values.sorted { $0.number < $1.number }.map { cmd in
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
                    bytesIn: 0,
                    details: cmd.details,
                    files: cmd.files)
            }
            pendingByTag.removeAll()
            return out + [logins.finish()].compactMap { $0 }
        }
    }

    /// Adds facts to the command that the server works on, or to the
    /// connection.
    private mutating func note(_ details: ProtocolDetails, _ files: [FileObject] = [], to tag: String? = nil) {
        guard let tag = tag ?? pendingByTag.values.min(by: { $0.number < $1.number })?.tag, pendingByTag[tag] != nil
        else { return later.add(details.prefixed("imap.")) }
        pendingByTag[tag]!.details.add(details)
        if pendingByTag[tag]!.files.count < 256 { pendingByTag[tag]!.files += files }
    }

    private mutating func noteClientLiterals() {
        for (message, _) in clientLiteral.take().messages {
            let content = message.finish(source: "IMAP", fromClient: true)
            note(content.details, content.files, to: literalTag)
        }
    }

    private mutating func noteServerLiterals() {
        let (messages, lines) = serverLiteral.take()
        for (message, isWhole) in messages {
            let content = message.finish(source: "IMAP", fromClient: false, isWhole: isWhole)
            note(content.details, content.files)
        }
        var details = ProtocolDetails()
        for line in lines { Self.addFetchItems(of: String(decoding: line, as: UTF8.self), to: &details) }
        if !details.isEmpty { note(details) }
    }

    private static let fetchItems = [
        ("FLAGS (", "flags"), ("ENVELOPE (", "envelope"), ("BODYSTRUCTURE (", "structure"), ("BODY (", "structure"),
        ("BODY[HEADER", "headers"), ("RFC822.HEADER", "headers"), ("BODY[] ", "body"), ("RFC822 ", "body"),
        ("]<", "partial"), ("BODY[TEXT] ", "text"), ("BINARY[", "binary"), ("MODSEQ (", "modseq"),
    ]
    private static func addFetchItems(of text: String, to details: inout ProtocolDetails) {
        for (mark, name) in fetchItems where text.contains(mark) { details.add("fetch", name) }
    }

    private mutating func note(untagged message: IMAPMessage) {
        var details = ProtocolDetails()
        let words = message.arguments.split(separator: " ", maxSplits: 1)
        // A number comes before its name, as in `3 EXISTS`.
        let isCounted = Int(message.commandOrStatus) != nil
        let name = isCounted ? words.first.map { $0.uppercased() } ?? "" : message.commandOrStatus
        details.add("untagged", name)
        switch name {
        case "OK", "NO", "BAD", "BYE", "PREAUTH": details.add("code", bracketedCode(message.arguments))
        case "FETCH": Self.addFetchItems(of: message.arguments, to: &details)
        case "ENABLED": details.add("enabled", message.arguments.split(separator: " ").lazy.map(String.init))
        case "LIST":
            for use in ["All", "Archive", "Drafts", "Flagged", "Junk", "Sent", "Trash"]
            where message.arguments.prefix(256).contains("\\\(use)") {
                details.add("mailboxUse", use)
            }
        default: break
        }
        note(details)
    }
}

/// Per-connection POP3 analyzer (RFC 1939) with `STLS` handoff to TLS.
public struct POP3ConnectionAnalyzer: UpgradableAnalyzer, FileCarvingAnalyzer {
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
    /// A reply of several lines. It is reported once it is complete.
    private struct LongReply: Sendable {
        let command: PendingCommand
        let text: String
        let time: Duration
        var bytes: Int
        var details: ProtocolDetails
        var message: MailCapture?
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var greetingSeen = false
    private let fileOptions: FileOptions
    private var longReply: LongReply?
    private var inMultilineResponse: Bool { longReply != nil }
    /// Part of a multi-line response is missing, which may include its end.
    private var responseEndMayBeLost = false
    /// The server may have asked for credentials in bytes that were lost.
    private var mayBeSendingCredentials = false
    /// The server asked for more credentials (`+ `), so the client's next
    /// line is an answer, not a command.
    private var expectingAuthResponse = false
    private var logins: NTLMLogins
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    static let service = "pop3"
    var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.init(connection: connection, keyLog: keyLog, fileOptions: true)
    }

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, keyLog: nil, fileOptions: fileOptions)
    }

    init(connection: TCPConnectionID, keyLog: SSLKeyLog?, fileOptions: FileOptions) {
        self.id = connection
        self.keyLog = keyLog
        self.fileOptions = fileOptions
        logins = NTLMLogins(carrier: "pop3", client: connection.client, server: connection.server)
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {

        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            // Whatever follows STLS is left for the TLS analyzer until the
            // server answers.
            while !clientBuffer.isEmpty, pending.last?.verb != "STLS" {
                if expectingAuthResponse {
                    guard let line = clientBuffer.takeLine() else { break }
                    expectingAuthResponse = false
                    if let login = logins.ask(line: String(decoding: line, as: UTF8.self), at: now) { out.append(login) }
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
                    out += endLongReply(isWhole: false)
                }
                if verb == "AUTH", let login = logins.ask(line: arg, at: now) { out.append(login) }
                pending.append(
                    PendingCommand(verb: verb, argument: arg, start: now, bytesOut: consumed))
            }
            return out

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                if inMultilineResponse {
                    guard let line = serverBuffer.takeLine() else { break }
                    longReply!.bytes += line.count
                    if SMTPConnectionAnalyzer.isLoneDot(line) {
                        responseEndMayBeLost = false
                        out += endLongReply(isWhole: true)
                    } else if longReply!.message != nil {
                        longReply!.message!.append(line: line)
                    } else if longReply!.command.verb == "CAPA" || longReply!.command.verb == "AUTH" {
                        let text = String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                        longReply!.details.add(longReply!.command.verb == "CAPA" ? "capability" : "mechanism", text)
                    }
                    continue
                }
                guard let msg = POP3Framer.parse(serverBuffer.unread) else {
                    let isContinuation =
                        serverBuffer.unread.first == UInt8(ascii: "+")
                        && pending.first?.verb == "AUTH"
                    guard let line = serverBuffer.takeLine() else { break }
                    if isContinuation {
                        expectingAuthResponse = true
                        logins.challenge(line: String(decoding: line, as: UTF8.self), at: now)
                    }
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
                let isLong =
                    switch cmd.verb {
                    case "RETR", "TOP", "CAPA": ok
                    // With a message number or a mechanism, these answer on one line.
                    case "LIST", "UIDL", "AUTH": ok && cmd.argument.isEmpty
                    default: false
                    }
                let prefix = ok ? "+OK" : "-ERR"
                var reply = LongReply(
                    command: cmd, text: text.isEmpty ? prefix : "\(prefix) \(text)", time: now, bytes: consumed,
                    details: ProtocolDetails())
                reply.details.add("code", bracketedCode(text))
                let login = cmd.verb == "AUTH" ? logins.end(isOK: ok, code: prefix, at: now) : nil
                if login != nil { reply.details.add("auth", "ntlm") }
                defer { if let login { out.append(login) } }
                if isLong {
                    if cmd.verb == "RETR" || cmd.verb == "TOP" { reply.message = MailCapture(fileOptions: fileOptions) }
                    longReply = reply
                } else {
                    out.append(transaction(reply, ok ? .ok : .error))
                }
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
            longReply?.message?.lose()
            if pending.last?.verb == "AUTH" { mayBeSendingCredentials = true }
            return unanswered()
        case .closed:
            return endLongReply(isWhole: false) + unanswered() + [logins.finish()].compactMap { $0 }
        }
    }

    private mutating func endLongReply(isWhole: Bool) -> [Transaction] {
        guard var reply = longReply else { return [] }
        longReply = nil
        if !isWhole { reply.message?.lose() }
        let content = reply.message?.finish(
            source: "POP3", fromClient: false, isWhole: reply.command.verb == "RETR")
        if let content { reply.details.add(content.details) }
        return [transaction(reply, .ok, files: content?.files ?? [])]
    }

    private func transaction(
        _ reply: LongReply, _ status: Transaction.Status, files: [FileObject] = []
    ) -> Transaction {
        let command = reply.command
        return Transaction(
            type: "pop3", transport: .tcp, client: id.client, server: id.server, start: command.start,
            latency: max(.zero, reply.time - command.start), status: status,
            query: redactedCommand(command.verb, command.argument), response: reply.text,
            bytesOut: command.bytesOut, bytesIn: reply.bytes, details: reply.details, files: files)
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
public struct FTPConnectionAnalyzer: ProtocolAnalyzer, UpgradableAnalyzer {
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
    private var later = ProtocolDetails()
    private var currentUser: String?
    private var lastDataEndpoint: String?
    private var pending = ReplyQueue<PendingCommand>(capacity: 256)
    /// The code of the multi-line reply being read; it ends at a line with
    /// the same code and no hyphen (RFC 959 §4.2).
    private var multilineCode: Int?
    /// What the server said first about the transfer it answers now.
    private var preliminary: PreliminaryReply?
    static let service = "ftp"
    var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 65_536

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    public var connectionDetails: ProtocolDetails {
        mutating get { later.adding(upgradedTLS?.connectionDetails ?? ProtocolDetails()) }
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {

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
                if pending.isEmpty { later.add("ftp.code", "\(code)") }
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
                        dataEndpoint: ep, bytesIn: consumed + (first?.bytes ?? 0), first: first, at: now))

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
                bytesIn: first?.bytes ?? 0, first: nil, at: now)
        }
    }

    /// The endpoint in the argument of `EPRT`, such as `|2|2001:db8::1|5282|`
    /// (RFC 2428 §2).
    private static let guests: Set<String> = ["anonymous", "ftp", "ftpuser", "guest"]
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
        bytesIn: Int, first: PreliminaryReply?, at now: Duration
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
        var details = ProtocolDetails()
        details.add("preliminary", first.map { String($0.code) })
        var facts = ProtocolFacts()
        facts.add("command", cmd.verb)
        // Without an account, people give any text or their address.
        let isGuest = currentUser.map { Self.guests.contains($0.lowercased()) } ?? false
        if cmd.verb != "PASS" || isGuest { facts.add("argument", cmd.argument) }
        facts.add("code", number: code)
        facts.add("reply", text)
        facts.add("preliminaryReply", first?.text)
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
            buffers: buffers,
            details: details,
            facts: [facts])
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
///
/// ``FlowEngine`` has one of its own; see ``FlowEngine/Configuration/ftpData``.
public struct FTPDataChannelTracker: Sendable {
    public struct Configuration: Sendable {
        public var expectationTimeout: Duration
        public var maxExpectedChannels: Int
        /// What to do with the files. ``FlowEngine`` takes this from its
        /// ``AnalyzerRegistry``.
        public var fileOptions: FileOptions

        public init(
            expectationTimeout: Duration = .seconds(60),
            maxExpectedChannels: Int = 4096,
            fileOptions: FileOptions = FileOptions()
        ) {
            self.expectationTimeout = expectationTimeout
            self.maxExpectedChannels = max(1, maxExpectedChannels)
            self.fileOptions = fileOptions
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
        /// The flow of the data connection itself.
        var uid: String?
        /// The command, for a listing that has no file name.
        var command: String?
        /// Bytes are missing, so the file has no known hash.
        var isBroken = false
        /// The content is inside TLS, and no key log opens it.
        var isSealed = false

        mutating func claim(filename: String?, isUpload: Bool, controlUID: String?, command: String?) {
            isClaimed = true
            self.command = command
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
                transfer.claim(filename: filename, isUpload: isUpload, controlUID: transaction.uid,
                    command: transaction.query)
                return [finalize(transfer, at: transfer.end ?? now)]
            }
            if let id = activeByEndpoint[endpoint], active[id]?.isClaimed == false {
                active[id]?.claim(
                    filename: filename, isUpload: isUpload, controlUID: transaction.uid,
                    command: transaction.query)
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
    /// - Parameter uid: the flow of the connection, for its transaction.
    public mutating func observe(
        _ event: TCPStreamEvent,
        at now: Duration,
        uid: String? = nil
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
                hasher: FileHasher(fileOptions: configuration.fileOptions),
                isClaimed: exp.filename != nil,
                uid: uid)
            return []

        case .data(let id, let direction, let data):
            guard !active.isEmpty else { return [] }
            active[id]?.receive(data, from: direction)
            return []

        case .gap(let id, _, let count):
            if !active.isEmpty {
                active[id]?.isBroken = true
                active[id]?.hasher.lose(count)
            }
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

    /// Notes encrypted bytes, whose content stays unknown.
    mutating func noteSealed(_ id: TCPConnectionID, _ direction: StreamDirection, _ count: Int) {
        active[id]?.isSealed = true
        if direction == .clientToServer {
            active[id]?.bytesOut += count
        } else {
            active[id]?.bytesIn += count
        }
    }

    private func finalize(_ transfer: ActiveTransfer, at now: Duration) -> Transaction {
        var file = transfer.isSealed ? nil : transfer.hasher.finalize(
            source: "FTP-DATA",
            // A server that connects by itself is the client of its connection.
            fromClient: transfer.bytesOut > 0)
        file?.name = transfer.filename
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
            query: transfer.filename ?? transfer.command ?? (transfer.isUpload ? "STOR" : "RETR"),
            response: transfer.isSealed ? nil : "\(transfer.hasher.totalBytes) bytes",
            bytesOut: transfer.bytesOut,
            bytesIn: transfer.bytesIn,
            uid: transfer.uid,
            buffers: buffers)
        if let file { tx.files = [file] }
        if transfer.isSealed { tx.details.add("protection", "TLS") }
        if transfer.isBroken { tx.details.add("content", "incomplete") }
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

/// Reads the connection of one FTP transfer for the tracker: the content as it
/// is, or what a key log finds inside TLS. Nothing else looks at the content,
/// which may resemble any protocol.
struct FTPDataAnalyzer: ProtocolAnalyzer {
    static let defaultPorts: [UInt16] = []
    static func matchesContent(_ data: Data) -> Bool { false }

    enum Part: Sendable {
        case content(StreamDirection, Data)
        case sealed(StreamDirection, Int)
        case gap(StreamDirection, Int)
    }

    private var tls: TLSConnectionAnalyzer?
    private var isStarted = false
    private var hasContent = false
    private var sealed: [(StreamDirection, Int)] = []
    private var parts: [Part] = []

    init(connection: TCPConnectionID) {}
    /// `tls` takes the connection over if it starts with a ClientHello.
    init(tls: TLSConnectionAnalyzer?) {
        self.tls = tls
        self.tls?.keepsContents()
    }

    var connectionDetails: ProtocolDetails {
        mutating get { tls?.connectionDetails ?? ProtocolDetails() }
    }

    mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        if !isStarted, case .data(_, let data) = event {
            isStarted = true
            if !TLSConnectionAnalyzer.claims(data) { tls = nil }
        }
        guard tls != nil else {
            switch event {
            case .data(let direction, let data): parts.append(.content(direction, data))
            case .gap(let direction, let count): parts.append(.gap(direction, count))
            case .closed: break
            }
            return []
        }
        let transactions = tls!.handle(event, at: now)
        for inside in tls!.takeContents() {
            switch inside {
            case .data(let direction, let data):
                hasContent = true
                parts.append(.content(direction, data))
            case .gap(let direction, let count): parts.append(.gap(direction, count))
            case .closed: break
            }
        }
        switch event {
        case .data(let direction, let data): if !hasContent, sealed.count < 64 { sealed.append((direction, data.count)) }
        case .gap(let direction, let count): parts.append(.gap(direction, count))
        case .closed: if !hasContent, !tls!.opensContents { parts += sealed.map { .sealed($0.0, $0.1) } }
        }
        return transactions
    }

    mutating func takeParts() -> [Part] {
        defer { parts = [] }
        return parts
    }
}
