import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Remote terminals without encryption: Telnet, rlogin and rsh.
// ─────────────────────────────────────────────────────────────────────

extension TerminalLogin.Attempt {
    fileprivate func transaction(
        _ type: String, _ id: TCPConnectionID, bytes: (out: Int, in: Int), _ buffers: [TransactionField: [UInt8]],
        _ details: ProtocolDetails, at now: Duration
    ) -> Transaction {
        var (buffers, details) = (buffers, details)
        if let user { buffers[.loginUser] = Array(user.utf8) }
        if hasPassword { details.add("method", "password") }
        details.add("message", message)
        let isAnswered = result != .unanswered
        return Transaction(
            type: type, transport: .tcp, client: id.client, server: id.server, start: min(start, now),
            latency: isAnswered ? now - min(start, now) : nil,
            status: result == .accepted ? .ok : isAnswered ? .error : .unanswered,
            query: user.map { "LOGIN \($0)" } ?? "LOGIN",
            response: isAnswered ? (result == .accepted ? "accepted" : "refused") : nil, bytesOut: bytes.out,
            bytesIn: bytes.in, buffers: buffers, details: details)
    }
}

// MARK: - Telnet (TCP/23)

/// Reports the logins of a Telnet connection with their results, or the connection as a whole
/// if it has none. The details tell the options that both sides use.
///
/// What a user types after the login is not read, and passwords are never kept.
public struct TelnetConnectionAnalyzer: UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [23]
    static let service = "telnet"

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    var upgradedTLS: TLSConnectionAnalyzer?
    private var client = TelnetReader()
    private var server = TelnetReader()
    private var login = TerminalLogin()
    private var buffers: [TransactionField: [UInt8]] = [:]
    private var details = ProtocolDetails()
    /// The name that the client gives with an option.
    private var user: String?
    private var start: Duration?
    private var bytes = (out: 0, in: 0)
    private var hasOptions = false
    private var hasReported = false
    private var isEncrypted = false
    /// Both sides have to say that TLS follows.
    private var startsTLS: Set<StreamDirection> = []
    private static let startTLS = TelnetOption(rawValue: 46)

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) { (id, self.keyLog) = (connection, keyLog) }

    public static func matchesContent(_ data: Data) -> Bool { TelnetReader.looksLikeTelnet(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    mutating func read(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            if start == nil { start = now }
            if side == .clientToServer { bytes.out += data.count } else { bytes.in += data.count }
            // Nothing is left to learn.
            if isEncrypted || (login.isFinished && hasReported) { return [] }
            if startsTLS.count == 2, data.starts(with: [0x16, 3]) {
                var (own, other) = (ByteQueue(), ByteQueue())
                own.append(data)
                var out: [Transaction] = []
                (client, server) = (TelnetReader(), TelnetReader())
                upgradedTLS =
                    side == .clientToServer
                    ? .takingOver(id, keyLog: keyLog, client: &own, server: &other, at: now, into: &out)
                    : .takingOver(id, keyLog: keyLog, client: &other, server: &own, at: now, into: &out)
                return out
            }
            var out: [Transaction] = []
            for item in side == .clientToServer ? client.read(data) : server.read(data) {
                out += read(item, side, at: now)
                if isEncrypted { break }
            }
            return out
        case .gap(let side, _):
            if side == .clientToServer { client.reset() } else { server.reset() }
            return []
        case .closed:
            let out = report(login.finish(), at: now)
            guard !hasReported, hasOptions || login.hasAsked, let start else { return out }
            hasReported = true
            return out + [
                Transaction(
                    type: "telnet", transport: .tcp, client: id.client, server: id.server, start: start, latency: nil,
                    status: .ok, query: "SESSION", response: nil, bytesOut: bytes.out, bytesIn: bytes.in,
                    buffers: fields, details: details)
            ]
        }
    }

    private var fields: [TransactionField: [UInt8]] {
        var all = buffers
        if let user { all[.loginUser] = Array(user.utf8) }
        return all
    }

    private mutating func report(_ attempts: [TerminalLogin.Attempt], at now: Duration) -> [Transaction] {
        attempts.map { attempt in
            hasReported = true
            defer { bytes = (0, 0) }
            var attempt = attempt
            // The server asks only for the password if an option told the name.
            attempt.user = attempt.user ?? user
            return attempt.transaction("telnet", id, bytes: bytes, fields, details, at: now)
        }
    }

    private mutating func read(_ item: TelnetItem, _ side: StreamDirection, at now: Duration) -> [Transaction] {
        let isClient = side == .clientToServer
        switch item {
        case .text(let text):
            if isClient {
                login.type(text, at: now)
                return []
            }
            return report(login.show(text, at: now), at: now)
        case .command: return []
        case .negotiation(let verb, let option):
            hasOptions = true
            if verb == .will { details.add(isClient ? "clientOption" : "serverOption", option.description) }
            return []
        case .values(let option, let data):
            hasOptions = true
            if option == Self.startTLS {
                if data.elementsEqual([1]) { startsTLS.insert(side) }
                return []
            }
            return read(TelnetValues(option, data), of: option, isClient, at: now)
        }
    }

    private mutating func read(
        _ values: TelnetValues, of option: TelnetOption, _ isClient: Bool, at now: Duration
    ) -> [Transaction] {
        switch values {
        case .text(let text) where isClient:
            switch option {
            case .terminalType: if buffers[.loginTerminal] == nil { buffers[.loginTerminal] = Array(text.utf8) }
            case .terminalSpeed: details.add("speed", text)
            default: details.add("display", text)
            }
        case .windowSize(let columns, let rows) where isClient: details.add("window", "\(columns)x\(rows)")
        case .environment(let variables) where isClient:
            for variable in variables {
                // The value can be anything, so only the one of the name is told.
                details.add("variable", variable.name)
                if variable.name == "USER", let name = variable.value, !name.isEmpty { user = name }
            }
        case .authenticationName(let name) where isClient: user = name
        case .authentication(let method, let proof) where isClient:
            details.add("authentication", TelnetValues.name(ofAuthentication: method))
            if let place = proof.range(of: Data("NTLMSSP\0".utf8)),
                case .authenticate(let domain, let name?, _, _, _, _)? = NTLMMessage.parse(Data(proof[place.lowerBound...]))
            {
                user = domain.map { $0.isEmpty ? name : "\($0)\\\(name)" } ?? name
            }
        case .authenticationReply(let method, let result) where !isClient:
            guard result == .accepted || result == .rejected, !login.isFinished else { return [] }
            details.add("authentication", TelnetValues.name(ofAuthentication: method))
            return report([login.prove(user, result == .accepted, at: now)], at: now)
        case .encryptionStart:
            details.add("encryption", isClient ? "client" : "server")
            isEncrypted = true
            return report(login.finish(), at: now)
        default: break
        }
        return []
    }
}

// MARK: - rlogin (TCP/513)

/// Reports the logins of an rlogin connection with their results. A server that trusts the
/// host of the client asks for no password.
public struct RloginConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [513]

    private let id: TCPConnectionID
    private var opening: Data? = Data()
    private var login = TerminalLogin()
    private var buffers: [TransactionField: [UInt8]] = [:]
    private var details = ProtocolDetails()
    private var bytes = (out: 0, in: 0)
    private var hasAnswered = false
    /// The start of a message with the size of the window.
    private var window = Data()

    public init(connection: TCPConnectionID) { id = connection }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            bytes.out += data.count
            guard !login.isFinished else { return [] }
            guard let start = opening else {
                login.type(withoutWindow(data), at: now)
                return []
            }
            let all = start + data
            switch RloginRequest.parse(all) {
            case .incomplete: opening = all
            case .malformed: stop()
            case .request(let request):
                opening = nil
                buffers[.loginClientUser] = Array(request.clientUser.utf8)
                buffers[.loginTerminal] = Array(request.terminal.utf8)
                details.add("speed", request.speed)
                login.begin(request.serverUser, at: now)
                login.type(withoutWindow(all.dropFirst(request.bytesConsumed)), at: now)
            }
            return []
        case .data(.serverToClient, let data):
            bytes.in += data.count
            guard opening == nil, !login.isFinished else { return [] }
            // The first byte is zero, or something else before a message about an error.
            let text = hasAnswered ? data : data.dropFirst()
            hasAnswered = true
            return report(login.show(text, at: now), at: now)
        case .gap:
            if opening != nil { stop() }
            return []
        case .closed: return report(login.finish(), at: now)
        }
    }

    private mutating func stop() {
        opening = nil
        _ = login.finish()
    }

    private mutating func report(_ attempts: [TerminalLogin.Attempt], at now: Duration) -> [Transaction] {
        attempts.map {
            defer { bytes = (0, 0) }
            return $0.transaction("rlogin", id, bytes: bytes, buffers, details, at: now)
        }
    }

    /// Takes the messages with the size of the window out of what is typed.
    private mutating func withoutWindow(_ data: Data) -> Data {
        var out = Data()
        for byte in data {
            guard window.count < 4 ? byte == RloginWindow.mark[window.count] : !window.isEmpty else {
                out.append(window)
                window = Data()
                if byte == RloginWindow.mark[0] { window.append(byte) } else { out.append(byte) }
                continue
            }
            window.append(byte)
            guard let size = RloginWindow.parse(window) else { continue }
            details.add("window", "\(size.columns)x\(size.rows)")
            window = Data()
        }
        return out
    }
}

// MARK: - rsh (TCP/514)

/// Reports the command of an rsh connection with the answer of the server. What the command
/// prints is not read.
///
/// Syslog has the same port. Its messages start in another way, and are read as well.
public struct RSHConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [514]
    private static let maxOpening = 65_536
    private static let maxMessage = 1024

    private let id: TCPConnectionID
    private var opening: Data? = Data()
    private var syslog: SyslogConnectionAnalyzer?
    private var request: (value: RemoteShellRequest, start: Duration)?
    private var answer = Data()

    public init(connection: TCPConnectionID) { id = connection }

    /// A port, and then a name with an end that is not text.
    public static func matchesContent(_ data: Data) -> Bool {
        let digits = data.prefix(6).prefix { (0x30...0x39).contains($0) }
        guard !digits.isEmpty, case .request(let request) = RemoteShellRequest.parse(data) else { return false }
        return [request.clientUser, request.serverUser, request.command].allSatisfy { text in
            !text.isEmpty && text.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value != 0xFFFD }
        }
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        if syslog != nil { return syslog!.handle(event, at: now) }
        switch event {
        case .data(.clientToServer, let data):
            guard let start = opening else { return [] }
            let all = start + data
            switch RemoteShellRequest.parse(all, maxLength: Self.maxOpening) {
            case .incomplete: opening = all
            case .malformed: return readSyslog(all, at: now)
            case .request(let request):
                opening = nil
                self.request = (request, now)
            }
            return []
        case .data(.serverToClient, let data):
            guard request != nil else { return [] }
            answer.append(data.prefix(Self.maxMessage - answer.count))
            guard answer.first != 0 else { return finish(.ok, "OK", at: now) }
            guard let end = answer.dropFirst().firstIndex(of: 0x0A) else {
                return answer.count < Self.maxMessage ? [] : refuse(answer, at: now)
            }
            return refuse(answer[..<end], at: now)
        case .gap(let side, _):
            if side == .clientToServer, opening != nil { return readSyslog(Data(), at: now) + syslog!.handle(event, at: now) }
            return []
        case .closed: return answer.isEmpty ? finish(.unanswered, nil, at: now) : refuse(answer, at: now)
        }
    }

    private mutating func readSyslog(_ data: Data, at now: Duration) -> [Transaction] {
        opening = nil
        syslog = SyslogConnectionAnalyzer(connection: id)
        return data.isEmpty ? [] : syslog!.handle(.data(.clientToServer, data), at: now)
    }

    private mutating func refuse(_ message: Data, at now: Duration) -> [Transaction] {
        finish(.error, String(decoding: message.dropFirst(), as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines), at: now)
    }

    private mutating func finish(_ status: Transaction.Status, _ response: String?, at now: Duration) -> [Transaction] {
        guard let (request, start) = request else { return [] }
        self.request = nil
        var details = ProtocolDetails()
        if request.errorPort != nil { details.add("errors", "own connection") }
        return [
            Transaction(
                type: "rsh", transport: .tcp, client: id.client, server: id.server, start: start,
                latency: status == .unanswered ? nil : now - start, status: status, query: request.command,
                response: response, bytesOut: request.bytesConsumed, bytesIn: answer.count,
                buffers: [
                    .loginUser: Array(request.serverUser.utf8), .loginClientUser: Array(request.clientUser.utf8),
                    .loginCommand: Array(request.command.utf8),
                ], details: details)
        ]
    }
}
