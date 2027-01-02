import Foundation
import SwiftPacketCore

/// Reports an RDP connection (TCP 3389) as one transaction: what the client asks for, and
/// how the server answers.
///
/// The transaction comes once everything that can be read has been read. That is after the
/// server's answer if TLS follows, and after the settings of both sides if RDP encrypts the
/// rest itself. The secrets of the TLS connection show those settings too, and the user.
/// The encryption of RDP itself is not opened.
public struct RDPConnectionAnalyzer: ProtocolAnalyzer, UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [3389]
    static let service = "rdp"

    /// What is known so far.
    private struct Session: Sendable {
        let start: Duration
        var cookie: String?
        /// `nil` before the server has answered.
        var latency: Duration?
        /// Only the server's part was seen.
        var isHeadless = false
        var security: RDPSecurityProtocols?
        /// Why there is no session.
        var failure: String?
        var fields: [TransactionField: [UInt8]] = [:]
        var details = ProtocolDetails()
        var facts = ProtocolFacts()
        var certificates: [CertificateInfo] = []
        /// Messages since both sides have sent their settings.
        var later = 0
        var hasServerSettings = false

        mutating func answer(at now: Duration) { latency = latency ?? now - start }
        mutating func set(_ field: TransactionField, _ value: String?) {
            if let value, !value.isEmpty { fields[field] = Array(value.utf8) }
        }
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var client = ByteQueue()
    private var server = ByteQueue()
    private var session: Session?
    private var bytesOut = 0, bytesIn = 0
    /// Nothing more to read.
    private var isDone = false
    /// Deliveries that are not RDP, while nothing else came.
    private var strangers = 0
    /// The login of CredSSP, which comes before RDP's own messages.
    private var login: ServiceLogin?
    /// The server tells in four bytes whether the user may log in.
    private var awaitsAuthorization = false
    private var hasHandshake = false
    var upgradedTLS: TLSConnectionAnalyzer?

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        id = connection
        self.keyLog = keyLog
    }

    public static func matchesContent(_ data: Data) -> Bool { RDPFramer.looksLikeConnectionRequest(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        guard upgradedTLS != nil else { return read(event, at: now) }
        var out = upgradedTLS!.handle(event, at: now)
        if !out.isEmpty { hasHandshake = true }
        for event in upgradedTLS!.takeContents() { out += read(event, at: now) }
        // Without the secrets of this connection, nothing more will come.
        if hasHandshake, !isDone, !upgradedTLS!.opensContents { out += finish() }
        if case .closed = event { out += finish() }
        return out
    }

    mutating func read(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        guard !isDone else { return [] }
        switch event {
        case .data(let side, let data):
            if side == .clientToServer { client.append(data) } else { server.append(data) }
            return drain(side, at: now)
        case .gap(let side, _):
            // Messages start with a packet, so the next delivery can be read again.
            if side == .clientToServer { client.removeAll() } else { server.removeAll() }
            return []
        case .closed: return finish()
        }
    }

    // MARK: Messages

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        let isClient = side == .clientToServer
        while !isDone {
            let bytes = isClient ? client.unread : server.unread
            guard let first = bytes.first else { return [] }
            if first == 0x16, upgradedTLS == nil, session != nil {
                // The answer that leads to TLS was lost, or this is the server's hello.
                return startTLS(at: now)
            }
            if login != nil, first == 0x30 || awaitsAuthorization && !isClient {
                guard let count = readLogin(bytes, isClient: isClient) else { return [] }
                take(count, isClient)
                if session?.failure != nil { return finish() }
                continue
            }
            switch RDPFramer.parse(bytes) {
            case .incomplete: return []
            case .malformed:
                take(bytes.count, isClient)
                strangers += 1
                // Another protocol uses the port.
                if session == nil, strangers > 3 { isDone = true }
                return []
            case .message(let message, let count):
                take(count, isClient)
                let out = handle(message, isClient: isClient, at: now)
                if !out.isEmpty { return out }
            }
        }
        return []
    }

    private mutating func take(_ count: Int, _ isClient: Bool) {
        if isClient {
            client.removeFirst(count)
            bytesOut += count
        } else {
            server.removeFirst(count)
            bytesIn += count
        }
    }

    private mutating func handle(_ message: RDPMessage, isClient: Bool, at now: Duration) -> [Transaction] {
        switch message {
        case .connectionRequest(let request) where isClient:
            guard session == nil else { return [] }
            session = Session(start: now, cookie: request.cookie ?? "")
            note(request)
        case .connectionConfirm(let confirm) where !isClient:
            if session == nil {
                session = Session(start: now)
                session?.isHeadless = true
            }
            guard session?.latency == nil else { return [] }
            session?.answer(at: now)
            return note(confirm, at: now)
        case .clientSettings(let settings) where isClient:
            if session == nil { session = Session(start: now) }
            login = nil
            note(settings)
        case .serverSettings(let settings) where !isClient:
            if session == nil {
                session = Session(start: now)
                session?.isHeadless = true
            }
            session?.answer(at: now)
            session?.hasServerSettings = true
            note(settings)
            // What follows is encrypted, or there is nothing more.
            let isEncrypted = (settings.encryptionMethod ?? 0) != 0 || (settings.encryptionLevel ?? 0) != 0
            if session?.failure != nil || isEncrypted { return finish() }
        case .data(_, true, let data) where isClient && session?.hasServerSettings == true:
            session?.later += 1
            if let info = RDPClientInfo(data) {
                note(info)
                return finish()
            }
            if (session?.later ?? 0) > 64 { return finish() }
        case .disconnect where session?.hasServerSettings == true: return finish()
        default: break
        }
        return []
    }

    private mutating func startTLS(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        if session?.security?.isDisjoint(with: [.tls, .rdsTLS, .rdsAAD]) != false { login = ServiceLogin(ServiceKeys()) }
        session?.facts.add("isTLS", flag: true)
        upgradedTLS = .takingOver(id, keyLog: keyLog, client: &client, server: &server, at: now, into: &out)
        if keyLog == nil { out = finish() + out }
        return out
    }

    // MARK: What the messages say

    private mutating func note(_ request: RDPConnectionRequest) {
        session?.set(.rdpCookie, request.cookie)
        session?.facts.add("cookie", request.cookie ?? "")
        session?.facts.add("routingToken", request.routingToken)
        if request.routingToken != nil { session?.details.add("request", "routing-token") }
        if let protocols = request.protocols {
            session?.details.add("offer", protocols.names)
            if request.flags & 1 != 0 { session?.details.add("request", "restricted-admin") }
            if request.flags & 2 != 0 { session?.details.add("request", "redirected-authentication") }
            if request.flags & 8 != 0 { session?.details.add("request", "correlation") }
        }
    }

    private mutating func note(_ confirm: RDPConnectionConfirm, at now: Duration) -> [Transaction] {
        switch confirm {
        case .accepted: session?.details.add("answer", "old-server")
        case .selected(let security, _):
            session?.security = security
            session?.facts.add("security", number: security.rawValue)
            session?.set(.rdpSecurity, Self.name(of: security))
            if security.rawValue != 0 { return startTLS(at: now) }
        case .failure(let failure):
            session?.failure = failure.description
            session?.facts.add("failure", number: failure.rawValue)
            return finish()
        }
        return []
    }
    private static func name(of security: RDPSecurityProtocols) -> String {
        security.names.isEmpty ? "PROTOCOL_\(security.rawValue)" : security.names.joined(separator: ",")
    }

    private mutating func note(_ settings: RDPClientSettings) {
        if let core = settings.core {
            session?.set(.rdpClientName, core.name)
            session?.set(.rdpClientBuild, String(core.build))
            session?.facts.add("client", core.name)
            session?.facts.add("build", number: core.build)
            session?.facts.add("keyboard", number: core.keyboardLayout)
            session?.facts.add("product", core.productID)
            session?.facts.add("width", number: core.desktopWidth)
            session?.facts.add("height", number: core.desktopHeight)
            session?.facts.add("depth", number: core.wants32Bits ? 32 : core.highColorDepth)
            session?.details.add("desktop", "\(core.desktopWidth)x\(core.desktopHeight)")
            session?.details.add("keyboard", String(core.keyboardLayout))
            session?.details.add("color-depth", core.wants32Bits ? "32" : core.highColorDepth.map { String($0) })
            session?.details.add("product-id", core.productID)
        }
        for channel in settings.channels {
            session?.facts.add("channel", channel.name)
            session?.details.add("channel", channel.name)
        }
        if let monitors = settings.monitorCount { session?.details.add("monitors", String(monitors)) }
        if let redirected = settings.redirectedSession { session?.details.add("session", String(redirected)) }
    }

    private mutating func note(_ settings: RDPServerSettings) {
        if let method = settings.encryptionMethod, let level = settings.encryptionLevel {
            session?.facts.add("method", number: method)
            session?.facts.add("level", number: level)
            if method != 0 || level != 0 {
                let text = "\(RDPServerSettings.methodName(method)) \(RDPServerSettings.levelName(level))"
                session?.set(.rdpEncryption, text)
                if session?.security == nil {
                    session?.facts.add("security", number: 0)
                    session?.set(.rdpSecurity, "RDP")
                }
            }
        }
        if let certificate = settings.certificate {
            var count = 1
            session?.facts.add("isTemporary", flag: settings.isCertificateTemporary)
            if settings.isCertificateTemporary { session?.details.add("certificate", "temporary") }
            switch certificate {
            case .proprietary(let bits, _):
                session?.details.add("certificate", "proprietary")
                session?.details.add("key-bits", String(bits))
                session?.facts.add("certificateType", number: 1)
            case .x509(let chain):
                session?.details.add("certificate", "x509")
                session?.facts.add("certificateType", number: 2)
                // The chain begins with the authority.
                let parsed = chain.reversed().compactMap { try? X509Certificate(der: $0) }
                session?.certificates = parsed.map { CertificateInfo(certificate: $0) }
                // Zeek's limit for what can be a certificate.
                count = chain.filter { $0.count >= 128 }.count
            case .other(let version): session?.facts.add("certificateType", number: version)
            }
            session?.facts.add("certificates", number: count)
        }
        if let result = settings.conferenceResult { session?.facts.add("result", number: result) }
        if settings.result != 0 {
            session?.failure = Self.results[Int(settings.result)] ?? "result-\(settings.result)"
        } else if let result = settings.conferenceResult, result != 0 {
            session?.failure = Self.conferenceResults[Int(result)] ?? "result-\(result)"
        }
    }
    /// T.125 §11.
    private static let results: [Int: String] = [
        1: "domain-merging", 2: "domain-not-hierarchical", 3: "no-such-channel", 4: "no-such-domain",
        5: "no-such-user", 6: "not-admitted", 7: "other-user-id", 8: "parameters-unacceptable",
        9: "token-not-available", 10: "token-not-possessed", 11: "too-many-channels", 12: "too-many-tokens",
        13: "too-many-users", 14: "unspecified-failure", 15: "user-rejected",
    ]
    /// T.124 §8.7.
    private static let conferenceResults: [Int: String] = [
        1: "user-rejected", 2: "resources-not-available", 3: "rejected-for-symmetry-breaking",
        4: "locked-conference-not-supported",
    ]

    private mutating func note(_ info: RDPClientInfo) {
        if !info.user.isEmpty { session?.set(.rdpUser, info.domain.isEmpty ? info.user : "\(info.domain)\\\(info.user)") }
        if info.hasPassword { session?.details.add("login", "password") }
        if info.isAutomaticLogin { session?.details.add("login", "automatic") }
        session?.details.add("shell", info.shell)
        session?.details.add("client-address", info.clientAddress)
    }

    // MARK: CredSSP

    /// Reads one message of the login, and returns its size. `nil` if more is needed.
    private mutating func readLogin(_ bytes: Data, isClient: Bool) -> Int? {
        if bytes.first != 0x30 || awaitsAuthorization && !isClient {
            guard bytes.count >= 4 else { return nil }
            awaitsAuthorization = false
            let code = bytes.prefix(4).reversed().reduce(0) { $0 << 8 | UInt32($1) }
            if code != 0 { session?.failure = code == 5 ? "ACCESS_DENIED" : "authorization-\(code)" }
            return 4
        }
        switch CredSSPMessage.parse(bytes) {
        case .incomplete: return nil
        case .malformed: return bytes.count
        case .message(let message, let count):
            for token in message.tokens {
                session?.details.add("auth", ServiceLogin.mechanism(token))
                login?.read(token)
            }
            if let user = login?.user { session?.set(.rdpUser, user) }
            if message.hasCredentials, session?.security?.contains(.credSSPEarlyAuthorization) == true {
                awaitsAuthorization = true
            }
            if let code = message.errorCode, code != 0 {
                session?.failure = Self.statuses[code] ?? "0x" + String(code, radix: 16)
            }
            return count
        }
    }
    /// Why Windows refuses a login (MS-ERREF §2.3.1).
    private static let statuses: [UInt32: String] = [
        0xC000_0022: "STATUS_ACCESS_DENIED", 0xC000_0064: "STATUS_NO_SUCH_USER", 0xC000_006A: "STATUS_WRONG_PASSWORD",
        0xC000_006D: "STATUS_LOGON_FAILURE", 0xC000_006E: "STATUS_ACCOUNT_RESTRICTION",
        0xC000_006F: "STATUS_INVALID_LOGON_HOURS", 0xC000_0070: "STATUS_INVALID_WORKSTATION",
        0xC000_0071: "STATUS_PASSWORD_EXPIRED", 0xC000_0072: "STATUS_ACCOUNT_DISABLED",
        0xC000_015B: "STATUS_LOGON_TYPE_NOT_GRANTED", 0xC000_0193: "STATUS_ACCOUNT_EXPIRED",
        0xC000_0224: "STATUS_PASSWORD_MUST_CHANGE", 0xC000_0234: "STATUS_ACCOUNT_LOCKED_OUT",
    ]

    // MARK: Reporting

    /// Reports the connection, once.
    private mutating func finish() -> [Transaction] {
        guard !isDone else { return [] }
        isDone = true
        client.removeAll()
        server.removeAll()
        login = nil
        guard let session else { return [] }
        self.session = nil
        let cookie = session.cookie ?? ""
        let isAnswered = session.latency != nil
        let security = session.fields[.rdpSecurity].map { String(decoding: $0, as: UTF8.self) }
        var transaction = Transaction(
            type: "rdp", transport: .tcp, client: id.client, server: id.server, start: session.start,
            latency: session.isHeadless ? nil : session.latency,
            status: session.isHeadless ? .unmatched : session.failure != nil ? .error : isAnswered ? .ok : .unanswered,
            query: session.isHeadless ? nil : cookie.isEmpty ? "CONNECT" : "CONNECT \(cookie)",
            response: session.failure ?? (isAnswered ? security ?? "RDP" : nil),
            bytesOut: bytesOut, bytesIn: bytesIn, buffers: session.fields, details: session.details,
            facts: [session.facts])
        transaction.certificates = session.certificates
        return [transaction]
    }
}
