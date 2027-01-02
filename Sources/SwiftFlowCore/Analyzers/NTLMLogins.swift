import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// NTLM logins (MS-NLMP), whatever protocol carries them. The carrier hands
// over the tokens and says how the login ended, and its own transactions stay
// as they are.
// ─────────────────────────────────────────────────────────────────────

/// One login: what the client offers, the challenge of the server and the
/// client's proof.
struct NTLMLogin: Sendable {
    /// The protocol that carries it, such as `smb`.
    let carrier: String
    let client, server: FlowEndpoint
    private var start: Duration
    private var bytesOut = 0, bytesIn = 0
    /// The client has sent its proof, so the next answer is the result.
    private(set) var hasProof = false
    private var user, domain, workstation: String?
    /// Of the offer, in case the login gets no further.
    private var offeredDomain, offeredWorkstation: String?
    private var target: String?
    private var names: [UInt16: String] = [:]
    /// 1 for the old response of 24 bytes.
    private var version: String?
    /// What the negotiation around the login says about its end.
    private var isAccepted: Bool?

    init(carrier: String, client: FlowEndpoint, server: FlowEndpoint, at now: Duration) {
        (self.carrier, self.client, self.server) = (carrier, client, server)
        start = now
    }

    /// The message in a token, which may be wrapped for a negotiation.
    static func message(in token: Data) -> NTLMMessage? { NTLMMessage.parse(SPNEGOToken.parse(token)?.token ?? token) }

    mutating func read(_ token: Data, fromServer: Bool) {
        if fromServer { bytesIn += token.count } else { bytesOut += token.count }
        let wrapped = SPNEGOToken.parse(token)
        if fromServer, case .answer(let state?, _, _)? = wrapped, state != .incomplete { isAccepted = state == .accepted }
        switch NTLMMessage.parse(wrapped?.token ?? token) {
        case .negotiate(_, let domain, let workstation)?: (offeredDomain, offeredWorkstation) = (domain, workstation)
        case .challenge(let target, _, _, let information)?:
            self.target = target
            for item in information where (1...5).contains(item.id) { names[item.id] = item.utf16String }
        case .authenticate(let domain, let user, let workstation, _, _, let response)?:
            (self.domain, self.user, self.workstation) = (domain, user, workstation)
            version = response.count > 24 ? "2" : response.count == 24 ? "1" : nil
            hasProof = true
        case nil: break
        }
    }

    /// The login as a transaction. `isOK` is `nil` if nobody learned the result,
    /// and `code` is how the carrier calls it.
    func transaction(isOK: Bool?, code: String? = nil, at now: Duration = .zero) -> Transaction {
        func filled(_ text: String?) -> String? { text.flatMap { $0.isEmpty ? nil : $0 } }
        let name = filled(user).map { name in filled(domain).map { "\($0)\\\(name)" } ?? name }
        var buffers: [TransactionField: [UInt8]] = [:]
        func set(_ field: TransactionField, _ text: String?) { if let text = filled(text) { buffers[field] = Array(text.utf8) } }
        set(.ntlmUser, user)
        set(.ntlmDomain, filled(domain) ?? offeredDomain)
        set(.ntlmWorkstation, filled(workstation) ?? offeredWorkstation)
        set(.ntlmTargetName, target)
        set(.ntlmServer, names[3] ?? names[1])
        var details = ProtocolDetails()
        details.add("carrier", carrier)
        details.add("version", version)
        details.add("code", code)
        details.add("computer", names[1])
        details.add("domain", names[4] ?? names[2])
        details.add("forest", names[5])
        var facts = ProtocolFacts()
        facts.add("user", filled(user))
        facts.add("workstation", filled(workstation))
        facts.add("domain", filled(domain))
        facts.add("serverComputer", names[1])
        facts.add("serverDNSName", names[3])
        facts.add("serverTree", names[5])
        if let isAccepted { facts.add("isAccepted", flag: isAccepted) }
        return Transaction(
            type: "ntlm", transport: .tcp, client: client, server: server, start: start,
            latency: isOK == nil ? nil : max(.zero, now - start), status: isOK.map { $0 ? .ok : .error } ?? .unanswered,
            query: name ?? (hasProof ? "anonymous" : nil), response: isOK.map { $0 ? "accepted" : "refused" },
            bytesOut: bytesOut, bytesIn: bytesIn, buffers: buffers, details: details, facts: [facts])
    }
}

/// The logins of a connection that has one at a time, as LDAP, HTTP and RPC do.
struct NTLMLogins: Sendable {
    private let carrier: String
    private let client, server: FlowEndpoint
    private var login: NTLMLogin?

    init(carrier: String, client: FlowEndpoint, server: FlowEndpoint) {
        (self.carrier, self.client, self.server) = (carrier, client, server)
    }

    /// Whether a login is going on.
    var isOpen: Bool { login != nil }
    /// Whether the client has sent its proof, and nothing tells yet how the login ended.
    var hasProof: Bool { login?.hasProof == true }

    /// Notes a token of the client. Anything but NTLM changes nothing. Returns
    /// the login that a new one leaves unfinished.
    mutating func ask(_ token: Data, at now: Duration) -> Transaction? {
        guard let message = NTLMLogin.message(in: token) else { return nil }
        var unfinished: Transaction?
        if case .negotiate = message { unfinished = finish() }
        if login == nil { login = NTLMLogin(carrier: carrier, client: client, server: server, at: now) }
        login?.read(token, fromServer: false)
        return unfinished
    }

    /// Notes the answer of the server to the latest token, and returns the login
    /// if that was its end. `goesOn` means that the carrier waits for the next token.
    mutating func answer(_ token: Data?, goesOn: Bool, isOK: Bool, code: String?, at now: Duration) -> Transaction? {
        guard login != nil else { return nil }
        if let token { login!.read(token, fromServer: true) }
        // Without a proof there is nothing to accept yet.
        guard !goesOn, login!.hasProof || !isOK else { return nil }
        defer { login = nil }
        return login!.transaction(isOK: isOK, code: code, at: now)
    }

    /// The login that will get no answer any more.
    mutating func finish() -> Transaction? {
        defer { login = nil }
        return login?.transaction(isOK: nil)
    }
}

extension NTLMLogins {
    /// The token in a line of SASL, as SMTP, IMAP and POP3 send it. `nil` for anything but NTLM, such as a
    /// name or a password.
    static func token(ofLine line: some StringProtocol) -> Data? {
        let text = line.split(whereSeparator: \.isWhitespace).last ?? ""
        // A token alone, and one inside a negotiation.
        guard text.hasPrefix("TlRMTVNTU") || text.first == "Y" || text.first == "o", let token = Data(base64Encoded: String(text)),
            NTLMLogin.message(in: token) != nil
        else { return nil }
        return token
    }

    /// Notes a line of the client. Returns the login that a new one leaves unfinished.
    mutating func ask(line: some StringProtocol, at now: Duration) -> Transaction? {
        Self.token(ofLine: line).flatMap { ask($0, at: now) }
    }

    /// Notes the challenge in a line of the server.
    mutating func challenge(line: some StringProtocol, at now: Duration) {
        guard isOpen, let token = Self.token(ofLine: line) else { return }
        _ = answer(token, goesOn: true, isOK: true, code: nil, at: now)
    }

    /// Notes the result, and returns the login if there was one.
    mutating func end(isOK: Bool, code: String?, at now: Duration) -> Transaction? {
        // A server that accepts a login without a proof has not accepted this one.
        answer(nil, goesOn: false, isOK: isOK, code: code, at: now) ?? finish()
    }
}

/// The logins in the headers of HTTP: to the server, and to a proxy.
struct HTTPLogins: Sendable {
    /// The tokens of a request.
    struct Tokens: Sendable { var server, proxy: Data? }
    private var server, proxy: NTLMLogins

    init(_ id: TCPConnectionID) {
        server = NTLMLogins(carrier: "http", client: id.client, server: id.server)
        proxy = server
    }

    /// The token in `NTLM TlRMTVNTUA…` or `Negotiate …`. Only one that can be NTLM counts.
    static func token(_ header: String) -> Data? {
        let parts = header.split(separator: " ", maxSplits: 1)
        guard parts.count == 2, ["ntlm", "negotiate"].contains(parts[0].lowercased()),
            let token = Data(base64Encoded: String(parts[1]).trimmingCharacters(in: .whitespaces))
        else { return nil }
        return token
    }

    /// Notes a request with its answer, or without one.
    mutating func note(
        _ tokens: Tokens, sentAt time: Duration, status: Int?, answer: [HTTPHeader], at now: Duration
    ) -> [Transaction] {
        func token(_ name: StaticString) -> Data? {
            answer.lazy.filter { $0.isNamed(name) }.compactMap { Self.token($0.value) }.first
        }
        var out: [Transaction] = []
        func follow(_ logins: inout NTLMLogins, _ sent: Data?, _ refusal: Int, _ header: StaticString) {
            guard let sent else { return }
            if let unfinished = logins.ask(sent, at: time) { out.append(unfinished) }
            guard let status, logins.isOpen else { return }
            let token = token(header)
            // The challenge comes with a refusal.
            let isChallenge = token.flatMap(NTLMLogin.message) != nil
            if let login = logins.answer(
                token, goesOn: isChallenge, isOK: status != refusal, code: String(status), at: now)
            {
                out.append(login)
            }
        }
        follow(&proxy, tokens.proxy, 407, "proxy-authenticate")
        // A proxy that refuses a request has not passed it on.
        if status != 407 || tokens.proxy == nil { follow(&server, tokens.server, 401, "www-authenticate") }
        return out
    }

    mutating func finish() -> [Transaction] {
        [proxy.finish(), server.finish()].compactMap { $0 }
    }
}
