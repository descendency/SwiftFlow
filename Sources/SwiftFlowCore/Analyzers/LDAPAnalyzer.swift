import Foundation
import SwiftPacketCore

// MARK: - LDAP v3 (TCP/389) with StartTLS handoff

/// Per-connection LDAP v3 analyzer (RFC 4511) correlating operations by
/// `messageID` and handing off `StartTLS` (`1.3.6.1.4.1.1466.20037`) upgrades
/// to `TLSConnectionAnalyzer`. Messages that a SASL login only signs are read
/// too. Those that it seals need the key of the service or of the user, see
/// ``SessionSecrets``.
public struct LDAPConnectionAnalyzer: ProtocolAnalyzer, UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [389, 3268]

    private struct PendingOp: Sendable {
        let opName: String
        let detail: String?
        let isStartTLS: Bool
        let start: Duration
        let bytesOut: Int
        /// The name a BIND asks for, which takes effect if it succeeds.
        let bindDN: String?
        var searchEntries: Int = 0
        var details: ProtocolDetails
        var facts: ProtocolFacts
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var bindDN: String?
    private var pendingByID: [Int: PendingOp] = [:]
    /// The StartTLS request waiting for its answer.
    private var startTLSID: Int?
    static let service = "ldap"
    var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 512 * 1024
    private var clientLayer = SASLLayer()
    private var serverLayer = SASLLayer()
    private var login = ServiceLogin(ServiceKeys())
    private var ntlmLogins: NTLMLogins
    /// Facts that belong to no operation with an answer.
    private var notes = ProtocolDetails()

    public var connectionDetails: ProtocolDetails {
        mutating get { notes.adding(upgradedTLS?.connectionDetails ?? ProtocolDetails()) }
    }

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, keyLog: nil)
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
        ntlmLogins = NTLMLogins(carrier: Self.service, client: connection.client, server: connection.server)
    }

    init(connection: TCPConnectionID, keyLog: SSLKeyLog?, serviceKeys: ServiceKeys) {
        self.init(connection: connection, keyLog: keyLog)
        login = ServiceLogin(serviceKeys)
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {

        switch event {
        case .data(.clientToServer, let data):
            clientLayer.open(data, fromServer: false, with: &login, into: &clientBuffer)
            if let level = clientLayer.level {
                notes.add("ldap.protection", level)
                notes.add("ldap.cipher", login.cipher)
            }
            // Whatever follows StartTLS is left for the TLS analyzer until the
            // server answers.
            var out: [Transaction] = []
            while !clientBuffer.isEmpty, startTLSID == nil {
                guard let msg = LDAPMessage.parseChecked(clientBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &clientBuffer) { continue }
                    if clientBuffer.count > maxBufferBytes { clientBuffer.removeAll() }
                    break
                }
                let content = Self.operationContent(of: clientBuffer.unread)
                clientBuffer.removeFirst(msg.bytesConsumed)
                let (name, detail) = Self.describeClient(msg.operation, content: content)
                var requestedDN: String?
                if case let .bindRequest(_, dn, _) = msg.operation { requestedDN = dn }
                if case .bind(_, _, .sasl(_, let token?))? = msg.body { read(token) }
                if case .bind(_, _, let credentials)? = msg.body, let token = credentials.token,
                    let unfinished = ntlmLogins.ask(token, at: now)
                {
                    out.append(unfinished)
                }
                if case .unbindRequest = msg.operation {
                    notes.add("ldap.operation", "UNBIND")
                    out.append(unansweredByDesign(msg, "UNBIND", at: now))
                    continue
                }
                if case .other(tag: 16) = msg.operation {
                    notes.add("ldap.operation", "ABANDON")
                    // Abandon has no answer, and neither has what it abandons.
                    if (1...4).contains(content.count),
                        let abandoned = pendingByID.removeValue(
                            forKey: content.reduce(0) { $0 << 8 | Int($1) })
                    {
                        out.append(unanswered(abandoned))
                    }
                    out.append(unansweredByDesign(msg, "ABANDON", at: now))
                    continue
                }
                if pendingByID.count < 512 {
                    pendingByID[msg.messageID] = PendingOp(
                        opName: name,
                        detail: detail,
                        isStartTLS: msg.isStartTLS,
                        start: now,
                        bytesOut: msg.bytesConsumed,
                        bindDN: requestedDN,
                        details: ProtocolDetails(request: msg),
                        facts: ProtocolFacts(request: msg, entry: detail))
                    if msg.isStartTLS { startTLSID = msg.messageID }
                }
            }
            return out

        case .data(.serverToClient, let data):
            serverLayer.open(data, fromServer: true, with: &login, into: &serverBuffer)
            if let level = serverLayer.level {
                notes.add("ldap.protection", level)
                notes.add("ldap.cipher", login.cipher)
            }
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                guard let msg = LDAPMessage.parseChecked(serverBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &serverBuffer) { continue }
                    if serverBuffer.count > maxBufferBytes { serverBuffer.removeAll() }
                    break
                }
                let content = Self.operationContent(of: serverBuffer.unread)
                serverBuffer.removeFirst(msg.bytesConsumed)
                switch msg.operation {
                case .searchResultEntry:
                    pendingByID[msg.messageID]?.searchEntries += 1
                    if !msg.controls.isEmpty { pendingByID[msg.messageID]?.details.add(msg.controls) }
                    continue
                // SearchResultReference and IntermediateResponse precede the
                // operation's result.
                case .other(tag: 19), .other(tag: 25):
                    pendingByID[msg.messageID]?.details.add(answer: msg)
                    continue
                default:
                    break
                }
                if msg.messageID == 0, case .extendedResult(let result, let oid, _)? = msg.body {
                    // The server says something by itself, such as why it hangs up.
                    let name = oid.map { LDAPMessage.extendedOperationName($0) ?? $0 } ?? "notice"
                    notes.add("ldap.notice", name)
                    notes.add("ldap.noticeCode", String(result.code))
                    notes.add("ldap.noticeText", result.message)
                    continue
                }
                guard var req = pendingByID.removeValue(forKey: msg.messageID) else { continue }
                if msg.messageID == startTLSID { startTLSID = nil }
                if case .bindResult(_, let token?)? = msg.body { read(token) }
                let (resultCode, diag) = Self.extractResult(msg.operation, content: content)
                req.details.add(answer: msg)
                req.facts.add("result", number: resultCode)
                if !diag.isEmpty { req.facts.add("diagnostic", diag) }
                if req.opName == "SEARCH" { req.facts.add("entries", number: req.searchEntries) }
                if let requested = req.bindDN, resultCode == 0 { bindDN = requested }
                var buffers: [TransactionField: [UInt8]] = [
                    .ldapOperation: Array(req.opName.utf8),
                    .ldapResultCode: Array("\(resultCode)".utf8),
                ]
                if let bindDN = req.bindDN ?? bindDN, !bindDN.isEmpty { buffers[.ldapBindDN] = Array(bindDN.utf8) }
                if req.opName == "SEARCH", let base = req.detail {
                    buffers[.ldapBaseDN] = Array(base.utf8)
                }

                let query = req.detail.map { "\(req.opName) \($0)" } ?? req.opName
                // Compare's two answers, and one more step of a SASL login.
                let isOK = resultCode == 0 || [5, 6, 14].contains(resultCode)
                let response: String
                if req.opName == "SEARCH" && resultCode == 0 {
                    response = "success (\(req.searchEntries) entries)"
                } else if resultCode == 0 {
                    response = "success"
                } else if isOK {
                    response = [5: "compareFalse", 6: "compareTrue"][resultCode] ?? "saslBindInProgress"
                } else {
                    response = diag.isEmpty ? "error(\(resultCode))" : "error(\(resultCode): \(diag))"
                }

                out.append(
                    Transaction(
                        type: "ldap",
                        transport: .tcp,
                        client: id.client,
                        server: id.server,
                        start: req.start,
                        latency: now >= req.start ? now - req.start : .zero,
                        status: isOK ? .ok : .error,
                        query: query,
                        response: response,
                        bytesOut: req.bytesOut,
                        bytesIn: msg.bytesConsumed,
                        buffers: buffers,
                        details: req.details,
                        facts: [req.facts]))
                if req.opName == "BIND", case .bindResult(let result, let token)? = msg.body,
                    let login = ntlmLogins.answer(
                        token ?? Self.challenge(in: content), goesOn: result.code == 14, isOK: result.code == 0,
                        code: String(result.code), at: now)
                {
                    out.append(login)
                }

                if req.isStartTLS && resultCode == 0 {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
            }
            return out

        case .gap(.clientToServer, let count):
            clientLayer.lose(count)
            clientBuffer.removeAll()
            return []
        case .gap(.serverToClient, let count):
            serverLayer.lose(count)
            serverBuffer.removeAll()
            startTLSID = nil
            return []
        case .closed:
            let remaining = pendingByID.sorted { ($0.value.start, $0.key) < ($1.value.start, $1.key) }.map(\.value)
            pendingByID.removeAll()
            return remaining.map(unanswered) + [ntlmLogins.finish()].compactMap { $0 }
        }
    }

    /// Microsoft's own way to log in has the challenge in place of the matched name.
    private static func challenge(in result: Data) -> Data? {
        guard let code = BERGuard.first(in: result), let matched = BERGuard.first(in: result[code.content.endIndex...]),
            matched.content.starts(with: NTLMMessage.signature)
        else { return nil }
        return Data(matched.content)
    }

    /// A message that no server answers.
    private func unansweredByDesign(_ message: LDAPMessage, _ name: String, at now: Duration) -> Transaction {
        var transaction = Transaction(
            type: "ldap", transport: .tcp, client: id.client, server: id.server, start: now, latency: nil,
            status: .ok, query: name, response: nil, bytesOut: message.bytesConsumed, bytesIn: 0,
            buffers: [.ldapOperation: Array(name.utf8)], facts: [ProtocolFacts(request: message, entry: nil)])
        transaction.isMinor = true
        return transaction
    }

    private mutating func read(_ token: Data) {
        login.read(token)
        notes.add("ldap.principal", login.user)
    }

    private func unanswered(_ req: PendingOp) -> Transaction {
        Transaction(
            type: "ldap",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: req.start,
            latency: nil,
            status: .unanswered,
            query: req.detail.map { "\(req.opName) \($0)" } ?? req.opName,
            response: nil,
            bytesOut: req.bytesOut,
            bytesIn: 0,
            buffers: [.ldapOperation: Array(req.opName.utf8)],
            details: req.details,
            facts: [req.facts])
    }

    /// The content of the operation in the message at the front, for the
    /// operations that SwiftPacket names only by tag.
    private static func operationContent(of bytes: Data) -> Data {
        guard let message = BERGuard.first(in: bytes),
            let identifier = BERGuard.first(in: message.content),
            let operation = BERGuard.first(in: message.content[identifier.content.endIndex...])
        else { return Data() }
        return operation.content
    }

    /// Drops the complete BER element at the front when it is not an LDAP
    /// message we can parse. Returns `false` when more data is needed first,
    /// or when the stream is not LDAP (SASL-wrapped, or misaligned by a gap).
    private static func skipUnparsedElement(in buffer: inout ByteQueue) -> Bool {
        let bytes = buffer.unread
        guard let tag = bytes.first else { return false }
        guard tag == 0x30 else {
            buffer.removeAll()
            return false
        }
        guard bytes.count >= 2 else { return false }
        let b = bytes.startIndex
        var length = Int(bytes[b + 1])
        var header = 2
        if length >= 0x80 {
            let octets = length & 0x7F
            guard (1...4).contains(octets) else {
                buffer.removeAll()
                return false
            }
            header += octets
            guard bytes.count >= header else { return false }
            length = bytes[(b + 2)..<(b + header)].reduce(0) { $0 << 8 | Int($1) }
        }
        guard bytes.count >= header + length else { return false }
        buffer.removeFirst(header + length)
        return true
    }

    private static func describeClient(_ op: LDAPOperation, content: Data) -> (String, String?) {
        switch op {
        case let .bindRequest(_, dn, isSimple):
            return ("BIND", dn.isEmpty ? (isSimple ? "anonymous" : "SASL") : dn)
        case .unbindRequest: return ("UNBIND", nil)
        case let .searchRequest(base, _, _): return ("SEARCH", base)
        case let .extendedRequest(oid): return (oid == LDAPMessage.startTLSOID ? "STARTTLS" : "EXTENDED", oid)
        case let .other(tag):
            let names: [UInt64: String] = [
                6: "MODIFY", 8: "ADD", 10: "DELETE", 12: "MODIFY_DN", 14: "COMPARE",
            ]
            guard let name = names[tag] else { return ("OP_\(tag)", nil) }
            // Each names the entry first; Delete holds nothing else.
            let entry = tag == 10 ? content : BERGuard.first(in: content)?.content
            return (name, entry.map { String(decoding: $0, as: UTF8.self) })
        default: return ("LDAP", nil)
        }
    }

    private static func extractResult(_ op: LDAPOperation, content: Data) -> (Int, String) {
        switch op {
        case let .bindResponse(code, _, diag): return (code, diag)
        case let .searchResultDone(code, _, diag): return (code, diag)
        default:
            // Every result starts with its code, the matched entry, and a
            // message.
            guard let code = BERGuard.first(in: content), (1...4).contains(code.content.count)
            else { return (0, "") }
            var text = ""
            if let matched = BERGuard.first(in: content[code.content.endIndex...]),
                let message = BERGuard.first(in: content[matched.content.endIndex...])
            {
                text = String(decoding: message.content, as: UTF8.self)
            }
            return (code.content.reduce(0) { $0 << 8 | Int($1) }, text)
        }
    }
}

extension LDAPCredentials {
    /// What can be a message of a login other than a password.
    fileprivate var token: Data? {
        switch self {
        case .simple: nil
        case .sasl(_, let token): token
        // The steps of Microsoft's own way (MS-ADTS section 5.1.1.1.3).
        case .other(let tag, let token): tag == 10 || tag == 11 ? token : nil
        }
    }
}

extension ProtocolFacts {
    /// `entry` is the name that an operation other than a search is about.
    fileprivate init(request: LDAPMessage, entry: String?) {
        self.init()
        add("message", number: request.messageID)
        switch request.body {
        case .bind(let version, let name, let credentials):
            add("version", number: version)
            add("object", name)
            switch credentials {
            case .simple(let password):
                add("login", "simple")
                // Only that there is one.
                if !password.isEmpty { add("hasPassword", flag: true) }
            case .sasl(let mechanism, _):
                add("login", "sasl")
                add("mechanism", mechanism)
            case .other(let tag, _): add("login", number: tag)
            }
        case .search(let search):
            add("base", search.base)
            add("scope", number: search.scope.rawValue)
            add("aliases", number: search.aliasHandling)
            add("filter", search.filter.description)
            add("attribute", search.attributes)
        case .extended(let oid, _): add("object", oid)
        default: add("object", entry)
        }
    }
}

extension ProtocolDetails {
    fileprivate init(request: LDAPMessage) {
        self.init()
        add(request.controls)
        switch request.body {
        case .bind(_, let name, let credentials):
            // The password itself never goes into a record.
            switch credentials {
            case .simple(let password):
                add("auth", name.isEmpty ? "anonymous" : password.isEmpty ? "unauthenticated" : "simple")
            case .sasl(let mechanism, let token):
                add("auth", mechanism)
                add("mechanism", token.flatMap(ServiceLogin.mechanism))
                add("user", SASLExchange(mechanism: mechanism, initialResponse: token ?? Data()).username)
            case .other: break
            }
        case .search(let search):
            add("scope", ["base", "one", "subtree", "subordinates"][search.scope.rawValue])
            add("filter", search.filter.description)
            add("attribute", search.attributes)
            if search.sizeLimit > 0 { add("sizeLimit", String(search.sizeLimit)) }
            if search.timeLimit > 0 { add("timeLimit", String(search.timeLimit)) }
            if search.typesOnly { add("search", "types-only") }
        case .modify(_, let changes):
            for change in changes { add("change", "\(change.kind) \(change.attribute.name)") }
        case .add(_, let attributes): add("attribute", attributes.lazy.map(\.name))
        case .modifyName(_, let name, _, let parent):
            add("newRDN", name)
            add("newSuperior", parent)
        case .compare(_, let name, _): add("attribute", name)
        case .extended(let oid, _): add("extended", LDAPMessage.extendedOperationName(oid))
        default: break
        }
    }

    /// The last message of an operation, or one before it that holds no entry.
    fileprivate mutating func add(answer: LDAPMessage) {
        add(answer.controls)
        guard let body = answer.body else { return }
        if let result = body.result {
            add("matchedDN", result.matchedName)
            add("referral", result.referrals)
        }
        switch body {
        case .reference(let list): add("reference", list)
        case .intermediate(let oid, _):
            add("intermediate", oid.map { LDAPMessage.extendedOperationName($0) ?? $0 } ?? "message")
        default: break
        }
    }

    fileprivate mutating func add(_ controls: [LDAPControl]) {
        for control in controls { add("control", control.name ?? control.oid) }
    }
}

/// Takes the protection of a SASL login (RFC 4422 §3.7) from one direction.
private struct SASLLayer: Sendable {
    /// "signed" or "sealed" once a message showed it.
    private(set) var level: String?
    private var isOn = false
    private var waiting = ByteQueue()
    /// The bytes that are left of a message nobody can read.
    private var skipped = 0
    private static let maxMessage = 1 << 24
    private static let maxSigned = 512 * 1024
    /// Windows sends no more in one sealed message.
    private static let maxSealed = 10 << 20

    mutating func open(
        _ data: Data, fromServer: Bool, with login: inout ServiceLogin, into output: inout ByteQueue
    ) {
        if !isOn {
            // Each LDAP message starts with 0x30, and a length with zero.
            guard data.first == 0, output.isEmpty else { return output.append(data) }
            isOn = true
        }
        var data = data
        if skipped > 0 {
            let count = min(skipped, data.count)
            skipped -= count
            data = data.dropFirst(count)
            if data.isEmpty { return }
        }
        waiting.append(data)
        while waiting.count >= 20 {
            let bytes = waiting.unread
            let size = bytes.prefix(4).reduce(0) { $0 << 8 | Int($1) }
            guard size >= 16, size <= Self.maxMessage else { return waiting.removeAll() }
            let start = [UInt8](bytes.dropFirst(4).prefix(4))
            guard ServiceLogin.isKnown(start) else { return waiting.removeAll() }
            let isClosed = ServiceLogin.isSealed(start) && !login.opens
            if isClosed || size > (login.opens ? Self.maxSealed : Self.maxSigned) {
                level = "sealed"
                skipped = max(0, 4 + size - waiting.count)
                waiting.removeFirst(4 + size - skipped)
                continue
            }
            guard let message = SASLProtectedMessage.parse(bytes) else { return }
            let opened = login.open(message.token, fromServer: fromServer)
            waiting.removeFirst(message.bytesConsumed)
            level = opened?.isSealed == false ? "signed" : "sealed"
            if let opened { output.append(opened.message) }
        }
    }

    mutating func lose(_ count: Int) {
        if skipped >= count { skipped -= count } else { skipped = 0; waiting.removeAll() }
    }
}
