import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Stateful Enterprise protocol analyzers:
//   - NTLMStateTracker (Type 1 → Type 2 → Type 3 correlation)
//   - SMB2ConnectionAnalyzer (NetBIOS framing, messageID pairing, NTLM,
//     TREE_CONNECT, CREATE filename, READ/WRITE file carving)
//   - KerberosConnectionAnalyzer (TCP/88) & KerberosUDPTracker (UDP/88)
//   - LDAPConnectionAnalyzer (BER framing, messageID pairing, StartTLS)
// ─────────────────────────────────────────────────────────────────────

/// Reusable stateful correlator for a 3-way NTLMSSP handshake (MS-NLMP):
/// Type 1 Negotiate → Type 2 Challenge → Type 3 Authenticate.
/// Used inside `SMB2ConnectionAnalyzer` and available standalone for HTTP/LDAP/SMTP NTLM.
public struct NTLMStateTracker: Sendable {
    public private(set) var negotiatedDomain: String?
    public private(set) var negotiatedWorkstation: String?
    public private(set) var targetName: String?
    public private(set) var serverChallengeHex: String?
    public private(set) var userDomain: String?
    public private(set) var userName: String?
    public private(set) var workstation: String?

    public init() {}

    /// Absorbs one parsed `NTLMMessage` and returns `true` when Type 3 Authenticate completes.
    @discardableResult
    public mutating func observe(_ message: NTLMMessage) -> Bool {
        switch message {
        case let .negotiate(_, domain, ws):
            if let domain, !domain.isEmpty { negotiatedDomain = domain }
            if let ws, !ws.isEmpty { negotiatedWorkstation = ws }
            return false

        case let .challenge(target, _, challenge, targetInfo):
            if let target, !target.isEmpty { targetName = target }
            if targetName == nil,
                let dnsDomain = targetInfo.first(where: { $0.id == 4 })?.utf16String
                    ?? targetInfo.first(where: { $0.id == 2 })?.utf16String
            {
                targetName = dnsDomain
            }
            serverChallengeHex = challenge.map { String(format: "%02x", $0) }.joined()
            return false

        case let .authenticate(domain, user, ws, _, _, _):
            if let domain, !domain.isEmpty { userDomain = domain }
            if let user, !user.isEmpty { userName = user }
            if let ws, !ws.isEmpty { workstation = ws }
            return true
        }
    }

    public var resolvedDomain: String? { userDomain ?? negotiatedDomain ?? targetName }
    public var resolvedWorkstation: String? { workstation ?? negotiatedWorkstation }

    public func populateBuffers(_ buffers: inout [TransactionField: [UInt8]]) {
        if let d = resolvedDomain { buffers[.ntlmDomain] = Array(d.utf8) }
        if let u = userName { buffers[.ntlmUser] = Array(u.utf8) }
        if let w = resolvedWorkstation { buffers[.ntlmWorkstation] = Array(w.utf8) }
        if let t = targetName { buffers[.ntlmTargetName] = Array(t.utf8) }
    }
}

/// Per-connection stateful SMB2 / SMB3 analyzer (MS-SMB2).
///
/// Frames NetBIOS Direct-TCP packets (`0x00` + 24-bit length), walks compound
/// SMB2 chains via `nextCommandOffset`, correlates requests and responses by
/// 64-bit `messageID`, tracks NTLM authentication via `NTLMStateTracker`,
/// extracts `TREE_CONNECT` share paths and `CREATE` filenames, and carves
/// transferred file bytes from `READ` responses and `WRITE` requests.
public struct SMB2ConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [445]

    public static func matchesContent(_ data: Data) -> Bool {
        SMB2Message.looksLikeSMB2(data)
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    private struct PendingRequest: Sendable {
        let commandName: String
        let start: Duration
        let bytesOut: Int
        let detail: String?
        let writeFile: FileObject?
        let tree: Tree
        /// The login this request is a step of, kept here until the server
        /// gives the session its ID.
        let login: NTLMStateTracker?
    }

    /// A share as one session sees it. Sessions number their trees alone.
    private struct Tree: Hashable, Sendable {
        var sessionID: UInt64
        var treeID: UInt32
    }

    private let computesMD5: Bool
    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    /// Who is logged in, by session: one connection may carry several users.
    private var logins: [UInt64: NTLMStateTracker] = [:]
    private var dialectHex: String?
    private var shares: [Tree: String] = [:]
    private var pendingByMessageID: [UInt64: PendingRequest] = [:]
    /// Bytes to come of messages too large to buffer.
    private var clientBytesToSkip = 0
    private var serverBytesToSkip = 0
    /// Cleared by a loss, until a delivery starts with a message again.
    private var isClientAligned = true
    private var isServerAligned = true
    private let maxPendingRequests = 512
    private let maxLogins = 64
    private let maxShares = 1024
    /// The largest reads and writes in common use are 8 MiB.
    private static let maxMessageBytes = 8 * 1024 * 1024 + 4096

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, computesMD5: true)
    }

    /// Creates an analyzer that computes files' MD5 only if `computesMD5`; see
    /// ``AnalyzerRegistry/computesMD5``.
    public init(connection: TCPConnectionID, computesMD5: Bool) {
        self.id = connection
        self.computesMD5 = computesMD5
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            Self.append(
                data, to: &clientBuffer, skipping: &clientBytesToSkip, isAligned: &isClientAligned)
            return drainClient(at: now)

        case .data(.serverToClient, let data):
            Self.append(
                data, to: &serverBuffer, skipping: &serverBytesToSkip, isAligned: &isServerAligned)
            return drainServer(at: now)

        case .gap(.clientToServer, let length):
            clientBuffer.removeAll()
            isClientAligned = clientBytesToSkip >= length
            clientBytesToSkip = max(0, clientBytesToSkip - length)
            return []

        case .gap(.serverToClient, let length):
            serverBuffer.removeAll()
            isServerAligned = serverBytesToSkip >= length
            serverBytesToSkip = max(0, serverBytesToSkip - length)
            return []

        case .closed:
            let remaining = pendingByMessageID.values.sorted { $0.start < $1.start }
            pendingByMessageID.removeAll()
            return remaining.map(unanswered)
        }
    }

    private func unanswered(_ req: PendingRequest) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .smbCommand: Array(req.commandName.utf8)
        ]
        if let d = dialectHex { buffers[.smbDialect] = Array(d.utf8) }
        (req.login ?? logins[req.tree.sessionID])?.populateBuffers(&buffers)
        var tx = Transaction(
            type: "smb",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: req.start,
            latency: nil,
            status: .unanswered,
            query: req.detail.map { "\(req.commandName) \($0)" } ?? req.commandName,
            response: nil,
            bytesOut: req.bytesOut,
            bytesIn: 0,
            buffers: buffers)
        if let file = req.writeFile { tx.files = [file] }
        return tx
    }

    private static func append(
        _ data: Data, to buffer: inout ByteQueue, skipping count: inout Int, isAligned: inout Bool
    ) {
        if !isAligned {
            guard SMB2Message.looksLikeSMB2(data) else { return }
            isAligned = true
        }
        let skipped = min(count, data.count)
        count -= skipped
        if skipped < data.count { buffer.append(skipped == 0 ? data : data.dropFirst(skipped)) }
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !clientBuffer.isEmpty {
            guard let unframed = SMB2Message.unframeNetBIOS(clientBuffer.unread) else {
                if Self.skipFrame(in: &clientBuffer, skipping: &clientBytesToSkip) { continue }
                break
            }
            let wireLen = unframed.bytesConsumed
            var tree = Tree(sessionID: 0, treeID: 0)
            // A client that also speaks SMB1 may ask in that protocol first,
            // and gets an SMB2 answer (MS-SMB2 §3.3.5.3).
            if unframed.payload.starts(with: [0xFF, 0x53, 0x4D, 0x42, 0x72]) {
                pendingByMessageID[0] = PendingRequest(
                    commandName: Self.commandName(.negotiate, raw: 0), start: now,
                    bytesOut: wireLen, detail: nil, writeFile: nil, tree: tree, login: nil)
            }
            for msg in Self.walkCompound(unframed.payload) {
                // A related request (flag 4) works on what the one before it
                // did, and may not repeat the IDs.
                if msg.flags & 4 == 0 { tree = Tree(sessionID: msg.sessionID, treeID: msg.treeID) }
                if let evicted = ingestClientMessage(msg, tree: tree, wireBytes: wireLen, at: now) {
                    out.append(evicted)
                }
            }
            clientBuffer.removeFirst(wireLen)
        }
        return out
    }

    /// Drops the NetBIOS frame at the front when it cannot hold an SMB2
    /// message (a session keepalive, say) or is too large to buffer. Returns `false` when more data is
    /// needed first, or when the stream is no longer frame-aligned.
    private static func skipFrame(in buffer: inout ByteQueue, skipping: inout Int) -> Bool {
        let bytes = buffer.unread
        guard bytes.count >= 4 else { return false }
        let b = bytes.startIndex
        let type = bytes[b]
        guard type == 0x00 || (0x81...0x85).contains(type) else {
            buffer.removeAll()
            return false
        }
        let length = Int(bytes[b + 1]) << 16 | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard length < 64 || type != 0 || length > maxMessageBytes else { return false }
        let available = bytes.count
        buffer.removeFirst(4 + length)
        skipping = max(0, 4 + length - available)
        return true
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !serverBuffer.isEmpty {
            guard let unframed = SMB2Message.unframeNetBIOS(serverBuffer.unread) else {
                if Self.skipFrame(in: &serverBuffer, skipping: &serverBytesToSkip) { continue }
                break
            }
            let wireLen = unframed.bytesConsumed
            for msg in Self.walkCompound(unframed.payload) {
                if let tx = ingestServerMessage(msg, wireBytes: wireLen, at: now) {
                    out.append(tx)
                }
            }
            serverBuffer.removeFirst(wireLen)
        }
        return out
    }

    /// Returns the request that made room for this one, if one had to.
    private mutating func ingestClientMessage(
        _ msg: SMB2Message, tree: Tree, wireBytes: Int, at now: Duration
    ) -> Transaction? {
        // CANCEL has no response and reuses the ID of the request it cancels.
        if msg.command == .cancel { return nil }
        let cmdName = Self.commandName(msg.command, raw: msg.commandRaw)
        var detail: String?
        var writeFile: FileObject?
        var login: NTLMStateTracker?

        switch msg.body {
        case let .sessionSetup(_, ntlmMsg):
            if let ntlmMsg {
                var ntlm = NTLMStateTracker()
                if case .negotiate = ntlmMsg {} else { ntlm = logins[tree.sessionID] ?? ntlm }
                ntlm.observe(ntlmMsg)
                if let user = ntlm.userName {
                    detail = ntlm.resolvedDomain.map { "\($0)\\\(user)" } ?? user
                }
                login = ntlm
            }
        case let .treeConnectRequest(path):
            detail = path
        case let .raw(body):
            if msg.command == .create, let filename = Self.parseCreateFilename(body) {
                detail = filename
            } else if msg.command == .write, let writeData = Self.parseWriteData(body), !writeData.isEmpty {
                var hasher = FileHasher(computesMD5: computesMD5)
                hasher.update(writeData)
                writeFile = hasher.finalize(
                source: "SMB", fromClient: true)
            }
        case .negotiateRequest, .negotiateResponse:
            break
        }

        var evicted: Transaction?
        if pendingByMessageID.count >= maxPendingRequests,
            let oldest = pendingByMessageID.min(by: { $0.value.start < $1.value.start })
        {
            pendingByMessageID.removeValue(forKey: oldest.key)
            evicted = unanswered(oldest.value)
        }
        pendingByMessageID[msg.messageID] = PendingRequest(
            commandName: cmdName,
            start: now,
            bytesOut: wireBytes,
            detail: detail,
            writeFile: writeFile,
            tree: tree,
            login: login)
        return evicted
    }

    private mutating func ingestServerMessage(
        _ msg: SMB2Message, wireBytes: Int, at now: Duration
    ) -> Transaction? {
        if case let .negotiateResponse(dialect, _, _) = msg.body {
            // This one means "ask again in SMB2", so the negotiation goes on.
            if dialect == 0x02FF {
                pendingByMessageID.removeValue(forKey: msg.messageID)
                return nil
            }
            dialectHex = String(format: "0x%04x", dialect)
        }
        // STATUS_PENDING is an interim reply: the request stays open until the
        // final response arrives under the same message ID.
        if msg.status == 0x0000_0103 { return nil }
        // The server breaks an oplock or a lease by itself, under an ID that no
        // request has (MS-SMB2 §3.3.4.6).
        if msg.command == .oplockBreak, msg.messageID == .max { return nil }

        let cmdName = Self.commandName(msg.command, raw: msg.commandRaw)
        let req = pendingByMessageID.removeValue(forKey: msg.messageID)

        if msg.command == .sessionSetup {
            // The login goes on under the ID that the server gives it here.
            var login = req?.login ?? logins[msg.sessionID]
            if case let .sessionSetup(_, ntlmMsg?) = msg.body {
                login = login ?? NTLMStateTracker()
                login?.observe(ntlmMsg)
            }
            if let login {
                if logins.count >= maxLogins, logins[msg.sessionID] == nil {
                    logins.removeValue(forKey: logins.keys.first!)
                }
                logins[msg.sessionID] = login
            }
        }
        let login = logins[msg.sessionID] ?? req?.login ?? req.flatMap { logins[$0.tree.sessionID] }

        // An asynchronous response (flag 2) has another field in place of
        // the tree ID; the request has the right one, except the request that
        // connects to the tree.
        let isAsync = msg.flags & 2 != 0
        var tree = Tree(sessionID: req?.tree.sessionID ?? msg.sessionID, treeID: msg.treeID)
        if isAsync { tree.treeID = req?.tree.treeID ?? 0 }
        if msg.command == .treeConnect, msg.status == 0, !isAsync, let path = req?.detail {
            if shares.count >= maxShares, shares[tree] == nil {
                shares.removeValue(forKey: shares.keys.first!)
            }
            shares[tree] = path
        }
        let share = msg.command == .treeConnect ? req?.detail : shares[tree]
        if msg.command == .treeDisconnect, msg.status == 0 { shares.removeValue(forKey: tree) }

        var readFile: FileObject?
        if msg.command == .read && msg.status == 0,
            case let .raw(body) = msg.body,
            let readData = Self.parseReadResponseData(body), !readData.isEmpty
        {
            var hasher = FileHasher(computesMD5: computesMD5)
            hasher.update(readData)
            readFile = hasher.finalize(
                source: "SMB", fromClient: false)
        }

        let statusHex = String(format: "0x%08x", msg.status)
        var buffers: [TransactionField: [UInt8]] = [
            .smbCommand: Array(cmdName.utf8),
            .smbStatus: Array(statusHex.utf8),
        ]
        if let dialectHex { buffers[.smbDialect] = Array(dialectHex.utf8) }
        if let share {
            buffers[.smbShare] = Array(share.utf8)
        }
        if msg.command == .create, let name = req?.detail {
            buffers[.smbFilename] = Array(name.utf8)
        }
        login?.populateBuffers(&buffers)
        if msg.command == .logoff, msg.status == 0 { logins.removeValue(forKey: msg.sessionID) }

        let query = req.map { r in r.detail.map { "\(r.commandName) \($0)" } ?? r.commandName }
        // The top two bits are the severity, and only 3 is an error: "no more
        // files" ends every directory listing. 0xC0000016 =
        // STATUS_MORE_PROCESSING_REQUIRED (normal NTLM challenge).
        let isOK = msg.status >> 30 != 3 || msg.status == 0xC000_0016
        let txStatus: Transaction.Status =
            req == nil ? .unmatched : (isOK ? .ok : .error)
        let start = req?.start ?? now

        var tx = Transaction(
            type: "smb",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: req != nil ? (now >= start ? now - start : .zero) : nil,
            status: txStatus,
            query: query,
            response: isOK ? "OK (\(statusHex))" : "ERR (\(statusHex))",
            bytesOut: req?.bytesOut ?? 0,
            bytesIn: wireBytes,
            buffers: buffers)
        tx.files = [req?.writeFile, readFile].compactMap { $0 }
        return tx
    }

    private static func walkCompound(_ payload: Data) -> [SMB2Message] {
        var result: [SMB2Message] = []
        var offset = 0
        var steps = 0
        while offset + 64 <= payload.count && steps < 32 {
            steps += 1
            let slice = payload[(payload.startIndex + offset)..<payload.endIndex]
            guard let msg = SMB2Message.parse(slice) else { break }
            result.append(msg)
            guard msg.nextCommandOffset >= 64, offset + Int(msg.nextCommandOffset) <= payload.count else {
                break
            }
            offset += Int(msg.nextCommandOffset)
        }
        return result
    }

    /// Parses SMB2 CREATE request filename (MS-SMB2 §2.2.13: NameOffset at body+44, NameLength at body+46).
    private static func parseCreateFilename(_ body: Data) -> String? {
        guard body.count >= 56 else { return nil }
        let b = body.startIndex
        let nameOffset = Int(UInt16(body[b + 44]) | UInt16(body[b + 45]) << 8)
        let nameLength = Int(UInt16(body[b + 46]) | UInt16(body[b + 47]) << 8)
        // Offset is from start of 64-byte SMB2 header.
        let relStart = nameOffset - 64
        guard relStart >= 0, nameLength > 0, nameLength % 2 == 0,
            relStart + nameLength <= body.count
        else { return nil }
        return String(data: body[(b + relStart)..<(b + relStart + nameLength)], encoding: .utf16LittleEndian)
    }

    /// Parses SMB2 WRITE request data payload (MS-SMB2 §2.2.21: DataOffset at body+2, Length at body+4).
    private static func parseWriteData(_ body: Data) -> Data? {
        guard body.count >= 48 else { return nil }
        let b = body.startIndex
        let dataOffset = Int(UInt16(body[b + 2]) | UInt16(body[b + 3]) << 8)
        let length =
            Int(body[b + 4]) | Int(body[b + 5]) << 8
            | Int(body[b + 6]) << 16 | Int(body[b + 7]) << 24
        let relStart = dataOffset - 64
        guard relStart >= 0, length > 0, relStart + length <= body.count else { return nil }
        return body[(b + relStart)..<(b + relStart + length)]
    }

    /// Parses SMB2 READ response data payload (MS-SMB2 §2.2.20: DataOffset at body+2, DataLength at body+4).
    private static func parseReadResponseData(_ body: Data) -> Data? {
        guard body.count >= 16 else { return nil }
        let b = body.startIndex
        let dataOffset = Int(body[b + 2])
        let length =
            Int(body[b + 4]) | Int(body[b + 5]) << 8
            | Int(body[b + 6]) << 16 | Int(body[b + 7]) << 24
        let relStart = dataOffset - 64
        guard relStart >= 0, length > 0, relStart + length <= body.count else { return nil }
        return body[(b + relStart)..<(b + relStart + length)]
    }

    private static func commandName(_ cmd: SMB2Command?, raw: UInt16) -> String {
        switch cmd {
        case .negotiate: return "NEGOTIATE"
        case .sessionSetup: return "SESSION_SETUP"
        case .logoff: return "LOGOFF"
        case .treeConnect: return "TREE_CONNECT"
        case .treeDisconnect: return "TREE_DISCONNECT"
        case .create: return "CREATE"
        case .close: return "CLOSE"
        case .flush: return "FLUSH"
        case .read: return "READ"
        case .write: return "WRITE"
        case .lock: return "LOCK"
        case .ioctl: return "IOCTL"
        case .cancel: return "CANCEL"
        case .echo: return "ECHO"
        case .queryDirectory: return "QUERY_DIRECTORY"
        case .changeNotify: return "CHANGE_NOTIFY"
        case .queryInfo: return "QUERY_INFO"
        case .setInfo: return "SET_INFO"
        case .oplockBreak: return "OPLOCK_BREAK"
        case nil: return String(format: "CMD_0x%04x", raw)
        }
    }
}

// MARK: - Kerberos v5 (TCP/88 & UDP/88)

/// Per-connection Kerberos v5 over TCP analyzer (RFC 4120 §7.2.2, 4-byte
/// big-endian record-mark framing).
public struct KerberosConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [88]

    private struct PendingReq: Sendable {
        let message: KerberosMessage
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var pending = ReplyQueue<PendingReq>(capacity: 128)
    private let maxBufferBytes = 1_048_576

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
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
            while let (frame, consumed) = Self.popTCPFrame(&clientBuffer) {
                if let msg = KerberosMessage.parseChecked(frame) {
                    pending.append(PendingReq(message: msg, start: now, bytesOut: consumed))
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
            while let (frame, consumed) = Self.popTCPFrame(&serverBuffer) {
                guard let msg = KerberosMessage.parseChecked(frame) else { continue }
                let req = pending.removeFirst()
                out.append(
                    Self.buildTransaction(
                        transport: .tcp, client: id.client, server: id.server,
                        request: req?.message, response: msg,
                        start: req?.start ?? now, now: now,
                        bytesOut: req?.bytesOut ?? 0, bytesIn: consumed))
            }
            return out

        case .gap(.clientToServer, _):
            clientBuffer.removeAll()
            return []
        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            return unanswered(at: now)
        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        pending.removeAll().map { req in
            Self.buildTransaction(
                transport: .tcp, client: id.client, server: id.server,
                request: req.message, response: nil,
                start: req.start, now: now,
                bytesOut: req.bytesOut, bytesIn: 0)
        }
    }

    private static func popTCPFrame(_ buffer: inout ByteQueue) -> (Data, Int)? {
        let bytes = buffer.unread
        guard bytes.count >= 4 else { return nil }
        let b = bytes.startIndex
        let len =
            Int(bytes[b]) << 24 | Int(bytes[b + 1]) << 16
            | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard len >= 4, len <= 1_048_576 else {
            buffer.removeAll()
            return nil
        }
        guard bytes.count >= 4 + len else { return nil }
        let frame = Data(bytes[b..<(b + 4 + len)])
        buffer.removeFirst(4 + len)
        return (frame, 4 + len)
    }

    fileprivate static func buildTransaction(
        transport: TransportProtocol,
        client: FlowEndpoint,
        server: FlowEndpoint,
        request: KerberosMessage?,
        response: KerberosMessage?,
        start: Duration,
        now: Duration,
        bytesOut: Int,
        bytesIn: Int,
        uid: String? = nil
    ) -> Transaction {
        let realm = response?.realm ?? request?.realm
        let cname = response?.clientName ?? request?.clientName
        let sname = response?.serviceName ?? request?.serviceName
        let etype = response?.encryptionTypes.first ?? request?.encryptionTypes.first

        var buffers: [TransactionField: [UInt8]] = [:]
        if let realm { buffers[.krbRealm] = Array(realm.utf8) }
        if let cname { buffers[.krbClient] = Array(cname.utf8) }
        if let sname { buffers[.krbService] = Array(sname.utf8) }
        if let etype { buffers[.krbCipher] = Array("\(etype)".utf8) }
        if let err = response?.errorCode { buffers[.krbErrorCode] = Array("\(err)".utf8) }

        let reqLabel = request.map { typeLabel($0.messageType) }
        let respLabel = response.map { msg -> String in
            if let err = msg.errorCode {
                return msg.errorText.map { "KRB-ERROR(\(err): \($0))" } ?? "KRB-ERROR(\(err))"
            }
            return typeLabel(msg.messageType)
        }

        let query: String? = reqLabel.map { label in
            let principal = [cname, realm].compactMap { $0 }.joined(separator: "@")
            return principal.isEmpty ? label : "\(label) \(principal)"
        }

        let status: Transaction.Status
        if let response {
            if request == nil {
                status = .unmatched
            } else if response.messageType == .krbError {
                status = .error
            } else {
                status = .ok
            }
        } else {
            status = .unanswered
        }

        return Transaction(
            type: "krb5",
            transport: transport,
            client: client,
            server: server,
            start: start,
            latency: (request != nil && response != nil) ? (now >= start ? now - start : .zero) : nil,
            status: status,
            query: query,
            response: respLabel,
            bytesOut: bytesOut,
            bytesIn: bytesIn,
            uid: uid,
            buffers: buffers)
    }

    private static func typeLabel(_ type: KerberosMessageType) -> String {
        switch type {
        case .asReq: return "AS-REQ"
        case .asRep: return "AS-REP"
        case .tgsReq: return "TGS-REQ"
        case .tgsRep: return "TGS-REP"
        case .apReq: return "AP-REQ"
        case .apRep: return "AP-REP"
        case .krbSafe: return "KRB-SAFE"
        case .krbPriv: return "KRB-PRIV"
        case .krbCred: return "KRB-CRED"
        case .krbError: return "KRB-ERROR"
        }
    }
}

/// One UDP Kerberos v5 packet observation (port 88).
public struct KerberosUDPSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let message: KerberosMessage
    public let bytes: Int
    /// The UID of the flow that carried the message, set by ``FlowEngine``.
    public var uid: String?
}

extension DecodedSession {
    /// Extracts a UDP Kerberos v5 sample when a UDP/88 datagram parses as a
    /// `KerberosMessage`.
    public var kerberosUDPSample: KerberosUDPSample? {
        guard let udp,
            udp.sourcePort == 88 || udp.destinationPort == 88,
            let key = flowKey,
            let src = sourceEndpoint,
            let dst = destinationEndpoint,
            let msg = KerberosMessage.parseChecked(udp.payload)
        else { return nil }
        return KerberosUDPSample(
            flowKey: key,
            sourceEndpoint: src,
            destinationEndpoint: dst,
            message: msg,
            bytes: byteCount)
    }
}

/// Correlates UDP Kerberos v5 requests (`AS-REQ`/`TGS-REQ`) with KDC replies
/// (`AS-REP`/`TGS-REP`/`KRB-ERROR`) per UDP 5-tuple.
public struct KerberosUDPTracker: Sendable {
    public struct Configuration: Sendable {
        public var timeout: Duration
        public var maxPending: Int

        public init(timeout: Duration = .seconds(10), maxPending: Int = 10_000) {
            self.timeout = timeout
            self.maxPending = max(1, maxPending)
        }
    }

    private struct Pending: Sendable {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let request: KerberosMessage
        var start: Duration
        let bytesOut: Int
        let uid: String?
        /// Copies of the request beyond the first. The KDC may answer each.
        var retransmissions = 0
        var isAnswered = false
    }

    private let configuration: Configuration
    private var pending = LRUMap<FlowKey, Pending>()
    private var sweepClock = SweepClock()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public mutating func observe(_ sample: KerberosUDPSample, at now: Duration) -> [Transaction] {
        var out = expire(at: now)

        let isRequest = sample.message.messageType == .asReq || sample.message.messageType == .tgsReq
        if isRequest {
            let earlier = pending.remove(sample.flowKey)
            if var earlier, !earlier.isAnswered {
                if earlier.request == sample.message {
                    earlier.retransmissions += 1
                    pending.upsert(sample.flowKey, value: earlier)
                    return out
                }
                out.append(unanswered(earlier, at: now))
            }
            if pending.count >= configuration.maxPending, let evicted = pending.popLRU(),
                !evicted.value.isAnswered
            {
                out.append(unanswered(evicted.value, at: now))
            }
            pending.upsert(
                sample.flowKey,
                value: Pending(
                    client: sample.sourceEndpoint,
                    server: sample.destinationEndpoint,
                    request: sample.message,
                    start: now,
                    bytesOut: sample.bytes,
                    uid: sample.uid))
            return out
        }

        if var req = pending.remove(sample.flowKey) {
            let isRepeat = req.isAnswered
            if req.retransmissions > 0 {
                req.retransmissions -= isRepeat ? 1 : 0
                req.isAnswered = true
                if req.retransmissions > 0 { pending.upsert(sample.flowKey, value: req) }
            }
            if isRepeat { return out }
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: req.client, server: req.server,
                    request: req.request, response: sample.message,
                    start: req.start, now: now, bytesOut: req.bytesOut, bytesIn: sample.bytes,
                    uid: req.uid))
        } else {
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: sample.destinationEndpoint, server: sample.sourceEndpoint,
                    request: nil, response: sample.message,
                    start: now, now: now, bytesOut: 0, bytesIn: sample.bytes, uid: sample.uid))
        }
        return out
    }

    /// Reports requests that timed out, scanning at most once a second.
    private mutating func expire(at now: Duration) -> [Transaction] {
        let timeout = configuration.timeout
        switch sweepClock.tick(
            at: now.secondsDouble, interval: min(1, timeout.secondsDouble),
            timeout: timeout.secondsDouble)
        {
        case .notDue: return []
        case .due: break
        case .rewound: pending.updateAll { $0.start = min($0.start, now) }
        }
        let disorder = sweepClock.disorder(
            sweepingAt: now.secondsDouble, horizon: timeout.secondsDouble)
        return pending.removeIdle(longerThan: timeout.secondsDouble, disorder: disorder) {
            (now - $0.start).secondsDouble
        }.filter { !$0.isAnswered }.map { unanswered($0, at: now) }
    }

    private func unanswered(_ request: Pending, at now: Duration) -> Transaction {
        KerberosConnectionAnalyzer.buildTransaction(
            transport: .udp, client: request.client, server: request.server,
            request: request.request, response: nil,
            start: request.start, now: now, bytesOut: request.bytesOut, bytesIn: 0, uid: request.uid)
    }

    public mutating func flush(at now: Duration) -> [Transaction] {
        let all = pending.values.filter { !$0.isAnswered }.sorted { $0.start < $1.start }
        pending.removeAll()
        return all.map { unanswered($0, at: now) }
    }
}

// MARK: - LDAP v3 (TCP/389) with StartTLS handoff

/// Per-connection LDAP v3 analyzer (RFC 4511) correlating operations by
/// `messageID` and handing off `StartTLS` (`1.3.6.1.4.1.1466.20037`) upgrades
/// to `TLSConnectionAnalyzer`.
public struct LDAPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [389]

    private struct PendingOp: Sendable {
        let opName: String
        let detail: String?
        let isStartTLS: Bool
        let start: Duration
        let bytesOut: Int
        /// The name a BIND asks for, which takes effect if it succeeds.
        let bindDN: String?
        var searchEntries: Int = 0
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var bindDN: String?
    private var pendingByID: [Int: PendingOp] = [:]
    /// The StartTLS request waiting for its answer.
    private var startTLSID: Int?
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 512 * 1024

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
            // Whatever follows StartTLS is left for the TLS analyzer until the
            // server answers.
            var out: [Transaction] = []
            while !clientBuffer.isEmpty, startTLSID == nil {
                guard let msg = LDAPMessage.parseChecked(clientBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &clientBuffer) { continue }
                    break
                }
                let content = Self.operationContent(of: clientBuffer.unread)
                clientBuffer.removeFirst(msg.bytesConsumed)
                let (name, detail) = Self.describeClient(msg.operation, content: content)
                var requestedDN: String?
                if case let .bindRequest(_, dn, _) = msg.operation { requestedDN = dn }
                if case .unbindRequest = msg.operation { continue }
                if case .other(tag: 16) = msg.operation {
                    // Abandon has no answer, and neither has what it abandons.
                    if (1...4).contains(content.count),
                        let abandoned = pendingByID.removeValue(
                            forKey: content.reduce(0) { $0 << 8 | Int($1) })
                    {
                        out.append(unanswered(abandoned))
                    }
                    continue
                }
                if pendingByID.count < 512 {
                    pendingByID[msg.messageID] = PendingOp(
                        opName: name,
                        detail: detail,
                        isStartTLS: msg.isStartTLS,
                        start: now,
                        bytesOut: msg.bytesConsumed,
                        bindDN: requestedDN)
                    if msg.isStartTLS { startTLSID = msg.messageID }
                }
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
                guard let msg = LDAPMessage.parseChecked(serverBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &serverBuffer) { continue }
                    break
                }
                let content = Self.operationContent(of: serverBuffer.unread)
                serverBuffer.removeFirst(msg.bytesConsumed)
                switch msg.operation {
                case .searchResultEntry:
                    pendingByID[msg.messageID]?.searchEntries += 1
                    continue
                // SearchResultReference and IntermediateResponse precede the
                // operation's result.
                case .other(tag: 19), .other(tag: 25):
                    continue
                default:
                    break
                }
                guard let req = pendingByID.removeValue(forKey: msg.messageID) else { continue }
                if msg.messageID == startTLSID { startTLSID = nil }
                let (resultCode, diag) = Self.extractResult(msg.operation, content: content)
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
                        buffers: buffers))

                if req.isStartTLS && resultCode == 0 {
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
            startTLSID = nil
            return []
        case .closed:
            let remaining = pendingByID.values.sorted { $0.start < $1.start }
            pendingByID.removeAll()
            return remaining.map(unanswered)
        }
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
            buffers: [.ldapOperation: Array(req.opName.utf8)])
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
