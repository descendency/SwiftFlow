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

    private struct PendingRequest: Sendable {
        let command: SMB2Command?
        let commandName: String
        let start: Duration
        let bytesOut: Int
        let detail: String?
        let writeFile: FileObject?
    }

    private let computesMD5: Bool
    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var ntlm = NTLMStateTracker()
    private var dialectHex: String?
    private var sharesByTreeID: [UInt32: String] = [:]
    private var pendingByMessageID: [UInt64: PendingRequest] = [:]
    private let maxBufferBytes = 4 * 1024 * 1024
    private let maxPendingRequests = 512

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
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            drainClient(at: now)
            return []

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            return drainServer(at: now)

        case .gap(.clientToServer, _):
            clientBuffer.removeAll()
            return []

        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            return []

        case .closed:
            let remaining = pendingByMessageID.values.sorted { $0.start < $1.start }
            pendingByMessageID.removeAll()
            return remaining.map { req in
                var buffers: [TransactionField: [UInt8]] = [
                    .smbCommand: Array(req.commandName.utf8)
                ]
                if let d = dialectHex { buffers[.smbDialect] = Array(d.utf8) }
                ntlm.populateBuffers(&buffers)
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
        }
    }

    private mutating func drainClient(at now: Duration) {
        while !clientBuffer.isEmpty {
            guard let unframed = SMB2Message.unframeNetBIOS(clientBuffer.unread) else {
                if Self.skipNonSMBFrame(in: &clientBuffer) { continue }
                break
            }
            let wireLen = unframed.bytesConsumed
            let payload = Data(unframed.payload)
            clientBuffer.removeFirst(wireLen)
            for msg in Self.walkCompound(payload) {
                ingestClientMessage(msg, wireBytes: wireLen, at: now)
            }
        }
    }

    /// Drops the NetBIOS frame at the front when it cannot hold an SMB2
    /// message (a session keepalive, say). Returns `false` when more data is
    /// needed first, or when the stream is no longer frame-aligned.
    private static func skipNonSMBFrame(in buffer: inout ByteQueue) -> Bool {
        let bytes = buffer.unread
        guard bytes.count >= 4 else { return false }
        let b = bytes.startIndex
        let type = bytes[b]
        guard type == 0x00 || (0x81...0x85).contains(type) else {
            buffer.removeAll()
            return false
        }
        let length = Int(bytes[b + 1]) << 16 | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard bytes.count >= 4 + length else { return false }
        buffer.removeFirst(4 + length)
        return true
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !serverBuffer.isEmpty {
            guard let unframed = SMB2Message.unframeNetBIOS(serverBuffer.unread) else {
                if Self.skipNonSMBFrame(in: &serverBuffer) { continue }
                break
            }
            let wireLen = unframed.bytesConsumed
            let payload = Data(unframed.payload)
            serverBuffer.removeFirst(wireLen)
            for msg in Self.walkCompound(payload) {
                if let tx = ingestServerMessage(msg, wireBytes: wireLen, at: now) {
                    out.append(tx)
                }
            }
        }
        return out
    }

    private mutating func ingestClientMessage(_ msg: SMB2Message, wireBytes: Int, at now: Duration) {
        // CANCEL has no response and reuses the ID of the request it cancels.
        if msg.command == .cancel { return }
        let cmdName = Self.commandName(msg.command, raw: msg.commandRaw)
        var detail: String?
        var writeFile: FileObject?

        switch msg.body {
        case let .sessionSetup(_, ntlmMsg):
            if let ntlmMsg {
                ntlm.observe(ntlmMsg)
                if let user = ntlm.userName {
                    detail = ntlm.resolvedDomain.map { "\($0)\\\(user)" } ?? user
                }
            }
        case let .treeConnectRequest(path):
            detail = path
            if msg.treeID != 0 { sharesByTreeID[msg.treeID] = path }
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

        if pendingByMessageID.count >= maxPendingRequests,
            let oldest = pendingByMessageID.min(by: { $0.value.start < $1.value.start })
        {
            pendingByMessageID.removeValue(forKey: oldest.key)
        }
        pendingByMessageID[msg.messageID] = PendingRequest(
            command: msg.command,
            commandName: cmdName,
            start: now,
            bytesOut: wireBytes,
            detail: detail,
            writeFile: writeFile)
    }

    private mutating func ingestServerMessage(
        _ msg: SMB2Message, wireBytes: Int, at now: Duration
    ) -> Transaction? {
        if case let .negotiateResponse(dialect, _, _) = msg.body {
            dialectHex = String(format: "0x%04x", dialect)
        }
        if case let .sessionSetup(_, ntlmMsg) = msg.body, let ntlmMsg {
            ntlm.observe(ntlmMsg)
        }

        // STATUS_PENDING is an interim reply: the request stays open until the
        // final response arrives under the same message ID.
        if msg.status == 0x0000_0103 { return nil }

        let cmdName = Self.commandName(msg.command, raw: msg.commandRaw)
        let req = pendingByMessageID.removeValue(forKey: msg.messageID)

        if msg.command == .treeConnect && msg.status == 0, let path = req?.detail, msg.treeID != 0 {
            sharesByTreeID[msg.treeID] = path
        }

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
        if let share = sharesByTreeID[msg.treeID] ?? (msg.command == .treeConnect ? req?.detail : nil) {
            buffers[.smbShare] = Array(share.utf8)
        }
        if msg.command == .create, let name = req?.detail {
            buffers[.smbFilename] = Array(name.utf8)
        }
        ntlm.populateBuffers(&buffers)

        let query = req.map { r in r.detail.map { "\(r.commandName) \($0)" } ?? r.commandName }
        // 0x00000000 = STATUS_SUCCESS; 0xC0000016 = STATUS_MORE_PROCESSING_REQUIRED (normal NTLM challenge).
        let isOK = msg.status == 0 || msg.status == 0xC000_0016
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
    private var pending: [PendingReq] = []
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
                if let msg = KerberosMessage.parseChecked(frame), pending.count < 128 {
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
                let req = pending.isEmpty ? nil : pending.removeFirst()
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
            return []
        case .closed:
            let out = pending.map { req in
                Self.buildTransaction(
                    transport: .tcp, client: id.client, server: id.server,
                    request: req.message, response: nil,
                    start: req.start, now: now,
                    bytesOut: req.bytesOut, bytesIn: 0)
            }
            pending.removeAll()
            return out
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
        bytesIn: Int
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
            if pending.count >= configuration.maxPending, let evicted = pending.popLRU() {
                out.append(
                    KerberosConnectionAnalyzer.buildTransaction(
                        transport: .udp, client: evicted.value.client, server: evicted.value.server,
                        request: evicted.value.request, response: nil,
                        start: evicted.value.start, now: now, bytesOut: evicted.value.bytesOut, bytesIn: 0))
            }
            pending.upsert(
                sample.flowKey,
                value: Pending(
                    client: sample.sourceEndpoint,
                    server: sample.destinationEndpoint,
                    request: sample.message,
                    start: now,
                    bytesOut: sample.bytes))
            return out
        }

        if let req = pending.remove(sample.flowKey) {
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: req.client, server: req.server,
                    request: req.request, response: sample.message,
                    start: req.start, now: now, bytesOut: req.bytesOut, bytesIn: sample.bytes))
        } else {
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: sample.destinationEndpoint, server: sample.sourceEndpoint,
                    request: nil, response: sample.message,
                    start: now, now: now, bytesOut: 0, bytesIn: sample.bytes))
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
        }.map { request in
            KerberosConnectionAnalyzer.buildTransaction(
                transport: .udp, client: request.client, server: request.server,
                request: request.request, response: nil,
                start: request.start, now: now, bytesOut: request.bytesOut, bytesIn: 0)
        }
    }

    public mutating func flush(at now: Duration) -> [Transaction] {
        let all = pending.values.sorted { $0.start < $1.start }
        pending.removeAll()
        return all.map { e in
            KerberosConnectionAnalyzer.buildTransaction(
                transport: .udp, client: e.client, server: e.server,
                request: e.request, response: nil,
                start: e.start, now: now, bytesOut: e.bytesOut, bytesIn: 0)
        }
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
        var searchEntries: Int = 0
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var bindDN: String?
    private var pendingByID: [Int: PendingOp] = [:]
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
            while !clientBuffer.isEmpty, !pendingByID.values.contains(where: \.isStartTLS) {
                guard let msg = LDAPMessage.parseChecked(clientBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &clientBuffer) { continue }
                    break
                }
                clientBuffer.removeFirst(msg.bytesConsumed)
                let (name, detail) = Self.describeClient(msg.operation)
                if case let .bindRequest(_, dn, _) = msg.operation {
                    bindDN = dn
                }
                if case .unbindRequest = msg.operation { continue }
                if pendingByID.count < 512 {
                    pendingByID[msg.messageID] = PendingOp(
                        opName: name,
                        detail: detail,
                        isStartTLS: msg.isStartTLS,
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
            while !serverBuffer.isEmpty {
                guard let msg = LDAPMessage.parseChecked(serverBuffer.unread) else {
                    if Self.skipUnparsedElement(in: &serverBuffer) { continue }
                    break
                }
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
                let (resultCode, diag) = Self.extractResult(msg.operation)
                var buffers: [TransactionField: [UInt8]] = [
                    .ldapOperation: Array(req.opName.utf8),
                    .ldapResultCode: Array("\(resultCode)".utf8),
                ]
                if let bindDN, !bindDN.isEmpty { buffers[.ldapBindDN] = Array(bindDN.utf8) }
                if req.opName == "SEARCH", let base = req.detail {
                    buffers[.ldapBaseDN] = Array(base.utf8)
                }

                let query = req.detail.map { "\(req.opName) \($0)" } ?? req.opName
                let response: String
                if req.opName == "SEARCH" && resultCode == 0 {
                    response = "success (\(req.searchEntries) entries)"
                } else if resultCode == 0 {
                    response = "success"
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
                        status: resultCode == 0 ? .ok : .error,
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
            return []
        case .closed:
            let remaining = pendingByID.values.sorted { $0.start < $1.start }
            pendingByID.removeAll()
            return remaining.map { req in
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
        }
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

    private static func describeClient(_ op: LDAPOperation) -> (String, String?) {
        switch op {
        case let .bindRequest(_, dn, _): return ("BIND", dn.isEmpty ? "anonymous" : dn)
        case .unbindRequest: return ("UNBIND", nil)
        case let .searchRequest(base, _, _): return ("SEARCH", base)
        case let .extendedRequest(oid): return (oid == LDAPMessage.startTLSOID ? "STARTTLS" : "EXTENDED", oid)
        case let .other(tag): return ("OP_\(tag)", nil)
        default: return ("LDAP", nil)
        }
    }

    private static func extractResult(_ op: LDAPOperation) -> (Int, String) {
        switch op {
        case let .bindResponse(code, _, diag): return (code, diag)
        case let .searchResultDone(code, _, diag): return (code, diag)
        case let .extendedResponse(code, _): return (code, "")
        default: return (0, "")
        }
    }
}
