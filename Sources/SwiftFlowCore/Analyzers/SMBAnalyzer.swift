import Foundation
import SwiftPacketCore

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

    /// A user that the client names without such a message.
    mutating func note(user: String, domain: String) {
        if !user.isEmpty { userName = user }
        if !domain.isEmpty { userDomain = domain }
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
/// SMB2 chains, correlates requests and responses by 64-bit `messageID`, tracks
/// NTLM authentication via `NTLMStateTracker`, and extracts `TREE_CONNECT` share
/// paths and `CREATE` filenames. Files that were read or written from their
/// start are on the transaction that closes them. With the keys of the sessions
/// it also opens encrypted messages and checks signatures. The calls of DCE-RPC in
/// named pipes have transactions of their own.
///
/// A connection that stays with SMB 1 is analyzed as well.
public struct SMB2ConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [445]

    public static func matchesContent(_ data: Data) -> Bool {
        SMB2Message.looksLikeSMB2(data) || SMB1Message.looksLikeSMB1(data)
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    private struct PendingRequest: Sendable {
        let commandName: String
        let start: Duration
        let bytesOut: Int
        let detail: String?
        let tree: Tree
        /// The login this request is a step of, kept here until the server
        /// gives the session its ID.
        let login: NTLMStateTracker?
        /// The same login as a transaction of its own.
        var ntlm: NTLMLogin?
        var details = ProtocolDetails()
        /// The open file that it is about, and the place in it.
        var file: Int?
        /// The open pipe that it is about.
        var pipe: Int?
        var offset: UInt64 = 0
        /// How many bytes it writes there.
        var count = 0
        /// The size that it gives the file.
        var size: UInt64?
        var level: SMB2InformationLevel?
        /// What the client sends to a device or a pipe.
        var control: Data?
        /// What it does with the file, and the name that it gives it.
        var actions: [String] = []
        var newName: String?
    }

    private typealias OpenFile = SMBOpenFile
    private typealias Tree = SMBTree

    private let fileOptions: FileOptions
    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    /// Who is logged in, by session: one connection may carry several users.
    private var logins: [UInt64: NTLMStateTracker] = [:]
    /// The NTLM logins that go on, by session.
    private var ntlmLogins: [UInt64: NTLMLogin] = [:]
    /// Those that ended with the messages at hand, and the calls in pipes.
    private var inner: [Transaction] = []
    private var calls: RemoteCallPipes<SMB2FileID>
    /// What is said in SMB 1, which most connections do not use.
    private var old: SMB1Session?
    private var dialectHex: String?
    private var shares: [Tree: String] = [:]
    /// Which of them lead to pipes.
    private var pipes: Set<Tree> = []
    private var pendingByMessageID: [UInt64: PendingRequest] = [:]
    /// Reads what each message holds, encrypted or not.
    private var connection: SMB2Connection
    private var openFiles: [Int: OpenFile] = [:]
    private var handles: [SMB2FileID: Int] = [:]
    private var fileCount = 0
    /// Room for data that arrives ahead of its turn, in all files.
    private var room = 16 * 1024 * 1024
    /// Who has logged in on this connection.
    private var users: Set<String> = []
    private var later = ProtocolDetails()
    /// Bytes to come of messages too large to buffer.
    private var clientBytesToSkip = 0
    private var serverBytesToSkip = 0
    /// Cleared by a loss, until a delivery starts with a message again.
    private var isClientAligned = true
    private var isServerAligned = true
    private let maxPendingRequests = 512
    private let maxLogins = 64
    private let maxShares = 1024
    private let maxFiles = 4096
    /// What a client writes to a pipe looks like the input of this control.
    private static let pipeCode: UInt32 = 0x0011_C017
    private static let version = Array("SMB2".utf8)
    /// The largest reads and writes in common use are 8 MiB.
    private static let maxMessageBytes = 8 * 1024 * 1024 + 4096

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, fileOptions: true)
    }

    /// Creates an analyzer that treats files as `fileOptions` says.
    public init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, sessionKeys: [:], fileOptions: fileOptions)
    }

    /// `sessionKeys` has the key of each session by the number of the session.
    public init(connection: TCPConnectionID, sessionKeys: [UInt64: Data], fileOptions: FileOptions = FileOptions()) {
        self.id = connection
        self.fileOptions = fileOptions
        self.connection = SMB2Connection(sessionKeys: sessionKeys)
        calls = RemoteCallPipes(client: connection.client, server: connection.server)
    }

    public var connectionDetails: ProtocolDetails { old.map { later.adding($0.later) } ?? later }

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
            loseFileData(fromClient: true)
            return []

        case .gap(.serverToClient, let length):
            serverBuffer.removeAll()
            isServerAligned = serverBytesToSkip >= length
            serverBytesToSkip = max(0, serverBytesToSkip - length)
            loseFileData(fromClient: false)
            return []

        case .closed:
            // Nobody knows the version if nothing answers an offer of both.
            if old?.offersBoth == true { old?.forgetOffer() } else if old?.hasOffer == true { pendingByMessageID[0] = nil }
            let remaining = pendingByMessageID.sorted { ($0.value.start, $0.key) < ($1.value.start, $1.key) }.map(\.value)
            pendingByMessageID.removeAll()
            let unfinished = ntlmLogins.sorted { $0.key < $1.key }.map(\.value) + remaining.compactMap(\.ntlm)
            ntlmLogins.removeAll()
            var events = remaining.map(unanswered)
            events += unfinished.map { $0.transaction(isOK: nil) }
            events += unclosed()
            if let last = old?.finish() { events += last }
            events += calls.finish()
            return events
        }
    }

    /// Some message is missing, which may hold a part of any open file.
    private mutating func loseFileData(fromClient: Bool) {
        old?.lose(fromClient: fromClient)
        calls.lose(from: fromClient ? .clientToServer : .serverToClient)
        for file in openFiles.keys {
            if fromClient { openFiles[file]?.written.lose() } else { openFiles[file]?.read.lose() }
        }
    }

    /// The files that were still open at the end of the connection.
    private mutating func unclosed() -> [Transaction] {
        defer { openFiles = [:] }
        return openFiles.values.sorted { $0.start < $1.start }.compactMap { file in
            let files = file.files()
            guard !files.isEmpty else { return nil }
            var buffers: [TransactionField: [UInt8]] = [.smbFilename: Array(file.name.utf8), .smbVersion: Self.version]
            if let dialectHex { buffers[.smbDialect] = Array(dialectHex.utf8) }
            if let share = shares[file.tree] { buffers[.smbShare] = Array(share.utf8) }
            logins[file.tree.sessionID]?.populateBuffers(&buffers)
            return Transaction(
                type: "smb", transport: .tcp, client: id.client, server: id.server, start: file.start,
                latency: nil, status: .unanswered, query: "FILE \(file.name)", response: nil, bytesOut: 0,
                bytesIn: 0, buffers: buffers, files: files)
        }
    }

    private func unanswered(_ req: PendingRequest) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .smbCommand: Array(req.commandName.utf8), .smbVersion: Self.version,
        ]
        if let d = dialectHex { buffers[.smbDialect] = Array(d.utf8) }
        (req.login ?? logins[req.tree.sessionID])?.populateBuffers(&buffers)
        return Transaction(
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
            buffers: buffers,
            details: req.details)
    }

    private static func append(
        _ data: Data, to buffer: inout ByteQueue, skipping count: inout Int, isAligned: inout Bool
    ) {
        if !isAligned {
            guard matchesContent(data) else { return }
            isAligned = true
        }
        let skipped = min(count, data.count)
        count -= skipped
        if skipped < data.count { buffer.append(skipped == 0 ? data : data.dropFirst(skipped)) }
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !clientBuffer.isEmpty {
            if let message = Self.oldMessage(in: clientBuffer) {
                let count = clientBuffer.count - message.left
                clientBuffer.removeFirst(count)
                receiveOld(message.data, bytes: count, fromClient: true, at: now, into: &out)
                continue
            }
            guard let unframed = SMB2Message.unframeNetBIOS(clientBuffer.unread) else {
                if Self.skipFrame(in: &clientBuffer, skipping: &clientBytesToSkip) {
                    if clientBytesToSkip > 0 { loseFileData(fromClient: true) }
                    continue
                }
                break
            }
            let wireLen = unframed.bytesConsumed
            var tree = Tree(sessionID: 0, treeID: 0)
            /// The file or the pipe that an earlier request of this packet opens.
            var created: Int?
            var createdPipe: Int?
            switch connection.receive(unframed.payload, fromServer: false) {
            case .oldNegotiate: break
            case .messages(let list):
                for item in list {
                    let msg = item.message
                    // A related request (flag 4) works on what the one before it
                    // did, and may not repeat the IDs.
                    if msg.flags & 4 == 0 {
                        tree = Tree(sessionID: msg.sessionID, treeID: msg.treeID)
                        (created, createdPipe) = (nil, nil)
                    }
                    if let evicted = ingestClientMessage(
                        msg, item.protection, tree: tree, created: &created, createdPipe: &createdPipe, wireBytes: wireLen, at: now)
                    {
                        out.append(evicted)
                    }
                }
            case .sealed: later.add("smb.encryption", "sealed")
            case nil: break
            }
            clientBuffer.removeFirst(wireLen)
        }
        return out + takeInner()
    }

    /// The whole message of SMB 1 at the front, and how many bytes follow it.
    private static func oldMessage(in buffer: ByteQueue) -> (data: Data, left: Int)? {
        let bytes = buffer.unread
        let b = bytes.startIndex
        // The first byte of each version's mark is enough for most messages.
        guard bytes.count >= 8, bytes[b + 4] == 0xFF, SMB1Message.looksLikeSMB1(bytes) else { return nil }
        let length = Int(bytes[b + 1]) << 16 | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard bytes.count >= 4 + length else { return nil }
        return (bytes[(b + 4)..<(b + 4 + length)], bytes.count - 4 - length)
    }

    private mutating func receiveOld(_ data: Data, bytes: Int, fromClient: Bool, at now: Duration, into out: inout [Transaction]) {
        guard let message = SMB1Message.parse(data) else { return }
        if case .negotiate? = message.blocks.first?.contents, fromClient, !message.isResponse {
            // A client that also speaks SMB1 may ask in that protocol first,
            // and gets an SMB2 answer (MS-SMB2 §3.3.5.3).
            later.add("smb.negotiate", "smb1")
            pendingByMessageID[0] = PendingRequest(
                commandName: Self.commandName(.negotiate, raw: 0), start: now,
                bytesOut: bytes, detail: nil, tree: Tree(sessionID: 0, treeID: 0), login: nil)
        } else if !fromClient, message.command == 0x72, old?.hasOffer == true {
            pendingByMessageID[0] = nil
        }
        // Taken out, so that its files have one owner.
        var session = old ?? SMB1Session(connection: id, fileOptions: fileOptions)
        old = nil
        if fromClient {
            session.request(message, bytes: bytes, at: now, into: &out)
        } else {
            session.reply(message, bytes: bytes, at: now, into: &out)
        }
        old = session
    }

    private mutating func takeInner() -> [Transaction] {
        defer { if !inner.isEmpty { inner = [] } }
        return inner
    }

    /// The server asks for the next step of a login, or ends it.
    private mutating func answer(_ login: NTLMLogin, with message: SMB2Message, at now: Duration) {
        var login = login
        if case .sessionSetup(let token, _) = message.body { login.read(token, fromServer: true) }
        // 0xC0000016 asks for more.
        guard message.status == 0xC000_0016 else {
            let code = String(format: "0x%08x", message.status)
            return inner.append(login.transaction(isOK: message.status >> 30 != 3, code: code, at: now))
        }
        if let earlier = ntlmLogins.updateValue(login, forKey: message.sessionID) {
            inner.append(earlier.transaction(isOK: nil))
        } else if ntlmLogins.count > maxLogins, let other = ntlmLogins.keys.first(where: { $0 != message.sessionID }) {
            inner.append(ntlmLogins.removeValue(forKey: other)!.transaction(isOK: nil))
        }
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
        // A message of SMB 1 can be shorter, and the next byte tells.
        guard bytes.count >= 5 || type != 0 || length < 35 || length >= 64 else { return false }
        let isOld = bytes.count >= 5 && bytes[b + 4] == 0xFF
        guard length < (isOld ? 35 : 64) || type != 0 || length > maxMessageBytes else { return false }
        let available = bytes.count
        buffer.removeFirst(4 + length)
        skipping = max(0, 4 + length - available)
        return true
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !serverBuffer.isEmpty {
            if let message = Self.oldMessage(in: serverBuffer) {
                let count = serverBuffer.count - message.left
                serverBuffer.removeFirst(count)
                receiveOld(message.data, bytes: count, fromClient: false, at: now, into: &out)
                continue
            }
            guard let unframed = SMB2Message.unframeNetBIOS(serverBuffer.unread) else {
                if Self.skipFrame(in: &serverBuffer, skipping: &serverBytesToSkip) {
                    if serverBytesToSkip > 0 { loseFileData(fromClient: false) }
                    continue
                }
                break
            }
            let wireLen = unframed.bytesConsumed
            switch connection.receive(unframed.payload, fromServer: true) {
            case .messages(let list):
                for item in list {
                    if let tx = ingestServerMessage(item.message, item.protection, wireBytes: wireLen, at: now) {
                        out.append(tx)
                    }
                }
            case .sealed: later.add("smb.encryption", "sealed")
            case .oldNegotiate, nil: break
            }
            serverBuffer.removeFirst(wireLen)
        }
        return out + takeInner()
    }

    /// Returns the request that made room for this one, if one had to.
    private mutating func ingestClientMessage(
        _ msg: SMB2Message, _ protection: SMB2Connection.Protection, tree: Tree, created: inout Int?, createdPipe: inout Int?,
        wireBytes: Int, at now: Duration
    ) -> Transaction? {
        // CANCEL has no response and reuses the ID of the request it cancels.
        if msg.command == .cancel {
            later.add("smb.command", "CANCEL")
            return nil
        }
        let cmdName = Self.commandName(msg.command, raw: msg.commandRaw)
        var detail: String?
        var login: NTLMStateTracker?
        var ntlm: NTLMLogin?
        var details = ProtocolDetails()
        details.add(protection)
        var file: Int?
        var pipe: Int?
        var offset: UInt64 = 0
        var (count, size) = (0, UInt64?.none)
        var (actions, newName) = ([String](), String?.none)
        var level: SMB2InformationLevel?
        var control: Data?
        func open(_ name: String) -> Int? {
            // A pipe carries messages.
            guard openFiles.count < maxFiles, !pipes.contains(tree) else { return nil }
            fileCount += 1
            openFiles[fileCount] = OpenFile(name: name, start: now, tree: tree, fileOptions: fileOptions)
            return fileCount
        }
        func find(_ id: SMB2FileID) -> Int? {
            if id.isPrevious { return created }
            if let file = handles[id] { return file }
            // It was opened before the capture began.
            let file = open("")
            handles[id] = file
            return file
        }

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
        case .raw, .negotiateRequest, .negotiateResponse:
            break
        }
        switch msg.command.flatMap({ Self.plainCommands.contains($0) ? nil : msg.contents }) {
        case .negotiate(let offer): details.add(offer.contexts)
        case .sessionSetup(let token, let previous, let bindsChannel):
            if NTLMLogin.message(in: token) != nil {
                ntlm = ntlmLogins.removeValue(forKey: tree.sessionID) ?? NTLMLogin(carrier: "smb", client: id.client, server: id.server, at: now)
                ntlm?.read(token, fromServer: false)
            }
            details.addLogin(token, user: detail, users: &users)
            if previous != 0 { details.add("login", "again") }
            if bindsChannel { details.add("login", "channel") }
        case .create(let request):
            detail = request.name.isEmpty ? nil : request.name
            details.add(request)
            file = open(request.name)
            created = file
            if pipes.contains(tree) {
                pipe = calls.open(request.name)
                createdPipe = pipe
            }
            actions = request.deletesOnClose ? ["open", "delete"] : ["open"]
        case .read(let id, let place, _):
            pipe = id.isPrevious ? createdPipe : calls.find(id)
            (file, offset) = (pipe == nil ? find(id) : nil, place)
            actions = ["read"]
        case .write(let id, let place, let data):
            pipe = id.isPrevious ? createdPipe : handles[id] == nil ? calls.find(id, sending: data) : nil
            (file, offset, count) = (pipe == nil ? find(id) : nil, place, data.count)
            actions = ["write"]
            if let pipe { calls.read(data, pipe, from: .clientToServer, at: now, into: &inner) }
            if let file { openFiles[file]?.written.add(data, at: place, room: &room) }
            if pipe != nil || pipes.contains(tree), case .pipe(let call)? = SMB2ControlData.parse(data, code: Self.pipeCode, isReply: false) {
                details.add(call)
            }
        case .close(let id):
            file = id.isPrevious ? created : handles[id]
            pipe = id.isPrevious ? createdPipe : calls.find(id)
            actions = ["close"]
        case .lock(_, let locks): details.add("lock", locks.lazy.map { "\($0.kind)" })
        case .control(let id, let code, let input):
            details.add("ioctl", Self.controlName(code))
            control = input
            if code == Self.pipeCode {
                pipe = id.isPrevious ? createdPipe : calls.find(id, sending: input)
                if let pipe { calls.read(input, pipe, from: .clientToServer, at: now, into: &inner) }
            }
        case .queryInfo(_, let asked, _, _): level = asked
        case .setInfo(let id, let asked, _, let data):
            let information = SMB2Information.parse(data, asked)
            details.add("info", Self.informationName(information, isChange: true))
            switch information {
            case .rename(let name, _)?:
                details.add("newName", name)
                (newName, actions) = (name, ["rename"])
            case .disposition(true)?: actions = ["delete"]
            case .endOfFile(let end)?: (file, size) = (find(id), end)
            case .basic?: actions = ["set-attribute"]
            default: break
            }
            // A handle from before the capture has no name.
            if !actions.isEmpty { file = id.isPrevious ? created : handles[id] }
        default: break
        }

        var evicted: Transaction?
        if pendingByMessageID.count >= maxPendingRequests,
            let oldest = pendingByMessageID.min(by: { $0.value.start < $1.value.start })
        {
            pendingByMessageID.removeValue(forKey: oldest.key)
            evicted = unanswered(oldest.value)
            if let login = oldest.value.ntlm { inner.append(login.transaction(isOK: nil)) }
        }
        pendingByMessageID[msg.messageID] = PendingRequest(
            commandName: cmdName,
            start: now,
            bytesOut: wireBytes,
            detail: detail,
            tree: tree,
            login: login,
            ntlm: ntlm,
            details: details,
            file: file,
            pipe: pipe,
            offset: offset,
            count: count,
            size: size,
            level: level,
            control: control,
            actions: actions,
            newName: newName)
        return evicted
    }

    private mutating func ingestServerMessage(
        _ msg: SMB2Message, _ protection: SMB2Connection.Protection, wireBytes: Int, at now: Duration
    ) -> Transaction? {
        if case let .negotiateResponse(dialect, _, _) = msg.body {
            old?.forgetOffer()
            // This one means "ask again in SMB2", so the negotiation goes on.
            if dialect == 0x02FF {
                pendingByMessageID.removeValue(forKey: msg.messageID)
                return nil
            }
            dialectHex = String(format: "0x%04x", dialect)
        }
        // STATUS_PENDING is an interim reply: the request stays open until the
        // final response arrives under the same message ID.
        if msg.status == 0x0000_0103 {
            pendingByMessageID[msg.messageID]?.details.add("async", "pending")
            return nil
        }
        // The server breaks an oplock or a lease by itself, under an ID that no
        // request has (MS-SMB2 §3.3.4.6).
        if msg.command == .oplockBreak, msg.messageID == .max {
            later.add("smb.oplock", "break")
            return nil
        }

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
            if let ntlm = req?.ntlm { answer(ntlm, with: msg, at: now) }
        }
        let login = logins[msg.sessionID] ?? req?.login ?? req.flatMap { logins[$0.tree.sessionID] }

        // An asynchronous response (flag 2) has another field in place of
        // the tree ID; the request has the right one, except the request that
        // connects to the tree.
        if let req, let file = req.file {
            if req.count > 0, msg.status >> 30 == 3 { openFiles[file]?.written.fail(req.offset, req.count, &room) }
            if let size = req.size, msg.status == 0 { openFiles[file]?.written.setSize(size, &room) }
        }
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
        if msg.command == .treeDisconnect, msg.status == 0 {
            shares.removeValue(forKey: tree)
            pipes.remove(tree)
        }

        var details = req?.details ?? ProtocolDetails()
        details.add(protection)
        if isAsync, msg.status == 0xC000_0120 { details.add("async", "cancelled") }
        var files: [FileObject] = []
        switch msg.command.flatMap({ Self.plainCommands.contains($0) ? nil : msg.contents }) {
        case .negotiateReply(let answer): details.add(answer.contexts)
        case .sessionSetupReply(_, let flags):
            if flags.contains(.guest) { details.add("login", "guest") }
            if flags.contains(.anonymous) { details.add("login", "anonymous") }
            if flags.contains(.encrypts) { details.add("encryption", "session") }
        case .treeConnectReply(let share):
            details.add("share", "\(share.kind)")
            if share.kind == .pipe, pipes.count < maxShares { pipes.insert(tree) }
            if share.encrypts { details.add("encryption", "share") }
        case .createReply(let answer):
            if let file = req?.file {
                handles[answer.file] = file
                openFiles[file]?.note(
                    size: answer.size, written: answer.written, accessed: answer.accessed, created: answer.created, changed: answer.changed)
            }
            if let pipe = req?.pipe { calls.confirm(pipe, as: answer.file) }
            details.add("size", answer.size > 0 ? String(answer.size) : nil)
            if let file = req?.file, answer.size > 0 {
                openFiles[file]?.read.expect(answer.size)
                openFiles[file]?.written.expect(answer.size)
            }
        case .readReply(let data):
            if let file = req?.file { openFiles[file]?.read.add(data, at: req!.offset, room: &room) }
            if let pipe = req?.pipe { calls.read(data, pipe, from: .serverToClient, at: now, into: &inner) }
        case .output(let data):
            if let level = req?.level {
                details.add("info", Self.informationName(SMB2Information.parse(data, level), isChange: false))
            }
        case .controlReply(_, let code, let output):
            if let pipe = req?.pipe { calls.read(output, pipe, from: .serverToClient, at: now, into: &inner) }
            if let input = req?.control, case .pipe(let call)? = SMB2ControlData.parse(input, code: code, isReply: false) {
                details.add(call)
            }
        default: break
        }
        var facts: [ProtocolFacts] = []
        if let req, let id = req.file, var file = openFiles[id] {
            var previousName: String?
            if msg.status == 0, let newName = req.newName {
                previousName = file.currentName
                file.currentName = newName
                openFiles[id]?.currentName = newName
            }
            facts = req.actions.isEmpty ? [file.facts(nil)] : req.actions.map { file.facts($0, previousName: previousName) }
        }
        if let file = req?.file, msg.command == .close || msg.command == .create && msg.status >> 30 == 3 {
            if let closed = openFiles.removeValue(forKey: file) {
                files = closed.files()
                closed.read.release(&room)
                closed.written.release(&room)
            }
            if handles.count > 2 * maxFiles { handles = handles.filter { openFiles[$0.value] != nil } }
        }

        if let pipe = req?.pipe, msg.command == .close || msg.command == .create && msg.status >> 30 == 3 { inner += calls.close(pipe) }

        let statusHex = String(format: "0x%08x", msg.status)
        var buffers: [TransactionField: [UInt8]] = [
            .smbCommand: Array(cmdName.utf8),
            .smbStatus: Array(statusHex.utf8),
            .smbVersion: Self.version,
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

        return Transaction(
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
            buffers: buffers,
            details: details,
            files: files,
            facts: facts)
    }

    /// Those that say nothing beyond their name and status.
    private static let plainCommands: Set<SMB2Command> = [
        .logoff, .treeDisconnect, .flush, .cancel, .echo, .queryDirectory, .changeNotify, .oplockBreak,
    ]
    private static func controlName(_ code: UInt32) -> String {
        SMB2ControlData.name(code) ?? String(format: "0x%08x", code)
    }
    static func informationName(_ information: SMB2Information?, isChange: Bool) -> String? {
        switch information {
        case .basic: "basic"
        case .standard: "standard"
        case .rename: "rename"
        case .disposition: "disposition"
        case .endOfFile: "end-of-file"
        case .all: "file-all"
        case .volume: "volume"
        case .volumeSize: "size"
        case .volumeAttributes: "attributes"
        case .security: isChange ? "security-set" : "security"
        default: nil
        }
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

extension ProtocolDetails {
    fileprivate mutating func add(_ protection: SMB2Connection.Protection) {
        switch protection {
        case .none: break
        case .signed(let algorithm, let isValid):
            switch algorithm {
            case .hmacSHA256: add("signing", "hmac-sha256")
            case .aesCMAC: add("signing", "aes-cmac")
            case .aesGMAC: add("signing", "aes-gmac")
            }
            if isValid == false { add("signing", "invalid") }
        case .encrypted(let cipher):
            switch cipher {
            case .aes128CCM: add("encryption", "aes-128-ccm")
            case .aes128GCM: add("encryption", "aes-128-gcm")
            case .aes256CCM: add("encryption", "aes-256-ccm")
            case .aes256GCM: add("encryption", "aes-256-gcm")
            }
        }
    }
    fileprivate mutating func add(_ contexts: [SMB2NegotiateContext]) {
        for context in contexts {
            switch context {
            case .preauthentication: add("context", "preauth")
            case .encryption: add("context", "encryption")
            case .compression: add("context", "compression")
            case .serverName(let name):
                add("context", "netname")
                add("serverName", name)
            case .signing: add("context", "signing")
            case .transport: add("context", "transport")
            case .remoteMemory: add("context", "rdma")
            case .other(let type, _): add("context", "type \(type)")
            }
        }
    }
    fileprivate mutating func add(_ open: SMB2Create) {
        addDisposition(open.disposition, isDirectory: open.isDirectory, deletesOnClose: open.deletesOnClose)
        switch open.oplock {
        case .none, .lease: break
        case .levelTwo: add("oplock", "level-two")
        case .exclusive: add("oplock", "exclusive")
        case .batch: add("oplock", "batch")
        }
        for context in open.contexts {
            switch context {
            case .lease: add("create", "lease")
            case .durableHandle, .durableHandleV2: add("create", "durable")
            case .reconnect: add("create", "reconnect")
            case .maximalAccess: add("create", "maximal-access")
            case .previousVersion(let time?) where time.timeIntervalSince1970 > 0: add("create", "previous-version")
            case .other(let name, _): add("create", name)
            default: break
            }
        }
    }
}
