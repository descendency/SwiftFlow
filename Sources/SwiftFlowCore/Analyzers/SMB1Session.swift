import Foundation
import SwiftPacketCore

/// The commands of a connection that speaks SMB 1 (MS-CIFS, MS-SMB), with its logins, shares,
/// files, transactions and pipes. ``SMB2ConnectionAnalyzer`` hands over the messages.
struct SMB1Session: Sendable {
    /// A command that waits for its answer.
    private struct Request: Sendable {
        let name: String
        let start: Duration
        let bytes: Int
        let tree: SMBTree
        /// What it is about: a path, a user or a share.
        var detail: String?
        /// The function of a transaction.
        var function: String?
        var details = ProtocolDetails()
        var login: NTLMStateTracker?
        var ntlm: NTLMLogin?
        var file: Int?
        var pipe: Int?
        var offset: UInt64 = 0
        var count = 0
        var size: UInt64?
        var actions: [String] = []
        var newName: String?
        /// The path of a command that opens nothing.
        var path: String?
        var closes = false
        /// It tells the name of a file.
        var names = false
        /// What the answer of a transaction is about.
        var level: SMB2InformationLevel?
        var opensFile = false
    }

    /// The commands of one message, and a transaction whose parts go on.
    private struct Exchange: Sendable {
        var requests: [Request]
        var parts: TransactionParts?
        /// Parts of the answer.
        var answer: TransactionParts?
        var isUnicode = false
        /// How the client counts its commands, for order.
        let number: Int
    }

    /// Puts a transaction together from its parts.
    private struct TransactionParts: Sendable {
        private(set) var first: SMB1Transaction
        private var parameters = Data(), data = Data()
        private var (parameterCount, dataCount) = (0, 0)
        /// Files go through other commands, so no transaction in use is as large.
        private static let maxBytes = 1 << 20

        init?(_ part: SMB1Transaction) {
            guard part.parameterCount <= Self.maxBytes, part.dataCount <= Self.maxBytes else { return nil }
            first = part
            add(part)
        }
        mutating func add(_ part: SMB1Transaction) {
            // The sender can lower the totals later.
            parameterCount = part.parameterCount
            dataCount = part.dataCount
            // Every sender in use keeps the order, and a gap has nothing to say.
            if part.parameterPlace == parameters.count, parameters.count < Self.maxBytes { parameters.append(part.parameters) }
            if part.dataPlace == data.count, data.count < Self.maxBytes { data.append(part.data) }
        }
        var isComplete: Bool { parameters.count >= parameterCount && data.count >= dataCount }
        var whole: SMB1Transaction { first.with(parameters: parameters, data: data) }
    }

    private let id: TCPConnectionID
    private let fileOptions: FileOptions
    private var dialects: [String] = []
    private var dialect: String?
    /// The server wants passwords without encryption.
    private var isPlain = false
    /// The negotiation, which SMB 2 can answer as well.
    private var offer: Request?
    private var exchanges: [UInt64: Exchange] = [:]
    private var exchangeCount = 0
    private var logins: [UInt16: NTLMStateTracker] = [:]
    private var ntlmLogins: [UInt16: NTLMLogin] = [:]
    private var users: Set<String> = []
    private var shares: [UInt16: String] = [:]
    private var pipeTrees: Set<UInt16> = []
    private var openFiles: [Int: SMBOpenFile] = [:]
    private var handles: [UInt16: Int] = [:]
    private var fileCount = 0
    private var room = 16 * 1024 * 1024
    private var calls: RemoteCallPipes<UInt16>
    private(set) var later = ProtocolDetails()

    private static let (maxExchanges, maxLogins, maxShares, maxFiles) = (512, 64, 1024, 4096)
    private static let version = Array("SMB1".utf8)

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        (id, self.fileOptions) = (connection, fileOptions)
        calls = RemoteCallPipes(client: connection.client, server: connection.server)
    }

    var hasOffer: Bool { offer != nil }
    /// Whether that is so because the client speaks SMB 2 too.
    var offersBoth: Bool { offer != nil && dialects.contains { $0.hasPrefix("SMB 2") } }
    /// The server answered in SMB 2.
    mutating func forgetOffer() { offer = nil }

    mutating func lose(fromClient: Bool) {
        for file in openFiles.keys {
            if fromClient { openFiles[file]?.written.lose() } else { openFiles[file]?.read.lose() }
        }
        calls.lose(from: fromClient ? .clientToServer : .serverToClient)
    }

    /// What is open when the connection ends.
    mutating func finish() -> [Transaction] {
        var out: [Transaction] = []
        if let offer { out.append(transaction(offer, nil, share: nil, login: nil, at: nil)) }
        offer = nil
        for exchange in exchanges.values.sorted(by: { $0.number < $1.number }) { expire(exchange, into: &out) }
        exchanges = [:]
        out += ntlmLogins.sorted { $0.key < $1.key }.map { $0.value.transaction(isOK: nil) }
        ntlmLogins = [:]
        for file in openFiles.values.sorted(by: { $0.start < $1.start }) {
            let files = file.files()
            guard !files.isEmpty else { continue }
            var buffers: [TransactionField: [UInt8]] = [.smbFilename: Array(file.name.utf8), .smbVersion: Self.version]
            if let dialect { buffers[.smbDialect] = Array(dialect.utf8) }
            if let share = shares[UInt16(truncatingIfNeeded: file.tree.treeID)] { buffers[.smbShare] = Array(share.utf8) }
            logins[UInt16(truncatingIfNeeded: file.tree.sessionID)]?.populateBuffers(&buffers)
            out.append(
                Transaction(
                    type: "smb", transport: .tcp, client: id.client, server: id.server, start: file.start, latency: nil,
                    status: .unanswered, query: "FILE \(file.name)", response: nil, bytesOut: 0, bytesIn: 0, buffers: buffers,
                    files: files))
        }
        openFiles = [:]
        return out + calls.finish()
    }

    private func expire(_ exchange: Exchange, into out: inout [Transaction]) {
        for request in exchange.requests {
            out.append(transaction(request, nil, share: shares[UInt16(truncatingIfNeeded: request.tree.treeID)], login: nil, at: nil))
            if let login = request.ntlm { out.append(login.transaction(isOK: nil)) }
        }
    }

    // MARK: Requests

    private static func key(_ message: SMB1Message) -> UInt64 { UInt64(message.processID) << 16 | UInt64(message.multiplexID) }

    mutating func request(_ message: SMB1Message, bytes: Int, at now: Duration, into out: inout [Transaction]) {
        guard !message.isResponse else { return }
        let key = Self.key(message)
        if message.command == 0xA4 { return later.add("smb.command", "NT_CANCEL") }
        // The next part of a transaction has the numbers of the first.
        if case .transaction(let part)? = message.blocks.first?.contents, part.isSecondary {
            guard var exchange = exchanges.removeValue(forKey: key) else { return }
            exchange.parts?.add(part)
            start(&exchange, at: now, into: &out)
            exchanges[key] = exchange
            return
        }
        let tree = SMBTree(sessionID: UInt64(message.userID), treeID: UInt32(message.treeID))
        var exchange = Exchange(requests: [], isUnicode: message.isUnicode, number: exchangeCount)
        exchangeCount += 1
        /// What an earlier command of the chain opens.
        var created: (file: Int?, pipe: Int?)?
        for block in message.blocks {
            var request = Request(name: block.name, start: now, bytes: bytes, tree: tree)
            read(block, message, &request, &created, at: now, into: &out)
            if case .transaction(let part) = block.contents {
                request.function = part.functionName
                exchange.parts = TransactionParts(part)
            }
            exchange.requests.append(request)
        }
        start(&exchange, at: now, into: &out)
        if case .negotiate? = message.blocks.first?.contents {
            offer = exchange.requests[0]
            return
        }
        if exchanges.count >= Self.maxExchanges, exchanges[key] == nil,
            let oldest = exchanges.min(by: { $0.value.number < $1.value.number })
        {
            exchanges[oldest.key] = nil
            expire(oldest.value, into: &out)
        }
        if let earlier = exchanges.updateValue(exchange, forKey: key) { expire(earlier, into: &out) }
    }

    private mutating func open(_ name: String, _ tree: SMBTree, at now: Duration) -> Int? {
        guard openFiles.count < Self.maxFiles else { return nil }
        fileCount += 1
        openFiles[fileCount] = SMBOpenFile(name: name, start: now, tree: tree, fileOptions: fileOptions)
        return fileCount
    }

    private mutating func open(_ create: SMB1Create, _ request: inout Request, at now: Duration) {
        let name = Self.plain(create.name)
        request.detail = name.isEmpty ? nil : name
        (request.names, request.opensFile) = (true, true)
        request.details.addDisposition(create.disposition, isDirectory: create.isDirectory, deletesOnClose: create.deletesOnClose)
        request.actions = create.deletesOnClose ? ["open", "delete"] : ["open"]
        if pipeTrees.contains(UInt16(truncatingIfNeeded: request.tree.treeID)) {
            request.pipe = calls.open(create.name)
        } else {
            request.file = open(name, request.tree, at: now)
        }
    }

    /// A path as SMB 2 has it, without the backslash at its start.
    private static func plain(_ path: String) -> String { path.hasPrefix("\\") ? String(path.dropFirst()) : path }

    private mutating func read(
        _ block: SMB1Message.Block, _ message: SMB1Message, _ request: inout Request, _ created: inout (file: Int?, pipe: Int?)?,
        at now: Duration, into out: inout [Transaction]
    ) {
        func find(_ handle: UInt16) -> Int? {
            if let created { return created.file }
            if let file = handles[handle] { return file }
            // It was opened before the capture began.
            let file = open("", request.tree, at: now)
            handles[handle] = file
            return file
        }
        func findPipe(_ handle: UInt16, sending data: Data? = nil) -> Int? {
            if let created { return created.pipe }
            guard handles[handle] == nil else { return nil }
            return data.map { calls.find(handle, sending: $0) } ?? calls.find(handle)
        }
        func target(_ handle: UInt16) -> (file: Int?, pipe: Int?) {
            // A command that carries no data opens nothing that is unknown.
            created ?? (handles[handle], calls.find(handle))
        }
        switch block.contents {
        case .negotiate(let list):
            dialects = Array(list.prefix(64))
            request.details.add("offer", dialects)
        case .sessionSetup(let setup):
            request.details.add("system", setup.system)
            guard setup.token.isEmpty else {
                let login = NTLMLogin.message(in: setup.token)
                if let login {
                    var tracker = NTLMStateTracker()
                    if case .negotiate = login {} else { tracker = logins[message.userID] ?? tracker }
                    tracker.observe(login)
                    request.login = tracker
                    if let user = tracker.userName { request.detail = tracker.resolvedDomain.map { "\($0)\\\(user)" } ?? user }
                    var ntlm = ntlmLogins.removeValue(forKey: message.userID)
                        ?? NTLMLogin(carrier: "smb", client: id.client, server: id.server, at: now)
                    ntlm.read(setup.token, fromServer: false)
                    request.ntlm = ntlm
                }
                request.details.addLogin(setup.token, user: request.detail, users: &users)
                if case .authenticate? = login, request.detail == nil { request.details.add("login", "anonymous") }
                return
            }
            // The user and the proof for the challenge of the negotiation are in the clear here.
            var tracker = NTLMStateTracker()
            tracker.note(user: setup.user, domain: setup.domain)
            request.login = tracker
            request.details.add("login", isPlain ? "plaintext" : "ntlm")
            if !setup.user.isEmpty {
                request.detail = setup.domain.isEmpty ? setup.user : "\(setup.domain)\\\(setup.user)"
                if !users.insert(request.detail!).inserted { request.details.add("login", "again") }
            } else if setup.passwordLengths.allSatisfy({ $0 < 2 }) {
                request.details.add("login", "anonymous")
            }
        case .treeConnect(let path, _): request.detail = path
        case .create(let create):
            open(create, &request, at: now)
            created = (request.file, request.pipe)
        case .close(let handle):
            (request.file, request.pipe) = target(handle)
            (request.actions, request.closes) = (["close"], true)
        case .read(let handle, let offset):
            request.pipe = findPipe(handle)
            if request.pipe == nil { request.file = find(handle) }
            (request.offset, request.actions) = (offset, ["read"])
        case .write(let handle, let offset, let data, let closes):
            request.pipe = findPipe(handle, sending: data)
            if request.pipe == nil { request.file = find(handle) }
            (request.offset, request.count, request.closes) = (offset, data.count, closes)
            request.actions = closes ? ["write", "close"] : ["write"]
            if let file = request.file { openFiles[file]?.written.add(data, at: offset, room: &room) }
            if let pipe = request.pipe {
                if let call = DCERPCMessage.parse(data) { request.details.add(call) }
                calls.read(data, pipe, from: .clientToServer, at: now, into: &out)
            }
        case .delete(let name):
            (request.path, request.actions) = (Self.plain(name), ["delete"])
            request.detail = request.path
        case .rename(let old, let new):
            (request.path, request.newName, request.actions) = (Self.plain(old), Self.plain(new), ["rename"])
            request.detail = request.path
            request.details.add("newName", request.newName)
        case .path(let path): request.detail = Self.plain(path)
        case .file(let handle): (request.file, request.pipe) = target(handle)
        default: break
        }
    }

    /// Reads the transaction of an exchange once all its parts are there.
    private mutating func start(_ exchange: inout Exchange, at now: Duration, into out: inout [Transaction]) {
        guard let parts = exchange.parts, parts.isComplete, let last = exchange.requests.indices.last else { return }
        exchange.parts = nil
        var request = exchange.requests[last]
        switch parts.whole.contents(isUnicode: exchange.isUnicode) {
        case .pipe(let handle, let data):
            if let call = DCERPCMessage.parse(data) { request.details.add(call) }
            request.pipe = calls.find(handle, sending: data)
            if let pipe = request.pipe { calls.read(data, pipe, from: .clientToServer, at: now, into: &out) }
        case .control(let handle, let code, let data):
            request.details.add("ioctl", SMB2ControlData.name(code) ?? String(format: "0x%08x", code))
            if code == 0x0011_C017 {
                request.pipe = calls.find(handle, sending: data)
                if let pipe = request.pipe { calls.read(data, pipe, from: .clientToServer, at: now, into: &out) }
            }
        case .create(let create): open(create, &request, at: now)
        case .query(let subject, let level):
            request.level = level
            if case .path(let path) = subject { request.detail = Self.plain(path) }
        case .change(let subject, let information):
            request.details.add("info", SMB2ConnectionAnalyzer.informationName(information, isChange: true))
            switch subject {
            case .path(let path):
                request.path = Self.plain(path)
                request.detail = request.path
            case .file(let handle): request.file = handles[handle]
            }
            switch information {
            case .rename(let name, _)?:
                (request.newName, request.actions) = (Self.plain(name), ["rename"])
                request.details.add("newName", request.newName)
            case .disposition(true)?: request.actions = ["delete"]
            case .endOfFile(let end)?: request.size = end
            case .basic?: request.actions = ["set-attribute"]
            default: break
            }
        case .search(let pattern): request.detail = Self.plain(pattern)
        case .createDirectory(let name): request.detail = Self.plain(name)
        case .referral(let path): request.detail = path
        case .remoteAdministration(let number): request.details.add("lanman", Self.administration[number] ?? String(number))
        case .other: break
        }
        exchange.requests[last] = request
    }

    /// The functions of the LAN Manager that clients still use (MS-RAP §3.2.5).
    private static let administration: [UInt16: String] = [
        0: "NetShareEnum", 1: "NetShareGetInfo", 13: "NetServerGetInfo", 56: "NetUserGetInfo", 63: "NetWkstaGetInfo",
        69: "NetPrintQEnum", 104: "NetServerEnum2", 132: "NetWkstaUserLogon", 215: "NetServerEnum3",
    ]

    // MARK: Answers

    mutating func reply(_ message: SMB1Message, bytes: Int, at now: Duration, into out: inout [Transaction]) {
        guard message.isResponse else {
            // The server takes back a lock that let the client keep what it read.
            if message.command == 0x24 { later.add("smb.oplock", "break") }
            return
        }
        let key = Self.key(message)
        let first = message.blocks[0]
        var exchange: Exchange?
        if first.command == 0x72, let offer {
            exchange = Exchange(requests: [offer], number: 0)
            self.offer = nil
        } else {
            exchange = exchanges.removeValue(forKey: key)
        }
        guard var exchange else {
            // One ECHO can have many answers.
            if first.command != 0x2B { unmatched(message, bytes: bytes, at: now, into: &out) }
            return
        }
        // The server wants the other parts of the transaction.
        if exchange.parts != nil, !message.isError, case .empty = first.contents {
            exchanges[key] = exchange
            return
        }
        var contents = message.blocks.map(\.contents)
        if case .transactionReply(let part)? = contents.last {
            if exchange.answer == nil { exchange.answer = TransactionParts(part) } else { exchange.answer!.add(part) }
            if let answer = exchange.answer {
                guard answer.isComplete || message.isError else {
                    exchanges[key] = exchange
                    return
                }
                contents[contents.count - 1] = .transactionReply(answer.whole)
            }
        }
        for (index, var request) in exchange.requests.enumerated() {
            // The commands after one that failed are not done, and have no answer.
            let isDone = index < contents.count
            let answer = Answer(
                message: message, contents: isDone ? contents[index] : .empty,
                status: index < contents.count - 1 ? 0 : message.status, isDone: isDone, bytes: bytes)
            finish(&request, answer, at: now, into: &out)
        }
    }

    private struct Answer: Sendable {
        let message: SMB1Message
        let contents: SMB1Contents
        let status: UInt32
        let isDone: Bool
        let bytes: Int

        var isError: Bool { message.usesNTStatus ? status >> 30 == 3 && !asksForMore : status & 0xFF != 0 }
        /// The login goes on.
        var asksForMore: Bool { message.usesNTStatus && status == 0xC000_0016 }
    }

    private mutating func unmatched(_ message: SMB1Message, bytes: Int, at now: Duration, into out: inout [Transaction]) {
        let tree = SMBTree(sessionID: UInt64(message.userID), treeID: UInt32(message.treeID))
        let request = Request(name: message.blocks[0].name, start: now, bytes: 0, tree: tree)
        let answer = Answer(message: message, contents: .empty, status: message.status, isDone: true, bytes: bytes)
        out.append(
            transaction(request, answer, isKnown: false, share: shares[message.treeID], login: logins[message.userID], at: now))
    }

    private mutating func finish(_ request: inout Request, _ answer: Answer, at now: Duration, into out: inout [Transaction]) {
        let message = answer.message
        let isOK = !answer.isError
        if request.count > 0, !isOK, let file = request.file { openFiles[file]?.written.fail(request.offset, request.count, &room) }
        if let size = request.size, isOK, let file = request.file { openFiles[file]?.written.setSize(size, &room) }
        if !answer.isDone { request.details.add("chain", "not done") }

        var tree = message.treeID
        var inner: [Transaction] = []
        switch answer.contents {
        case .negotiateReply(let reply):
            dialect = reply.dialect.flatMap { dialects.indices.contains($0) ? dialects[$0] : nil }
            isPlain = reply.securityMode & 2 == 0
            if reply.dialect == nil { request.details.add("error", "no common dialect") }
            if isPlain, reply.dialect != nil { request.details.add("security", "plaintext passwords") }
            if reply.securityMode & 8 != 0 { request.details.add("security", "signing required") }
            if reply.securityMode & 1 == 0, reply.dialect != nil { request.details.add("security", "share passwords") }
            request.details.add("server", reply.server)
            request.details.add("domain", reply.domain)
        case .sessionSetupReply(let isGuest, let token, let system):
            if isGuest, !answer.asksForMore { request.details.add("login", "guest") }
            request.details.add("serverSystem", system.system)
            if let token = token.isEmpty ? nil : NTLMLogin.message(in: token) { request.login?.observe(token) }
        case .treeConnectReply(let id, let service, let fileSystem):
            tree = id ?? tree
            let kind =
                switch service.uppercased() {
                case "IPC": "pipe"
                case "A:": "disk"
                case "": request.detail?.uppercased().hasSuffix("IPC$") == true ? "pipe" : "disk"
                case let name where name.hasPrefix("LPT"): "printer"
                default: service
                }
            request.details.add("share", kind)
            request.details.add("service", service)
            request.details.add("fileSystem", fileSystem)
            if let path = request.detail, isOK {
                if shares.count >= Self.maxShares, shares[tree] == nil { shares.removeValue(forKey: shares.keys.first!) }
                shares[tree] = path
                pipeTrees.remove(tree)
                if kind == "pipe", pipeTrees.count < Self.maxShares { pipeTrees.insert(tree) }
            }
        case .createReply(let reply): opened(&request, reply)
        case .readReply(let data):
            if let file = request.file { openFiles[file]?.read.add(data, at: request.offset, room: &room) }
            if let pipe = request.pipe { calls.read(data, pipe, from: .serverToClient, at: now, into: &inner) }
        case .transactionReply(let reply):
            if request.opensFile, let created = reply.createReply { opened(&request, created) }
            if let pipe = request.pipe, !request.opensFile { calls.read(reply.data, pipe, from: .serverToClient, at: now, into: &inner) }
            if let level = request.level {
                request.details.add(
                    "info", SMB2ConnectionAnalyzer.informationName(SMB2Information.parse(reply.data, level), isChange: false))
            }
        default: break
        }
        let login = follow(&request, answer, at: now, into: &inner)

        var facts: [ProtocolFacts] = []
        if let id = request.file, var file = openFiles[id] {
            var previousName: String?
            if isOK, let newName = request.newName {
                previousName = file.currentName
                file.currentName = newName
                openFiles[id]?.currentName = newName
            }
            facts = request.actions.isEmpty ? [file.facts(nil)] : request.actions.map { file.facts($0, previousName: previousName) }
        } else if let path = request.path {
            for action in request.actions {
                var fact = ProtocolFacts()
                fact.add("action", action)
                fact.add("name", request.newName ?? path)
                fact.add("previousName", request.newName == nil ? nil : path)
                facts.append(fact)
            }
        }
        var files: [FileObject] = []
        if request.closes || request.opensFile && !isOK {
            if let id = request.file, let closed = openFiles.removeValue(forKey: id) {
                files = closed.files()
                closed.read.release(&room)
                closed.written.release(&room)
                // The server gives the number to the next file.
                handles = handles.filter { $0.value != id }
            }
            if let pipe = request.pipe { inner += calls.close(pipe) }
        }
        let share = request.name.hasPrefix("TREE_CONNECT") ? request.detail : shares[tree]
        if request.name == "TREE_DISCONNECT", isOK {
            shares[tree] = nil
            pipeTrees.remove(tree)
        }
        var result = transaction(request, answer, share: share, login: login, at: now)
        (result.facts, result.files) = (facts, files)
        out.append(result)
        out += inner
        if request.name == "LOGOFF_ANDX", isOK { logins[message.userID] = nil }
    }

    private mutating func opened(_ request: inout Request, _ reply: SMB1CreateReply) {
        request.details.add("size", reply.size > 0 && request.pipe == nil ? String(reply.size) : nil)
        if let pipe = request.pipe { calls.confirm(pipe, as: reply.file) }
        guard let file = request.file else { return }
        handles[reply.file] = file
        openFiles[file]?.note(size: reply.size, written: reply.written, accessed: reply.accessed, created: reply.created, changed: reply.changed)
        guard reply.size > 0 else { return }
        openFiles[file]?.read.expect(reply.size)
        openFiles[file]?.written.expect(reply.size)
    }

    /// Keeps the login that a command is a step of, and returns the one that the answer belongs to.
    private mutating func follow(
        _ request: inout Request, _ answer: Answer, at now: Duration, into out: inout [Transaction]
    ) -> NTLMStateTracker? {
        let user = answer.message.userID
        guard request.name == "SESSION_SETUP_ANDX" else { return logins[user] ?? request.login }
        if let login = request.login, !answer.isError {
            if logins.count >= Self.maxLogins, logins[user] == nil { logins.removeValue(forKey: logins.keys.first!) }
            logins[user] = login
        }
        if var ntlm = request.ntlm {
            request.ntlm = nil
            if case .sessionSetupReply(_, let token, _) = answer.contents { ntlm.read(token, fromServer: true) }
            if answer.asksForMore {
                if ntlmLogins.count >= Self.maxLogins, let other = ntlmLogins.keys.first(where: { $0 != user }) {
                    out.append(ntlmLogins.removeValue(forKey: other)!.transaction(isOK: nil))
                }
                if let earlier = ntlmLogins.updateValue(ntlm, forKey: user) { out.append(earlier.transaction(isOK: nil)) }
            } else {
                out.append(ntlm.transaction(isOK: !answer.isError, code: Self.code(answer), at: now))
            }
        }
        return request.login ?? logins[user]
    }

    private static func code(_ answer: Answer) -> String { String(format: "0x%08x", answer.status) }

    private func transaction(
        _ request: Request, _ answer: Answer?, isKnown: Bool = true, share: String?, login: NTLMStateTracker?, at now: Duration?
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [.smbCommand: Array(request.name.utf8), .smbVersion: Self.version]
        if let dialect { buffers[.smbDialect] = Array(dialect.utf8) }
        if let share { buffers[.smbShare] = Array(share.utf8) }
        if request.names, let name = request.detail { buffers[.smbFilename] = Array(name.utf8) }
        var details = request.details
        details.add("function", request.function)
        (login ?? request.login ?? logins[UInt16(truncatingIfNeeded: request.tree.sessionID)])?.populateBuffers(&buffers)
        var (status, response) = (Transaction.Status.unanswered, String?.none)
        if let answer {
            let isOK = !answer.isError && !details.has("error", "no common dialect")
            status = !isKnown ? .unmatched : isOK ? .ok : .error
            let code = Self.code(answer)
            buffers[.smbStatus] = Array(code.utf8)
            if answer.message.usesNTStatus || answer.status == 0 {
                response = isOK ? "OK (\(code))" : "ERR (\(code))"
            } else {
                let kind = [1: "ERRDOS", 2: "ERRSRV", 3: "ERRHRD"][answer.status & 0xFF] ?? "class \(answer.status & 0xFF)"
                response = "ERR (\(kind) \(answer.status >> 16))"
                details.add("dosError", "\(kind) \(answer.status >> 16)")
            }
        }
        let words = [request.name, request.function, request.detail].compactMap { $0 }
        return Transaction(
            type: "smb", transport: .tcp, client: id.client, server: id.server, start: request.start,
            latency: now.flatMap { isKnown ? max(.zero, $0 - request.start) : nil }, status: status,
            query: isKnown ? words.joined(separator: " ") : nil, response: response, bytesOut: request.bytes, bytesIn: answer?.bytes ?? 0,
            buffers: buffers, details: details)
    }
}
