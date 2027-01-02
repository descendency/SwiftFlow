import Foundation
import SwiftPacketCore

/// Per-connection MySQL / MariaDB wire-protocol analyzer (port 3306).
///
/// Every command with an answer is a transaction, and so is the login, whose
/// query is `LOGIN`. A statement is reported when its last row has passed, with
/// the latency of its first answer.
public struct MySQLConnectionAnalyzer: ProtocolAnalyzer, UpgradableAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [3306]

    private enum Kind: Sendable, Equatable { case login, command(UInt8) }

    private struct Request: Sendable {
        let kind: Kind
        let text: String
        /// Whether `text` is SQL, not the name of a command.
        var isSQL = false
        let start: Duration
        var bytesOut: Int
        var bytesIn = 0
        var details = ProtocolDetails()
        /// The server has begun to answer.
        var latency: Duration?
        var response: String?
        var error: String?
        var rows = 0
        var results = 0
        var affectedRows = 0
        /// The message of ``error`` alone.
        var reason: String?
        /// What the command is about, without its name.
        var argument: String?
        var file: FileObject?
    }

    /// What the next packet of the server is, for the request at the front.
    private enum Awaited: Sendable, Equatable {
        /// The start of a reply, which has sequence number 1.
        case reply
        /// The start of a further result of the same request, or the outcome
        /// of an upload.
        case next
        /// So many descriptions of columns; `nil` is as many as come.
        case columns(Int?)
        case rowsOrEnd
        case rows
        /// So many descriptions of the parameters and columns of a statement.
        case definitions(Int)
        /// The client sends a file.
        case upload
    }

    private enum Capability {
        static let connectWithCompression: UInt32 = 1 << 5
        static let ssl: UInt32 = 1 << 11
        static let zstdCompression: UInt32 = 1 << 26
        static let queryAttributes: UInt32 = 1 << 27
    }

    private static let commands: [UInt8: String] = [
        0: "SLEEP", 1: "QUIT", 2: "INIT_DB", 3: "QUERY", 4: "FIELD_LIST", 5: "CREATE_DB", 6: "DROP_DB",
        7: "REFRESH", 8: "SHUTDOWN", 9: "STATISTICS", 10: "PROCESS_INFO", 11: "CONNECT", 12: "PROCESS_KILL",
        13: "DEBUG", 14: "PING", 15: "TIME", 16: "DELAYED_INSERT", 17: "CHANGE_USER", 18: "BINLOG_DUMP",
        19: "TABLE_DUMP", 20: "CONNECT_OUT", 21: "REGISTER_SLAVE", 22: "STMT_PREPARE", 23: "STMT_EXECUTE",
        24: "STMT_SEND_LONG_DATA", 25: "STMT_CLOSE", 26: "STMT_RESET", 27: "SET_OPTION", 28: "STMT_FETCH",
        29: "DAEMON", 30: "BINLOG_DUMP_GTID", 31: "RESET_CONNECTION", 32: "CLONE",
    ]
    private static let events: [UInt8: String] = [
        1: "start", 2: "query", 3: "stop", 4: "rotate", 15: "format-description", 16: "xid", 19: "table-map",
        23: "write-rows", 24: "update-rows", 25: "delete-rows", 26: "incident", 27: "heartbeat",
        29: "rows-query", 30: "write-rows", 31: "update-rows", 32: "delete-rows", 33: "gtid",
        34: "anonymous-gtid", 35: "previous-gtids", 38: "xa-prepare", 39: "partial-update-rows",
        40: "transaction-payload", 41: "heartbeat", 160: "annotate-rows", 161: "binlog-checkpoint",
        162: "gtid", 163: "gtid-list", 164: "start-encryption",
    ]

    /// The most prepared statements whose SQL is remembered.
    private static let maximumStatements = 4096

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private let fileOptions: FileOptions
    private var client = FrameStream(headerBytes: 4, isAligned: false)
    private var server = FrameStream(headerBytes: 4, isAligned: false)
    private var serverVersion: String?
    /// The server closed the door before any login.
    private var wasTurnedAway = false
    /// What both sides support; `nil` until each has said so.
    private var serverCapabilities: UInt32?
    private var clientCapabilities: UInt32?
    private var username: String?
    private var database: String?
    /// The user and the database once the server accepts the login under way.
    private var nextLogin: (user: String?, database: String?) = (nil, nil)
    private var plugin: String?
    private var awaited = Awaited.reply
    /// The server sends its log, which goes on without end.
    private var isStreaming = false
    private var sequence: UInt8 = 1
    /// The last packet was as long as one can be, so the next one is the rest
    /// of it.
    private var continues = false
    private var upload: FileHasher?
    private var uploadName = ""
    private var statements: [UInt32: String] = [:]
    /// Compression starts after the server accepts the login.
    private var willCompress = false
    /// The compressed bytes of each side, from then on.
    private var compressed: (client: ByteQueue, server: ByteQueue)?
    /// Nothing more to read: Zstandard, or a loss among compressed bytes.
    private var isOpaque = false
    private var pending = ReplyQueue<Request>(capacity: 1024)
    private var later = ProtocolDetails()
    static let service = "mysql"
    var upgradedTLS: TLSConnectionAnalyzer?

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, keyLog: nil)
    }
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
    }

    public var connectionDetails: ProtocolDetails {
        mutating get { later.adding(upgradedTLS?.connectionDetails ?? ProtocolDetails()) }
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if isOpaque { return [] }

        switch event {
        case .data(.clientToServer, let data):
            if compressed != nil {
                compressed?.client.append(data)
                return drainCompressed(at: now)
            }
            client.append(data)
            return drainClient(at: now)
        case .data(.serverToClient, let data):
            if compressed != nil {
                compressed?.server.append(data)
                return drainCompressed(at: now)
            }
            server.append(data)
            return drainServer(at: now)
        case .gap where willCompress || compressed != nil:
            return stopReading(at: now)
        case .gap(.clientToServer, let length):
            client.lose(length)
            upload = nil
            return []
        case .gap(.serverToClient, let length):
            server.lose(length)
            continues = false
            return reportAll(at: now)
        case .closed:
            return reportAll(at: now)
        }
    }

    /// Reports what is known of every request that is not finished.
    private mutating func reportAll(at now: Duration) -> [Transaction] {
        awaited = .reply
        upload = nil
        return pending.removeAll().map(makeTransaction)
    }

    private mutating func stopReading(at now: Duration) -> [Transaction] {
        isOpaque = true
        compressed = nil
        return reportAll(at: now)
    }

    /// What follows the login is compressed.
    private mutating func startCompression(at now: Duration) -> [Transaction] {
        willCompress = false
        later.add("mysql.connection", "compressed")
        compressed = (client.buffer, server.buffer)
        client = FrameStream(headerBytes: 4)
        server = FrameStream(headerBytes: 4)
        return drainCompressed(at: now)
    }

    /// Expands the whole compressed packets that have arrived. Those of the
    /// client go first, because a reply needs its request.
    private mutating func drainCompressed(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while let bytes = compressed?.client.unread, let packet = MySQLCompressedPacket.parse(bytes) {
            guard let contents = packet.contents else { return out + stopReading(at: now) }
            compressed?.client.removeFirst(packet.bytesConsumed)
            client.append(contents)
            out += drainClient(at: now)
        }
        while let bytes = compressed?.server.unread, let packet = MySQLCompressedPacket.parse(bytes) {
            guard let contents = packet.contents else { return out + stopReading(at: now) }
            compressed?.server.removeFirst(packet.bytesConsumed)
            server.append(contents)
            out += drainServer(at: now)
        }
        return out
    }

    /// The sequence number and payload length of the packet at the front.
    private static func header(_ bytes: Data) -> FrameStream.Header {
        let b = bytes.startIndex
        return .init(
            type: bytes[b + 3],
            bodyBytes: Int(bytes[b]) | Int(bytes[b + 1]) << 8 | Int(bytes[b + 2]) << 16)
    }

    // MARK: Client

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        let isConnecting = clientCapabilities == nil
        // A command that arrives before the answer to the login is compressed.
        while !(willCompress && client.buffer.unread.dropFirst(3).first == 0) {
            let isUploading = awaited == .upload
            guard let frame = client.next(
                header: { bytes in
                    let header = Self.header(bytes)
                    // A command starts a new sequence; only the login does not.
                    guard header.type != 0 || header.bodyBytes > 0 || isUploading else { return nil }
                    return header
                },
                starts: { header, first in
                    header.type == 0 ? (first ?? 0xFF) <= 0x20 : isConnecting && header.bodyBytes >= 32
                },
                wanted: { header in
                    header.type == 0 || isConnecting || isUploading ? .max : 1
                })
            else { break }
            if isUploading {
                noteUpload(frame)
            } else if frame.type == 0 {
                clientCapabilities = clientCapabilities ?? 0
                note(command: frame, at: now)
            } else if clientCapabilities == nil, frame.body.count >= 32 {
                let b = frame.body.startIndex
                let capabilities = (0..<4).reduce(UInt32(0)) {
                    $0 | UInt32(frame.body[b + $1]) << (8 * UInt32($1))
                }
                if frame.body.count == 32, capabilities & Capability.ssl != 0 {
                    var out: [Transaction] = []
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &client.buffer, server: &server.buffer,
                        at: now, into: &out)
                    return out
                }
                clientCapabilities = capabilities
                note(login: frame, at: now)
                let compression = Capability.connectWithCompression | Capability.zstdCompression
                if capabilities & (serverCapabilities ?? .max) & compression != 0 {
                    willCompress = true
                    return []
                }
            } else if frame.body.first == 2, frame.bytes == 5, pending.first?.kind == .login {
                isSealingPassword = true
            }
        }
        defer { unanswerable = [] }
        return unanswerable
    }

    /// The client asked for the public key of the server, to seal the password.
    private var isSealingPassword = false

    private mutating func note(login frame: FrameStream.Frame, at now: Duration) {
        let length = frame.body.count
        let header = Data([
            UInt8(length & 0xFF), UInt8(length >> 8 & 0xFF), UInt8(length >> 16 & 0xFF), frame.type,
        ])
        var request = Request(kind: .login, text: "LOGIN", start: now, bytesOut: frame.bytes)
        if let response = MySQLPacket.parse(header + frame.body)?.parseHandshakeResponse() {
            username = response.username
            database = response.database
            plugin = response.authPluginName
            for name in ["_client_name", "_os", "program_name"] {
                request.details.add("client", response.attributes[name])
            }
            if !response.attributes.isEmpty { request.details.add("login", "attributes") }
        }
        nextLogin = (username, database)
        // The server speaks next, so nothing else can wait.
        pending.append(request)
    }

    private mutating func noteUpload(_ frame: FrameStream.Frame) {
        pending.modifyFirst { $0.bytesOut += frame.bytes }
        if frame.bytes > 4 {
            if frame.body.count == frame.bytes - 4 { upload?.update(frame.body) } else { upload = nil }
            return
        }
        var file = upload?.finalize(source: "MYSQL", fromClient: true)
        file?.name = uploadName
        upload = nil
        pending.modifyFirst { $0.file = file }
        awaited = .next
    }

    private mutating func note(command frame: FrameStream.Frame, at now: Duration) {
        guard let code = frame.body.first, let name = Self.commands[code] else { return }
        let rest = frame.body.dropFirst()
        guard ![1, 24, 25].contains(code) else {
            // The server does not answer these.
            later.add("mysql.command", name)
            if code != 24 { note(unanswerable: code, name, frame, at: now) }
            if code == 25 { statements[Self.number(rest)] = nil }
            return
        }
        var text: String?
        var isSQL = false
        var details = ProtocolDetails()
        details.add("command", name)
        var argument: String?
        func words(_ value: some CustomStringConvertible) -> String {
            argument = "\(value)"
            return "\(name) \(value)"
        }
        switch code {
        case 3:
            text = statement(rest, &details)
            isSQL = true
        case 22:
            text = String(decoding: rest, as: UTF8.self)
            isSQL = true
        case 23:
            let number = Self.number(rest)
            text = statements[number] ?? words(number)
            isSQL = statements[number] != nil
            if rest.dropFirst(4).first ?? 0 != 0 { details.add("reply", "cursor") }
        case 26, 28, 12, 21: text = words(Self.number(rest))
        case 27: text = words(Self.number(rest.prefix(2)))
        case 2, 5, 6: text = words(String(decoding: rest, as: UTF8.self))
        case 4: text = words(Self.zeroTerminated(rest))
        case 18 where rest.count > 10: text = words(String(decoding: rest.dropFirst(10), as: UTF8.self))
        case 17:
            let user = Self.zeroTerminated(rest)
            text = words(user)
            nextLogin = (user, nil)
            var place = rest.dropFirst(user.utf8.count + 1)
            if let length = place.first, place.count > Int(length) {
                place = place.dropFirst(Int(length) + 1)
                nextLogin.database = Self.zeroTerminated(place)
                place = place.dropFirst(nextLogin.database!.utf8.count + 1 + 2)
                plugin = place.isEmpty ? nil : Self.zeroTerminated(place)
            }
        default: break
        }
        var request = Request(
            kind: .command(code), text: text ?? name, isSQL: isSQL, start: now, bytesOut: frame.bytes, details: details)
        request.argument = argument
        pending.append(request)
    }

    /// The first four bytes as a number.
    private static func number(_ bytes: Data) -> UInt32 {
        bytes.prefix(4).enumerated().reduce(0) { $0 | UInt32($1.element) << (8 * UInt32($1.offset)) }
    }
    private static func zeroTerminated(_ bytes: Data) -> String {
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }

    /// The SQL of a COM_QUERY, past the attributes that MySQL 8 clients put
    /// before it.
    private func statement(_ body: Data, _ details: inout ProtocolDetails) -> String {
        var rest = body
        // SQL never starts with a NUL, so that is an attribute count of zero.
        let mayHaveAttributes =
            (clientCapabilities ?? 0) & (serverCapabilities ?? .max) & Capability.queryAttributes != 0
            || body.first == 0
        if mayHaveAttributes, let start = Self.skipAttributes(body) {
            rest = body[start...]
            // More than the two counts.
            if start > body.startIndex + 2 { details.add("query", "attributes") }
        }
        return String(decoding: rest, as: UTF8.self)
    }

    /// Returns where the SQL starts, or `nil` if the attributes do not parse.
    private static func skipAttributes(_ body: Data) -> Data.Index? {
        var index = body.startIndex
        func skip(_ count: Int) -> Bool {
            guard count >= 0, count <= body.endIndex - index else { return false }
            index += count
            return true
        }
        func number() -> Int? {
            guard index < body.endIndex else { return nil }
            let first = body[index]
            index += 1
            let width: Int
            switch first {
            case 0xFC: width = 2
            case 0xFD: width = 3
            case 0xFE: width = 8
            default: return Int(first)
            }
            guard body.endIndex - index >= width, width < 8 || body[index + 7] < 0x80 else { return nil }
            defer { index += width }
            return (0..<width).reduce(0) { $0 | Int(body[index + $1]) << (8 * $1) }
        }

        guard let count = number(), number() != nil else { return nil }
        guard count > 0 else { return index }
        let nulls = index
        guard count <= 65_535, skip((count + 7) / 8), skip(1) else { return nil }
        var types: [UInt8] = []
        for _ in 0..<count {
            guard index < body.endIndex else { return nil }
            types.append(body[index])
            guard skip(2), let name = number(), skip(name) else { return nil }
        }
        for (position, type) in types.enumerated() {
            if body[nulls + position / 8] >> (position % 8) & 1 == 1 { continue }
            let length: Int?
            switch type {
            case 0x06: length = 0
            case 0x01: length = 1
            case 0x02, 0x0D: length = 2
            case 0x03, 0x04, 0x09: length = 4
            case 0x05, 0x08: length = 8
            default: length = number()  // dates and strings carry their length
            }
            guard let length, skip(length) else { return nil }
        }
        return index
    }

    // MARK: Server

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        let wasCompressed = compressed != nil
        while true {
            let isWaiting = !pending.isEmpty
            let isGreeting = serverVersion == nil
            let awaited = awaited
            guard
                let frame = server.next(
                    header: { Self.header($0) },
                    starts: { header, first in
                        header.type == 1 && isWaiting
                            || header.type == 0 && isGreeting && (first == 0x0A || first == 0xFF)
                    },
                    wanted: { [willCompress] in
                        switch awaited {
                        case .rows, .rowsOrEnd: 64
                        default: isWaiting || isStreaming || isGreeting && $0.type == 0 ? 4096 : willCompress ? 1 : 0
                        }
                    })
            else { return out }

            if continues {
                continues = frame.bytes == 0x100_0003
                sequence &+= 1
                continue
            }
            continues = frame.bytes == 0x100_0003
            if isGreeting, frame.type == 0, let first = frame.body.first, !wasTurnedAway {
                if first == 0xFF {
                    wasTurnedAway = true
                    var request = Request(kind: .login, text: "LOGIN", start: now, bytesOut: 0)
                    Self.fail(&request, frame.body)
                    request.bytesIn = frame.bytes
                    out.append(makeTransaction(request))
                    continue
                }
                if frame.bytes == frame.body.count + 4 {
                    let length = frame.body.count
                    let packet = Data([UInt8(length & 0xFF), UInt8(length >> 8), 0, 0]) + frame.body
                    if let greeting = MySQLPacket.parse(packet)?.parseInitialHandshake() {
                        serverVersion = greeting.serverVersion
                        serverCapabilities = greeting.capabilities
                        plugin = greeting.authPluginName
                        continue
                    }
                }
            }
            guard let first = frame.body.first else { continue }
            if isStreaming, !isWaiting || frame.type != 1 {
                noteEvent(frame.body)
                continue
            }
            guard isWaiting else { continue }
            guard let request = pending.first else {
                // Nothing is known of this one. Its reply ends where the next starts.
                if frame.type == 1 { _ = pending.removeFirst() }
                continue
            }
            switch self.awaited {
            case .reply where request.kind == .login || request.kind == .command(17): break
            case .reply: guard frame.type == 1 else { continue }
            case .upload, .next: break
            case _ where frame.type == sequence: break
            default:
                // Something is missing. Another reply may start here.
                out += finish()
                guard frame.type == 1, pending.first != nil else { continue }
            }
            sequence = frame.type &+ 1
            pending.modifyFirst {
                $0.bytesIn += frame.bytes
                if $0.latency == nil { $0.latency = max(.zero, now - $0.start) }
            }
            out += take(frame, first, at: now)
            if !wasCompressed, compressed != nil { return out }
        }
    }

    /// Reads one packet of the reply to the request at the front.
    private mutating func take(
        _ frame: FrameStream.Frame, _ first: UInt8, at now: Duration
    ) -> [Transaction] {
        guard let request = pending.first else { return [] }
        let body = frame.body
        if first == 0xFF {
            pending.modifyFirst { Self.fail(&$0, body) }
            return finish()
        }
        switch awaited {
        case .reply where request.kind == .login || request.kind == .command(17):
            return takeLogin(body, first, at: now)
        case .reply, .next:
            return takeStart(frame, first, request.kind)
        case .columns(let left):
            if left == nil, first == 0xFE, frame.bytes < 13 { return takeEnd(frame) }
            pending.modifyFirst { $0.details.add("type", Self.columnType(body)) }
            guard let left else { break }
            awaited = left > 1 ? .columns(left - 1) : .rowsOrEnd
        case .definitions(let left):
            guard first != 0xFE || frame.bytes != 9 else { break }
            pending.modifyFirst { $0.details.add("type", Self.columnType(body)) }
            // The mark after the last one answers nothing.
            if left <= 1 { return finish() }
            awaited = .definitions(left - 1)
        case .rowsOrEnd where first == 0xFE && frame.bytes == 9:
            // The end of the columns, for clients that expect one. With a
            // cursor, the rows come later.
            if (body.dropFirst(3).first ?? 0) & 0x40 != 0 { return takeEnd(frame) }
            awaited = .rows
        case .rowsOrEnd, .rows:
            awaited = .rows
            if first == 0xFE, frame.bytes < 1000 { return takeEnd(frame) }
            pending.modifyFirst { $0.rows += 1 }
        case .upload: break
        }
        return []
    }

    private mutating func takeLogin(_ body: Data, _ first: UInt8, at now: Duration) -> [Transaction] {
        switch first {
        case 0:
            (username, database) = nextLogin
            var method = plugin
            if isFullLogin, let name = method { method = name + (isSealingPassword ? "-rsa" : "-full") }
            pending.modifyFirst {
                $0.details.add("login", method)
                $0.response = "OK"
            }
            noteOK(body)
            let out = finish()
            return willCompress ? out + startCompression(at: now) : out
        case 1:
            if body.count == 2, body.last == 4 { isFullLogin = true }
        case 0xFE:
            plugin = body.count > 1 ? Self.zeroTerminated(body.dropFirst()) : "mysql_old_password"
            pending.modifyFirst { $0.details.add("login", "switch") }
        default: break
        }
        return []
    }
    /// The server could not check the password by its hash alone.
    private var isFullLogin = false

    /// Reads the first packet of a reply, or of one of its results.
    private mutating func takeStart(
        _ frame: FrameStream.Frame, _ first: UInt8, _ kind: Kind
    ) -> [Transaction] {
        let body = frame.body
        guard case .command(let code) = kind else { return [] }
        switch code {
        case 9:
            pending.modifyFirst { $0.response = String(decoding: body.prefix(512), as: UTF8.self) }
            return finish()
        case 18, 30:
            pending.modifyFirst { $0.response = "BINLOG" }
            noteEvent(body)
            isStreaming = true
            return finish()
        case 4:
            pending.modifyFirst { $0.response = "RESULTSET" }
            awaited = .columns(nil)
            return take(frame, first, at: .zero)
        case 28:
            pending.modifyFirst {
                $0.response = "RESULTSET"
                $0.details.add("reply", "cursor")
                $0.details.add("reply", "binary-rows")
            }
            awaited = .rows
            return take(frame, first, at: .zero)
        case 22 where first == 0:
            let number = Self.number(body.dropFirst())
            if let sql = pending.first?.text, statements.count < Self.maximumStatements {
                statements[number] = sql
            }
            pending.modifyFirst { $0.response = "OK" }
            let counts = Self.number(body.dropFirst(5))
            let left = Int(counts & 0xFFFF) + Int(counts >> 16)
            guard left > 0 else { return finish() }
            awaited = .definitions(left)
            return []
        default: break
        }
        switch first {
        case 0:
            pending.modifyFirst {
                $0.response = $0.response ?? "OK"
                $0.results += 1
            }
            let more = noteOK(body)
            guard !more else {
                awaited = .next
                return []
            }
            noteDatabase(code)
            return finish()
        case 0xFB where awaited == .reply:
            uploadName = String(decoding: body.dropFirst(), as: UTF8.self)
            upload = FileHasher(fileOptions: fileOptions)
            pending.modifyFirst { [uploadName] in $0.details.add("localFile", uploadName) }
            awaited = .upload
        case 0xFE where frame.bytes < 13:
            pending.modifyFirst { $0.response = $0.response ?? "OK" }
            return takeEnd(frame)
        default:  // the column count
            pending.modifyFirst {
                $0.response = $0.response ?? "RESULTSET"
                $0.results += 1
                if code == 23 { $0.details.add("reply", "binary-rows") }
            }
            var rest = body
            awaited = .columns(max(1, Self.length(&rest) ?? 1))
        }
        return []
    }

    /// Reads the packet after the last row, which has the form of the older or
    /// of the newer clients.
    private mutating func takeEnd(_ frame: FrameStream.Frame) -> [Transaction] {
        if frame.bytes == 9 {
            let numbers = Self.number(frame.body.dropFirst())
            note(status: UInt16(numbers >> 16), warnings: Int(numbers & 0xFFFF))
            guard numbers >> 16 & 8 != 0 else { return finish() }
        } else if !noteOK(frame.body) {
            return finish()
        }
        awaited = .next
        return []
    }

    /// Reads what a packet says about the outcome of a statement. Returns
    /// whether another result follows.
    @discardableResult
    private mutating func noteOK(_ body: Data) -> Bool {
        var rest = body.dropFirst()
        guard let affected = Self.length(&rest), let last = Self.length(&rest), rest.count >= 4 else { return false }
        let numbers = Self.number(rest)
        let status = UInt16(numbers & 0xFFFF)
        rest = rest.dropFirst(4)
        pending.modifyFirst {
            $0.affectedRows += affected
            if affected > 0 { $0.details.add("affectedRows", String(affected)) }
            if last > 0 { $0.details.add("lastInsertID", String(last)) }
        }
        note(status: status, warnings: Int(numbers >> 16))
        if status & 0x4000 != 0 {
            if let info = Self.length(&rest), info <= rest.count { rest = rest.dropFirst(info) }
            if let size = Self.length(&rest) { noteState(rest.prefix(size)) }
        }
        return status & 8 != 0
    }
    private mutating func note(status: UInt16, warnings: Int) {
        pending.modifyFirst {
            if warnings > 0 { $0.details.add("warnings", String(warnings)) }
            if status & 1 != 0 { $0.details.add("reply", "in-transaction") }
            if status & 0x40 != 0 { $0.details.add("reply", "cursor") }
        }
    }
    /// What the statement changed in the session.
    private mutating func noteState(_ bytes: Data) {
        var rest = bytes
        while let kind = rest.first {
            rest = rest.dropFirst()
            guard let size = Self.length(&rest), size <= rest.count else { return }
            var item = rest.prefix(size)
            rest = rest.dropFirst(size)
            func text() -> String? {
                guard let size = Self.length(&item), size <= item.count else { return nil }
                defer { item = item.dropFirst(size) }
                return String(decoding: item.prefix(size), as: UTF8.self)
            }
            switch kind {
            case 0:
                guard let name = text(), let value = text() else { return }
                pending.modifyFirst { $0.details.add("state", "\(name)=\(value)") }
            case 1:
                guard let name = text() else { return }
                database = name
                pending.modifyFirst { $0.details.add("state", "schema=\(name)") }
            default: break
            }
        }
    }
    private mutating func noteDatabase(_ code: UInt8) {
        guard let text = pending.first?.text else { return }
        if code == 2 {
            database = String(text.dropFirst("INIT_DB ".count))
        } else if code == 3, text.utf8.count < 100, text.prefix(4).lowercased() == "use " {
            database = text.dropFirst(4).trimmingCharacters(in: CharacterSet(charactersIn: " ;`\n\t"))
        }
    }

    private mutating func noteEvent(_ body: Data) {
        guard body.first == 0, let code = body.dropFirst(5).first else { return }
        later.add("mysql.binlog", Self.events[code] ?? "event-\(code)")
    }

    private static func fail(_ request: inout Request, _ body: Data) {
        request.error = errorText(body)
        request.reason = reason(body)
        request.details.add("error", String(number(body.dropFirst().prefix(2))))
    }

    private static func columnType(_ body: Data) -> String? {
        var rest = body
        // The names of the catalog, the schema, the table and the column.
        for _ in 0..<6 {
            guard let size = length(&rest), size <= rest.count else { return nil }
            rest = rest.dropFirst(size)
        }
        return rest.dropFirst(7).first.map { String(describing: MySQLColumnType(code: $0)) }
    }

    /// Takes a number that is as long as its first byte says.
    private static func length(_ bytes: inout Data) -> Int? {
        guard let first = bytes.first else { return nil }
        bytes = bytes.dropFirst()
        let width: Int
        switch first {
        case 0xFC: width = 2
        case 0xFD: width = 3
        case 0xFE: width = 8
        case 0xFB, 0xFF: return nil
        default: return Int(first)
        }
        guard bytes.count >= width else { return nil }
        let value = bytes.prefix(width).enumerated().reduce(UInt64(0)) {
            $0 | UInt64($1.element) << (8 * UInt64($1.offset))
        }
        bytes = bytes.dropFirst(width)
        return Int(exactly: value)
    }

    // MARK: Transactions

    private mutating func finish() -> [Transaction] {
        awaited = .reply
        upload = nil
        isFullLogin = false
        isSealingPassword = false
        guard let request = pending.removeFirst() else { return [] }
        return [makeTransaction(request)]
    }

    private func makeTransaction(_ request: Request) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if request.isSQL { buffers[.dbQuery] = Array(request.text.utf8) }
        if let username { buffers[.dbUser] = Array(username.utf8) }
        if let database { buffers[.dbName] = Array(database.utf8) }
        if let serverVersion { buffers[.dbServerVersion] = Array(serverVersion.utf8) }
        if let error = request.error { buffers[.dbError] = Array(error.utf8) }
        var details = request.details
        if request.rows > 0 { details.add("rows", String(request.rows)) }
        if request.results > 1 { details.add("results", String(request.results)) }
        let response = request.error ?? request.response
        return Transaction(
            type: "mysql",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: request.start,
            latency: response == nil ? nil : request.latency,
            status: request.error != nil ? .error : response == nil ? .unanswered : .ok,
            query: request.text,
            response: response,
            bytesOut: request.bytesOut,
            bytesIn: response == nil ? 0 : request.bytesIn,
            buffers: buffers,
            details: details,
            files: request.file.map { [$0] } ?? [],
            facts: [facts(of: request)])
    }

    private func facts(of request: Request) -> ProtocolFacts {
        var facts = ProtocolFacts()
        if case .command(let code) = request.kind { facts.add("command", number: code) }
        facts.add("argument", request.kind == .login ? username : request.isSQL ? request.text : request.argument)
        if request.error == nil { facts.add("affectedRows", number: request.affectedRows) }
        facts.add("rows", number: request.rows)
        facts.add("error", request.reason)
        return facts
    }

    /// The commands that no server answers.
    private var unanswerable: [Transaction] = []
    private mutating func note(unanswerable code: UInt8, _ name: String, _ frame: FrameStream.Frame, at now: Duration) {
        guard unanswerable.count < 1024 else { return }
        var transaction = makeTransaction(Request(kind: .command(code), text: name, start: now, bytesOut: frame.bytes))
        transaction = Transaction(
            type: "mysql", transport: .tcp, client: id.client, server: id.server, start: now, latency: nil, status: .ok,
            query: name, response: nil, bytesOut: frame.bytes, bytesIn: 0, buffers: transaction.buffers,
            facts: transaction.facts)
        transaction.isMinor = true
        unanswerable.append(transaction)
    }

    private static func errorText(_ payload: Data) -> String {
        // 0xFF, the code, '#' and the SQL state, and the message.
        guard payload.count >= 3 else { return "ERR" }
        let code = number(payload.dropFirst().prefix(2))
        let text = reason(payload)
        return text.isEmpty ? "ERR(\(code))" : "ERR(\(code)): \(text)"
    }
    private static func reason(_ payload: Data) -> String {
        let hasState = payload.count >= 9 && payload.dropFirst(3).first == UInt8(ascii: "#")
        return String(decoding: payload.dropFirst(hasState ? 9 : 3), as: UTF8.self)
    }
}
