import Foundation
import SwiftPacketCore

/// Per-connection PostgreSQL v3 wire-protocol analyzer (port 5432).
///
/// The login is a transaction whose query is `LOGIN`. So is each query, each
/// `Parse` that prepares a statement (answered with `ParseComplete`), and each
/// `Execute` that runs one, with the SQL of its statement. Of the other
/// messages only the ones that fail are transactions.
public struct PostgreSQLConnectionAnalyzer: ProtocolAnalyzer, UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [5432]

    /// A message that the server answers, in the order of its answers.
    private struct Request: Sendable {
        enum Kind: Sendable { case query, function, parse, bind, describe, close, execute, sync }

        let kind: Kind
        /// The SQL, or the name of the message and of what it is about.
        let text: String
        /// Whether `text` is SQL.
        var isSQL = true
        /// Which statement it is about.
        var statement = 0
        let start: Duration
        let bytesOut: Int
        /// The server has begun to answer.
        var latency: Duration?
        var response: String?
        var error: String?
        var bytesIn = 0
        var details = ProtocolDetails()
        var rows = 0
        /// What the answer says, for ``ProtocolFacts``.
        var answer = ""
    }

    private struct Statement: Sendable {
        let number: Int
        let sql: String
        /// The client sends the parameters in binary form.
        var isBinary = false
    }

    private enum Encryption: Sendable { case tls, gss }

    /// The most statements and portals that are remembered.
    private static let maximumNames = 4096

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var client = FrameStream(headerBytes: 5)
    private var server = FrameStream(headerBytes: 5)
    /// What the client asked for in place of a startup message.
    private var requestedEncryption: Encryption?
    private var startupDone = false
    /// Nothing more to read: a cancel request, or GSSAPI encryption.
    private var isOpaque = false
    private var askedForEncryption: (at: Duration, bytes: Int)?
    private var applicationName: String?
    private var dbUser: String?
    private var dbName: String?
    private var serverVersion: String?
    /// The login that is not finished.
    private var login: Request?
    private var loginMethod: String?
    private var pending = ReplyQueue<Request>(capacity: 2048)
    /// The statements and the portals by name.
    private var statements: [String: Statement] = [:]
    private var portals: [String: Statement] = [:]
    private var statementCount = 0
    /// The columns that statements return, by the number of the statement.
    private var columns: [Int: ProtocolDetails] = [:]
    /// After an error the server skips the messages up to the next `Sync`.
    private var isSkipping = false
    /// The SQL of the last failure, which is reported once per run.
    private var failed: String?
    private var isReplicating = false
    /// The messages that each side has sent, by their type.
    private var clientMessages = MessageSet()
    private var serverMessages = MessageSet()
    private var later = ProtocolDetails()
    static let service = "pgsql"
    var upgradedTLS: TLSConnectionAnalyzer?

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.keyLog = nil
    }

    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) {
        self.id = connection
        self.keyLog = keyLog
    }

    // MARK: Messages

    private struct MessageSet: Sendable {
        private var bits: (UInt64, UInt64) = (0, 0)
        mutating func insert(_ type: UInt8) {
            if type < 64 { bits.0 |= 1 << UInt64(type) } else { bits.1 |= 1 << UInt64(type & 63) }
        }
        func contains(_ type: UInt8) -> Bool {
            (type < 64 ? bits.0 : bits.1) >> UInt64(type & 63) & 1 != 0
        }
    }

    private static let clientNames: [(Character, String)] = [
        ("B", "Bind"), ("C", "Close"), ("D", "Describe"), ("E", "Execute"), ("F", "FunctionCall"), ("H", "Flush"),
        ("P", "Parse"), ("Q", "Query"), ("S", "Sync"), ("X", "Terminate"), ("c", "CopyDone"), ("d", "CopyData"),
        ("f", "CopyFail"),
    ]
    private static let serverNames: [(Character, String)] = [
        ("1", "ParseComplete"), ("2", "BindComplete"), ("3", "CloseComplete"), ("A", "NotificationResponse"),
        ("C", "CommandComplete"), ("D", "DataRow"), ("E", "ErrorResponse"), ("G", "CopyInResponse"),
        ("H", "CopyOutResponse"), ("I", "EmptyQueryResponse"), ("K", "BackendKeyData"), ("N", "NoticeResponse"),
        ("R", "Authentication"), ("S", "ParameterStatus"), ("T", "RowDescription"), ("V", "FunctionCallResponse"),
        ("W", "CopyBothResponse"), ("Z", "ReadyForQuery"), ("c", "CopyDone"), ("d", "CopyData"), ("n", "NoData"),
        ("s", "PortalSuspended"), ("t", "ParameterDescription"), ("v", "NegotiateProtocolVersion"),
    ]
    private static let clientTypes = Set("BCDEFHPQSXcdfp".utf8)
    private static let serverTypes = Set("123ACDEGHIKNRSTVWZcdnstv".utf8)

    public var connectionDetails: ProtocolDetails {
        mutating get {
            var details = later
            for (type, name) in Self.clientNames where clientMessages.contains(type.asciiValue!) {
                details.add("pgsql.message", name)
            }
            for (type, name) in Self.serverNames where serverMessages.contains(type.asciiValue!) {
                details.add("pgsql.message", name)
            }
            details.add(upgradedTLS?.connectionDetails ?? ProtocolDetails())
            return details
        }
    }

    mutating func read(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if isOpaque { return [] }

        switch event {
        case .data(.clientToServer, let data):
            client.append(data)
            return drainClient(at: now)

        case .data(.serverToClient, let data):
            server.append(data)
            return drainServer(at: now)

        case .gap(.clientToServer, let length):
            client.lose(length)
            return []
        case .gap(.serverToClient, let length):
            server.lose(length)
            var out = reportAll()
            if requestedEncryption != nil {
                // What the client does next shows which answer was lost.
                requestedEncryption = nil
                out += drainClient(at: now)
            }
            return out
        case .closed:
            return reportAll()
        }
    }

    /// Reports what is known of every request that is not finished.
    private mutating func reportAll() -> [Transaction] {
        var out = login.map { [makeTransaction($0)] } ?? []
        login = nil
        isSkipping = false
        failed = nil
        for request in pending.removeAll() { out += unanswered(request) }
        return out
    }
    /// Reports a request that got no answer, unless the same statement is
    /// reported already.
    private mutating func unanswered(_ request: Request) -> [Transaction] {
        switch request.kind {
        case .query: break
        case .parse, .execute:
            guard request.text != failed else { return [] }
            failed = request.text
        default: return []
        }
        return request.text.isEmpty ? [] : [makeTransaction(request)]
    }

    private mutating func upgradeToTLS(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        requestedEncryption = nil
        upgradedTLS = .takingOver(
            id, keyLog: keyLog, client: &client.buffer, server: &server.buffer,
            at: now, into: &out)
        return out
    }

    /// The type and body length of the message at the front, or `nil` if it
    /// is not one that `types` includes.
    private static func header(_ bytes: Data, types: Set<UInt8>) -> FrameStream.Header? {
        let b = bytes.startIndex
        let length =
            Int(bytes[b + 1]) << 24 | Int(bytes[b + 2]) << 16
            | Int(bytes[b + 3]) << 8 | Int(bytes[b + 4])
        guard length >= 4, length <= 1 << 30, types.contains(bytes[b]) else { return nil }
        return .init(type: bytes[b], bodyBytes: length - 4)
    }

    // MARK: Client

    /// Reads what comes before the first regular message. Returns `nil` when
    /// more data is needed.
    private mutating func readStartup(at now: Duration) -> [Transaction]? {
        let bytes = client.buffer.unread
        let b = bytes.startIndex
        guard let first = bytes.first else { return nil }
        if first == 0x16 { return upgradeToTLS(at: now) }  // TLS without asking first
        guard first == 0 else {
            startupDone = true  // the capture began later
            client.isAligned = false
            return []
        }
        guard bytes.count >= 8 else { return nil }
        let length = Int(bytes[b + 1]) << 16 | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard (8...65_536).contains(length) else {
            startupDone = true
            client.isAligned = false
            return []
        }
        guard bytes.count >= length else { return nil }
        let code = Self.number(bytes.dropFirst(4))
        var message = Data(bytes.prefix(length))
        client.buffer.removeFirst(length)
        switch code {
        case 80_877_102:
            isOpaque = true
            later.add("pgsql.message", "CancelRequest")
        case 80_877_103:
            requestedEncryption = .tls
            askedForEncryption = (now, length)
            later.add("pgsql.message", "SSLRequest")
        case 80_877_104:
            requestedEncryption = .gss
            later.add("pgsql.message", "GSSENCRequest")
        default:
            startupDone = true
            guard code >> 16 == 3 else { break }
            later.add("pgsql.message", "StartupMessage")
            var request = Request(kind: .sync, text: "LOGIN", isSQL: false, start: now, bytesOut: length)
            // SwiftPacket reads version 3.0; later minor versions look the same.
            message[6] = 0
            message[7] = 0
            if case let .startup(_, _, parameters, _)? = PostgreSQLFramer.parseStartup(message) {
                dbUser = parameters["user"]
                dbName = parameters["database"] ?? dbUser
                applicationName = parameters["application_name"]
                request.details.add("client", applicationName)
                request.details.add("replication", parameters["replication"])
            }
            login = request
        }
        return []
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        let isInside = upgradedTLS != nil
        while !startupDone {
            guard requestedEncryption == nil, !isOpaque, let out = readStartup(at: now)
            else { return [] }
            if !out.isEmpty || (upgradedTLS != nil) != isInside { return out }
        }

        var out: [Transaction] = []
        while let frame = client.next(
            header: { Self.header($0, types: Self.clientTypes) },
            wanted: { [isReplicating, loginMethod] in
                switch $0.type {
                case UInt8(ascii: "Q"), UInt8(ascii: "P"): .max
                case UInt8(ascii: "B"), UInt8(ascii: "C"), UInt8(ascii: "D"), UInt8(ascii: "E"), UInt8(ascii: "F"): 512
                case UInt8(ascii: "d"): isReplicating ? 1 : 0
                // Anything else than the name of a SASL mechanism is secret.
                case UInt8(ascii: "p"): loginMethod == "sasl" ? 32 : 0
                default: 0
                }
            })
        {
            clientMessages.insert(frame.type)
            func add(_ kind: Request.Kind, _ text: String, isSQL: Bool, _ statement: Int = 0) {
                pending.append(
                    Request(
                        kind: kind, text: text, isSQL: isSQL, statement: statement, start: now,
                        bytesOut: frame.bytes))
            }
            switch frame.type {
            case UInt8(ascii: "Q"): add(.query, Self.text(frame.body), isSQL: true)
            case UInt8(ascii: "F"): add(.function, "FUNCTION \(Self.number(frame.body))", isSQL: false)
            case UInt8(ascii: "P"):
                let (name, rest) = Self.name(frame.body)
                statementCount += 1
                let statement = Statement(number: statementCount, sql: Self.text(rest))
                Self.remember(statement, as: name, in: &statements)
                add(.parse, statement.sql, isSQL: true, statement.number)
            case UInt8(ascii: "B"):
                let (portal, rest) = Self.name(frame.body)
                let name = Self.text(rest)
                var statement = statements[name]
                let formats = Self.name(rest).1
                statement?.isBinary = formats.prefix(2 + 2 * Int(Self.number(formats) >> 16)).dropFirst(2).contains(1)
                portals[portal] = nil
                if let statement { Self.remember(statement, as: portal, in: &portals) }
                add(.bind, statement?.sql ?? "BIND \(name)", isSQL: statement != nil, statement?.number ?? 0)
            case UInt8(ascii: "D"), UInt8(ascii: "C"):
                let name = Self.text(frame.body.dropFirst())
                let isStatement = frame.body.first == UInt8(ascii: "S")
                let statement = isStatement ? statements[name] : portals[name]
                let isClose = frame.type == UInt8(ascii: "C")
                if isClose, isStatement { statements[name] = nil } else if isClose { portals[name] = nil }
                let text = statement?.sql ?? "\(isClose ? "CLOSE" : "DESCRIBE") \(name)"
                add(isClose ? .close : .describe, text, isSQL: statement != nil, statement?.number ?? 0)
            case UInt8(ascii: "E"):
                let name = Self.text(frame.body)
                let statement = portals[name]
                add(.execute, statement?.sql ?? "EXECUTE \(name)", isSQL: statement != nil, statement?.number ?? 0)
                if statement?.isBinary == true { pending.modifyLast { $0.details.add("format", "binary") } }
            case UInt8(ascii: "S"): add(.sync, "", isSQL: false)
            case UInt8(ascii: "X"):
                var facts = ProtocolFacts()
                facts.add("frontend", "terminate")
                facts.add("applicationName", applicationName)
                out.append(minor("TERMINATE", facts, start: now, bytesOut: frame.bytes))
            case UInt8(ascii: "d") where isReplicating:
                if frame.body.first == UInt8(ascii: "r") { later.add("pgsql.replication", "status") }
            case UInt8(ascii: "p"):
                later.add(
                    "pgsql.message",
                    loginMethod == "sasl" ? "SASLInitialResponse" : loginMethod?.hasPrefix("scram") == true
                        ? "SASLResponse" : loginMethod?.hasPrefix("gss") == true || loginMethod == "sspi"
                            ? "GSSResponse" : "Password")
                if loginMethod == "sasl" { loginMethod = Self.text(frame.body).lowercased() }
            default:
                break
            }
        }
        return out
    }

    private static func remember(_ statement: Statement, as name: String, in names: inout [String: Statement]) {
        if names.count < maximumNames || names[name] != nil { names[name] = statement }
    }

    private static func number(_ bytes: Data) -> UInt32 { bytes.prefix(4).reduce(0) { $0 << 8 | UInt32($1) } }
    /// The bytes up to the first NUL.
    private static func text(_ bytes: Data) -> String {
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }
    /// The bytes up to the first NUL, and those after it.
    private static func name(_ bytes: Data) -> (String, Data) {
        guard let end = bytes.firstIndex(of: 0) else { return (text(bytes), Data()) }
        return (String(decoding: bytes[..<end], as: UTF8.self), bytes[(end + 1)...])
    }

    // MARK: Server

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        if let encryption = requestedEncryption, let reply = server.buffer.unread.first {
            requestedEncryption = nil
            if reply == UInt8(ascii: "S") || reply == UInt8(ascii: "G") || reply == UInt8(ascii: "N") {
                server.buffer.removeFirst(1)
            }
            if encryption == .tls, let asked = askedForEncryption {
                askedForEncryption = nil
                var facts = ProtocolFacts()
                facts.add("frontend", "ssl_request")
                facts.add("backend", "ssl_reply")
                facts.add("answer", String(UnicodeScalar(reply)))
                out.append(
                    minor("SSLREQUEST", facts, start: asked.at, bytesOut: asked.bytes, isRefused: reply != UInt8(ascii: "S")))
            }
            switch (encryption, reply) {
            case (.tls, UInt8(ascii: "S")):
                return out + upgradeToTLS(at: now)
            case (.gss, UInt8(ascii: "G")):
                later.add("pgsql.encryption", "gss")
                isOpaque = true
                return out
            default:
                // Declined; the client goes on in cleartext.
                later.add("pgsql.encryption", encryption == .tls ? "tls-declined" : "gss-declined")
                out += drainClient(at: now)
            }
        }

        while let frame = server.next(
            header: { Self.header($0, types: Self.serverTypes) },
            wanted: { [isReplicating] in
                switch $0.type {
                case UInt8(ascii: "D"): 0
                case UInt8(ascii: "d"): isReplicating ? 1 : 0
                default: 65_536
                }
            })
        {
            serverMessages.insert(frame.type)
            out += take(frame, at: now)
        }
        return out
    }

    /// Adds the answer to the request at the front.
    private mutating func answer(
        _ frame: FrameStream.Frame, _ response: String?, at now: Duration
    ) {
        pending.modifyFirst {
            $0.latency = $0.latency ?? max(.zero, now - $0.start)
            $0.response = $0.response ?? response
            $0.bytesIn += frame.bytes
        }
    }
    /// Reports the request at the front and takes it off.
    private mutating func finish() -> [Transaction] {
        guard let request = pending.removeFirst(), !request.text.isEmpty else { return [] }
        return [makeTransaction(request)]
    }

    private mutating func take(_ frame: FrameStream.Frame, at now: Duration) -> [Transaction] {
        let front = pending.first?.kind
        switch frame.type {
        case UInt8(ascii: "R"): return noteLogin(frame, at: now)
        case UInt8(ascii: "S"):
            let (name, rest) = Self.name(frame.body)
            if name == "server_version" { serverVersion = Self.text(rest) }
        case UInt8(ascii: "E"): return noteError(frame, at: now)
        case UInt8(ascii: "N"):
            later.add("pgsql.notice", Self.fields(frame)[UInt8(ascii: "C")])
        case UInt8(ascii: "A"):
            later.add("pgsql.channel", Self.text(frame.body.dropFirst(4)))
        case UInt8(ascii: "Z"): return noteReady(frame, at: now)
        case UInt8(ascii: "1") where front == .parse:
            answer(frame, "ParseComplete", at: now)
            return finish()
        case UInt8(ascii: "2") where front == .bind, UInt8(ascii: "3") where front == .close,
            UInt8(ascii: "n") where front == .describe:
            _ = pending.removeFirst()
        case UInt8(ascii: "T"):
            let found = Self.columns(frame.body)
            if front == .describe, let request = pending.removeFirst() {
                if columns.count >= Self.maximumNames { columns = [:] }
                columns[request.statement] = found
            } else if front == .query {
                pending.modifyFirst { $0.details.add(found) }
            }
        case UInt8(ascii: "C"), UInt8(ascii: "I"), UInt8(ascii: "s"):
            let tag =
                frame.type == UInt8(ascii: "C") ? Self.text(frame.body)
                : frame.type == UInt8(ascii: "I") ? "EmptyQueryResponse" : "PortalSuspended"
            isReplicating = false
            switch front {
            case .query:
                answer(frame, tag.isEmpty ? "OK" : tag, at: now)
                // A query may hold several statements.
                pending.modifyFirst { $0.details.add("result", tag) }
            case .execute:
                answer(frame, tag.isEmpty ? "OK" : tag, at: now)
                let found = pending.first.flatMap { columns[$0.statement] }
                pending.modifyFirst {
                    $0.details.add("result", tag)
                    if let found { $0.details.add(found) }
                }
                return finish()
            default: break
            }
        case UInt8(ascii: "D"): pending.modifyFirst { $0.rows += 1 }
        case UInt8(ascii: "V") where front == .function: answer(frame, "FunctionCallResponse", at: now)
        case UInt8(ascii: "G"), UInt8(ascii: "H"), UInt8(ascii: "W"):
            isReplicating = frame.type == UInt8(ascii: "W")
            if isReplicating { later.add("pgsql.replication", "start") }
            let kind = isReplicating ? "both" : frame.type == UInt8(ascii: "G") ? "in" : "out"
            pending.modifyFirst { $0.details.add("copy", kind) }
        case UInt8(ascii: "d") where isReplicating:
            later.add("pgsql.replication", frame.body.first == UInt8(ascii: "w") ? "data" : "keepalive")
        default: break
        }
        return []
    }

    /// The server is ready for the next query, or the next run of messages.
    private mutating func noteReady(_ frame: FrameStream.Frame, at now: Duration) -> [Transaction] {
        let states = [UInt8(ascii: "I"): "idle", UInt8(ascii: "T"): "transaction", UInt8(ascii: "E"): "failed"]
        later.add("pgsql.state", frame.body.first.flatMap { states[$0] })
        defer {
            isSkipping = false
            failed = nil
        }
        // The message that accepted the login is missing.
        var out = acceptLogin(frame, at: now)
        guard let first = pending.first else { return out }
        switch first.kind {
        case .query, .function:
            // Without an answer this belongs to something before the query.
            if first.response != nil || first.error != nil { out += finish() }
        case .sync:
            _ = pending.removeFirst()
        default:
            guard isSkipping else { break }
            while let skipped = pending.removeFirst(), skipped.kind != .sync { out += unanswered(skipped) }
        }
        return out
    }

    private mutating func noteError(_ frame: FrameStream.Frame, at now: Duration) -> [Transaction] {
        let fields = Self.fields(frame)
        let code = fields[UInt8(ascii: "C")]
        let severity = fields[UInt8(ascii: "S")] ?? "ERROR"
        let text = "\(severity): \(fields[UInt8(ascii: "M")] ?? code ?? "error")"
        isReplicating = false
        func fail(_ request: inout Request) {
            request.latency = request.latency ?? max(.zero, now - request.start)
            request.error = text
            request.bytesIn += frame.bytes
            request.details.add("error", code)
            request.answer += (request.answer.isEmpty ? "" : ",") + Self.list(frame)
        }
        if var request = login {
            login = nil
            fail(&request)
            request.details.add("login", loginMethod)
            return [makeTransaction(request)]
        }
        switch pending.first?.kind {
        case .query, .function:
            pending.modifyFirst { fail(&$0) }
        case .parse, .bind, .describe, .close, .execute:
            guard !isSkipping else { break }
            isSkipping = true
            failed = pending.first?.text
            pending.modifyFirst { fail(&$0) }
            return finish()
        case .sync, nil:
            later.add("pgsql.error", code)
        }
        return []
    }

    private static let methods: [UInt32: String] = [
        2: "kerberos-v5", 3: "password", 5: "md5", 7: "gss", 9: "sspi", 10: "sasl",
    ]
    private static let steps: [UInt32: String] = [
        2: "KerberosV5", 3: "CleartextPassword", 5: "MD5Password", 7: "GSSAPI", 8: "GSSAPIContinue", 9: "SSPI", 10: "SASL",
        11: "SASLContinue", 12: "SASLFinal",
    ]
    private mutating func noteLogin(_ frame: FrameStream.Frame, at now: Duration) -> [Transaction] {
        let code = Self.number(frame.body)
        guard code == 0 else {
            if let method = Self.methods[code] { loginMethod = method }
            if login?.answer.utf8.count ?? .max < 256 {
                login!.answer += (login!.answer.isEmpty ? "" : ",") + (Self.steps[code] ?? "UnknownAuthId\(code)")
            }
            return []
        }
        return acceptLogin(frame, at: now)
    }
    private mutating func acceptLogin(_ frame: FrameStream.Frame, at now: Duration) -> [Transaction] {
        guard var request = login else { return [] }
        login = nil
        request.latency = max(.zero, now - request.start)
        request.response = "OK"
        request.bytesIn = frame.bytes
        request.details.add("login", loginMethod ?? "trust")
        return [makeTransaction(request)]
    }

    private static func fields(_ frame: FrameStream.Frame) -> [UInt8: String] {
        var fields: [UInt8: String] = [:]
        for field in frame.body.split(separator: 0) {
            fields[field[field.startIndex]] = String(decoding: field.dropFirst(), as: UTF8.self)
        }
        return fields
    }
    private static let fieldNames: [Character: String] = [
        "S": "SeverityLocalized", "V": "Severity", "C": "Code", "M": "Message", "D": "Detail", "H": "Hint", "P": "Position",
        "p": "InternalPosition", "q": "InternalQuery", "W": "Where", "s": "Schema", "t": "Table", "c": "Column", "d": "Data",
        "n": "Constraint", "F": "File", "L": "Line", "R": "Routine",
    ]
    /// The fields of an error in their order, with their names.
    private static func list(_ frame: FrameStream.Frame) -> String {
        frame.body.split(separator: 0).compactMap { field in
            fieldNames[Character(UnicodeScalar(field[field.startIndex]))].map {
                "\($0)=\(String(decoding: field.dropFirst(), as: UTF8.self))"
            }
        }.joined(separator: ",")
    }
    /// The types and the formats in a description of rows.
    private static func columns(_ body: Data) -> ProtocolDetails {
        var details = ProtocolDetails()
        var rest = body.dropFirst(2)
        while let end = rest.firstIndex(of: 0), rest.endIndex - end > 18 {
            let item = rest[(end + 1)...]
            details.add("type", String(describing: PostgreSQLType(id: number(item.dropFirst(6)))))
            if item[item.startIndex + 17] != 0 { details.add("format", "binary") }
            rest = item.dropFirst(18)
        }
        return details
    }

    // MARK: Transactions

    private func makeTransaction(_ request: Request) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if request.isSQL { buffers[.dbQuery] = Array(request.text.utf8) }
        if let dbUser { buffers[.dbUser] = Array(dbUser.utf8) }
        if let dbName { buffers[.dbName] = Array(dbName.utf8) }
        if let serverVersion { buffers[.dbServerVersion] = Array(serverVersion.utf8) }
        if let error = request.error { buffers[.dbError] = Array(error.utf8) }
        let response = request.error ?? request.response
        return Transaction(
            type: "pgsql",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: request.start,
            latency: request.latency,
            status: request.error != nil ? .error : response == nil ? .unanswered : .ok,
            query: request.text,
            response: response,
            bytesOut: request.bytesOut,
            bytesIn: request.bytesIn,
            buffers: buffers,
            details: request.details,
            facts: [facts(of: request)])
    }

    private func facts(of request: Request) -> ProtocolFacts {
        var facts = ProtocolFacts()
        let isLogin = request.kind == .sync
        facts.add("frontend", isLogin ? "startup" : request.kind == .query ? "simple_query" : "\(request.kind)")
        if !isLogin { facts.add("argument", request.text) }
        if request.error != nil {
            facts.add("backend", isLogin && request.answer.contains(",SeverityLocalized") ? "auth_request,error" : "error")
        } else if isLogin, request.response != nil {
            facts.add("backend", "auth_ok")
        }
        if !request.answer.isEmpty { facts.add("answer", request.answer) }
        facts.add("applicationName", applicationName)
        if request.kind == .query || request.kind == .execute { facts.add("rows", number: request.rows) }
        return facts
    }

    private func minor(
        _ name: String, _ facts: ProtocolFacts, start: Duration, bytesOut: Int, isRefused: Bool = false
    ) -> Transaction {
        var transaction = Transaction(
            type: "pgsql", transport: .tcp, client: id.client, server: id.server, start: start, latency: nil,
            status: isRefused ? .error : .ok, query: name, response: nil, bytesOut: bytesOut, bytesIn: 0, facts: [facts])
        if let dbUser { transaction.buffers[.dbUser] = Array(dbUser.utf8) }
        if let dbName { transaction.buffers[.dbName] = Array(dbName.utf8) }
        transaction.isMinor = true
        return transaction
    }
}
