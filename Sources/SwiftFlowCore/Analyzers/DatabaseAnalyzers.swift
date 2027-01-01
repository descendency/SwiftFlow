import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Stateful Database & Cache protocol analyzers:
//   - PostgreSQLConnectionAnalyzer (v3, SSLRequest → TLS handoff)
//   - MySQLConnectionAnalyzer (v10 handshake + COM_QUERY correlation)
//   - RESPConnectionAnalyzer (Redis RESP2/RESP3 pipelined correlation)
// ─────────────────────────────────────────────────────────────────────

/// Per-connection PostgreSQL v3 wire-protocol analyzer (port 5432).
///
/// Handles `SSLRequest` → `'S'` TLS upgrade handoff, `StartupMessage`
/// user/database extraction, and Simple Query (`'Q'`) / Extended `Parse` (`'P'`)
/// correlation against `CommandComplete` (`'C'`), `ReadyForQuery` (`'Z'`), and
/// `ErrorResponse` (`'E'`).
public struct PostgreSQLConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [5432]

    private struct PendingQuery: Sendable {
        enum Kind: Sendable {
            case query
            /// An extended-protocol Parse, which completes with ParseComplete
            /// rather than CommandComplete.
            case parse
            /// Not a statement: the first message of a run that starts by using
            /// an earlier one.
            case use
        }

        let kind: Kind
        let sql: String
        let start: Duration
        let bytesOut: Int
        /// Which run of messages up to a Sync this belongs to. An error makes
        /// the server skip the rest of the run.
        let run: Int
        /// The messages before this one in its run that are answered and not
        /// tracked: Bind, Describe, Execute and Close.
        var usesBefore = 0
    }

    private enum Encryption: Sendable { case tls, gss }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var client = FrameStream(headerBytes: 5)
    private var server = FrameStream(headerBytes: 5)
    /// What the client asked for in place of a startup message.
    private var requestedEncryption: Encryption?
    private var startupDone = false
    /// Nothing more to read: a cancel request, or GSSAPI encryption.
    private var isOpaque = false
    private var dbUser: String?
    private var dbName: String?
    private var pending = ReplyQueue<PendingQuery>(capacity: 256)
    private var clientRun = 0
    private var serverRun = -1
    /// Those messages in the run that the client is sending.
    private var clientUses = 0
    private var isClientInRun = false
    /// How many of them the server has answered in its current run.
    private var serverUses = 0
    private var isServerInRun = false
    /// The simple query being answered is reported; what else it returns
    /// belongs to its other statements.
    private var isQueryReported = false
    /// The server is past the Parse messages and answers a Bind or Execute.
    private var isExecuting = false
    private var upgradedTLS: TLSConnectionAnalyzer?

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
            endServerRun()
            var out = unanswered(at: now)
            if requestedEncryption != nil {
                // What the client does next shows which answer was lost.
                requestedEncryption = nil
                out += drainClient(at: now)
            }
            return out
        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func endServerRun() {
        isQueryReported = false
        isExecuting = false
        isServerInRun = false
        serverUses = 0
    }

    /// Notes the answer to a Bind, Describe, Execute or Close.
    private mutating func noteUse() {
        if !isServerInRun, pending.first?.kind == .use, let use = pending.removeFirst() {
            serverRun = use.run
        }
        isServerInRun = true
        serverUses += 1
    }

    /// Takes the statement that an error is about, `nil` if it is about
    /// something else.
    private mutating func removeFailed() -> PendingQuery? {
        guard let first = pending.first else { return pending.removeFirst() }
        switch first.kind {
        case .query:
            // Otherwise a later statement of a query, or an Execute, failed.
            guard !isQueryReported, !isExecuting else { return nil }
        case .use:
            guard !isServerInRun else { return nil }
        case .parse:
            guard first.usesBefore == serverUses, !isServerInRun || first.run == serverRun
            else { return nil }
        }
        return pending.removeFirst()
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        pending.removeAll().filter { !$0.sql.isEmpty }.map { q in
            makeTransaction(query: q, response: nil, errorText: nil, bytesIn: 0, at: now)
        }
    }

    private mutating func upgradeToTLS(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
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

    private static let clientTypes = Set("BCDEFHPQSXcdfp".utf8)
    private static let serverTypes = Set("123ACDEGHIKNRSTVWZcdnstv".utf8)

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
        let code =
            UInt32(bytes[b + 4]) << 24 | UInt32(bytes[b + 5]) << 16
            | UInt32(bytes[b + 6]) << 8 | UInt32(bytes[b + 7])
        var message = Data(bytes.prefix(length))
        client.buffer.removeFirst(length)
        switch code {
        case 80_877_102: isOpaque = true
        case 80_877_103: requestedEncryption = .tls
        case 80_877_104: requestedEncryption = .gss
        default:
            startupDone = true
            guard code >> 16 == 3 else { break }
            // SwiftPacket reads version 3.0; later minor versions look the same.
            message[6] = 0
            message[7] = 0
            if case let .startup(_, _, parameters, _)? = PostgreSQLFramer.parseStartup(message) {
                dbUser = parameters["user"]
                dbName = parameters["database"] ?? dbUser
            }
        }
        return []
    }

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        while !startupDone {
            guard requestedEncryption == nil, !isOpaque, upgradedTLS == nil,
                let out = readStartup(at: now)
            else { return [] }
            if !out.isEmpty || upgradedTLS != nil { return out }
        }

        while let frame = client.next(
            header: { Self.header($0, types: Self.clientTypes) },
            wanted: { $0.type == UInt8(ascii: "Q") || $0.type == UInt8(ascii: "P") ? .max : 0 })
        {
            switch frame.type {
            case UInt8(ascii: "Q"):
                pending.append(
                    PendingQuery(
                        kind: .query, sql: Self.text(frame.body), start: now,
                        bytesOut: frame.bytes, run: clientRun))
                endClientRun()
            case UInt8(ascii: "P"):
                // Statement name, then the SQL.
                let sql = frame.body.firstIndex(of: 0).map { frame.body[($0 + 1)...] } ?? Data()
                pending.append(
                    PendingQuery(
                        kind: .parse, sql: Self.text(sql), start: now,
                        bytesOut: frame.bytes, run: clientRun, usesBefore: clientUses))
                isClientInRun = true
            case UInt8(ascii: "B"), UInt8(ascii: "D"), UInt8(ascii: "E"), UInt8(ascii: "C"):
                if !isClientInRun {
                    pending.append(
                        PendingQuery(kind: .use, sql: "", start: now, bytesOut: 0, run: clientRun))
                }
                isClientInRun = true
                clientUses += 1
            case UInt8(ascii: "S"):
                endClientRun()
            default:
                break
            }
        }
        return []
    }

    private mutating func endClientRun() {
        clientRun += 1
        clientUses = 0
        isClientInRun = false
    }

    /// The bytes up to the first NUL.
    private static func text(_ bytes: Data) -> String {
        String(decoding: bytes.prefix { $0 != 0 }, as: UTF8.self)
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        if let encryption = requestedEncryption, let reply = server.buffer.unread.first {
            requestedEncryption = nil
            if reply == UInt8(ascii: "S") || reply == UInt8(ascii: "G") || reply == UInt8(ascii: "N") {
                server.buffer.removeFirst(1)
            }
            switch (encryption, reply) {
            case (.tls, UInt8(ascii: "S")):
                return upgradeToTLS(at: now)
            case (.gss, UInt8(ascii: "G")):
                isOpaque = true
                return []
            default:
                // Declined; the client goes on in cleartext.
                out += drainClient(at: now)
            }
        }

        while let frame = server.next(
            header: { Self.header($0, types: Self.serverTypes) },
            wanted: { "CE".utf8.contains($0.type) ? 65_536 : 0 })
        {
            switch frame.type {
            case UInt8(ascii: "E"):
                guard let q = removeFailed() else { break }
                serverRun = q.run
                isQueryReported = q.kind == .query
                isServerInRun = true
                guard !q.sql.isEmpty else { break }
                out.append(
                    makeTransaction(
                        query: q, response: nil, errorText: Self.errorText(frame),
                        bytesIn: frame.bytes, at: now))
            case UInt8(ascii: "C"), UInt8(ascii: "I"), UInt8(ascii: "1"):
                // The server answers in order. A completion of the other kind
                // belongs to an Execute.
                let isParse = frame.type == UInt8(ascii: "1")
                guard isParse || !(isQueryReported || isExecuting),
                    pending.first?.kind == (isParse ? .parse : .query),
                    let q = pending.removeFirst()
                else {
                    if !isParse, !isQueryReported { noteUse() }
                    break
                }
                serverRun = q.run
                isServerInRun = true
                isExecuting = false
                isQueryReported = !isParse
                guard !q.sql.isEmpty else { break }
                let tag = isParse ? "ParseComplete" : Self.text(frame.body)
                out.append(
                    makeTransaction(
                        query: q, response: tag.isEmpty ? "OK" : tag, errorText: nil,
                        bytesIn: frame.bytes, at: now))
            case UInt8(ascii: "2"):  // BindComplete
                noteUse()
                isExecuting = true
            case UInt8(ascii: "3"), UInt8(ascii: "n"), UInt8(ascii: "s"), UInt8(ascii: "T"):
                // CloseComplete, NoData, PortalSuspended, and RowDescription,
                // which a simple query returns too.
                if !isQueryReported, isServerInRun || pending.first?.kind != .query { noteUse() }
            case UInt8(ascii: "Z"):
                // Ready for the next run: what is left of this one was skipped.
                endServerRun()
                while let skipped = pending.first, skipped.run <= serverRun {
                    _ = pending.removeFirst()
                    guard !skipped.sql.isEmpty else { continue }
                    out.append(
                        makeTransaction(
                            query: skipped, response: nil, errorText: nil, bytesIn: 0, at: now))
                }
            default:
                break
            }
        }
        return out
    }

    private static func errorText(_ frame: FrameStream.Frame) -> String {
        var fields: [UInt8: String] = [:]
        for field in frame.body.split(separator: 0) {
            fields[field[field.startIndex]] = String(decoding: field.dropFirst(), as: UTF8.self)
        }
        let severity = fields[UInt8(ascii: "S")] ?? "ERROR"
        let message = fields[UInt8(ascii: "M")] ?? fields[UInt8(ascii: "C")] ?? "error"
        return "\(severity): \(message)"
    }

    private func makeTransaction(
        query: PendingQuery, response: String?, errorText: String?, bytesIn: Int, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .dbQuery: Array(query.sql.utf8)
        ]
        if let dbUser { buffers[.dbUser] = Array(dbUser.utf8) }
        if let dbName { buffers[.dbName] = Array(dbName.utf8) }
        if let errorText { buffers[.dbError] = Array(errorText.utf8) }

        let status: Transaction.Status
        if errorText != nil {
            status = .error
        } else if response != nil {
            status = .ok
        } else {
            status = .unanswered
        }

        return Transaction(
            type: "pgsql",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: query.start,
            latency: (response != nil || errorText != nil) ? (now >= query.start ? now - query.start : .zero) : nil,
            status: status,
            query: query.sql,
            response: errorText ?? response,
            bytesOut: query.bytesOut,
            bytesIn: bytesIn,
            buffers: buffers)
    }
}

/// Per-connection MySQL / MariaDB wire-protocol analyzer (port 3306).
public struct MySQLConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [3306]

    private struct PendingQuery: Sendable {
        let sql: String
        let start: Duration
        let bytesOut: Int
    }

    private enum Capability {
        static let connectWithCompression: UInt32 = 1 << 5
        static let ssl: UInt32 = 1 << 11
        static let zstdCompression: UInt32 = 1 << 26
        static let queryAttributes: UInt32 = 1 << 27
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var client = FrameStream(headerBytes: 4, isAligned: false)
    private var server = FrameStream(headerBytes: 4, isAligned: false)
    private var serverVersion: String?
    /// What both sides support; `nil` until each has said so.
    private var serverCapabilities: UInt32?
    private var clientCapabilities: UInt32?
    private var username: String?
    private var database: String?
    /// The server asked for a local file; the reply comes after it.
    private var isUploading = false
    /// Compression starts after the server accepts the login.
    private var willCompress = false
    /// The compressed bytes of each side, from then on.
    private var compressed: (client: ByteQueue, server: ByteQueue)?
    /// Nothing more to read: Zstandard, or a loss among compressed bytes.
    private var isOpaque = false
    private var pending = ReplyQueue<PendingQuery>(capacity: 256)
    private var upgradedTLS: TLSConnectionAnalyzer?

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, keyLog: nil)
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
            return []
        case .gap(.serverToClient, let length):
            server.lose(length)
            isUploading = false
            return unanswered(at: now)
        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        pending.removeAll().map { q in
            makeTransaction(query: q, response: nil, errorText: nil, bytesIn: 0, at: now)
        }
    }

    private mutating func stopReading(at now: Duration) -> [Transaction] {
        isOpaque = true
        compressed = nil
        return unanswered(at: now)
    }

    /// What follows the login is compressed.
    private mutating func startCompression(at now: Duration) -> [Transaction] {
        willCompress = false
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

    private mutating func drainClient(at now: Duration) -> [Transaction] {
        let isConnecting = clientCapabilities == nil
        // A command that arrives before the answer to the login is compressed.
        while !(willCompress && client.buffer.unread.dropFirst(3).first == 0),
            let frame = client.next(
            header: { bytes in
                let header = Self.header(bytes)
                // A command starts a new sequence; only the login does not.
                guard header.type != 0 || header.bodyBytes > 0 else { return nil }
                return header
            },
            starts: { header, first in
                header.type == 0 ? (first ?? 0xFF) <= 0x20 : isConnecting && header.bodyBytes >= 32
            },
            wanted: { header in header.type == 0 || isConnecting ? .max : 0 })
        {
            if frame.type == 0 {
                guard frame.body.first == 0x03 else { continue }  // COM_QUERY
                clientCapabilities = clientCapabilities ?? 0
                pending.append(
                    PendingQuery(sql: statement(frame.body.dropFirst()), start: now, bytesOut: frame.bytes))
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
                let length = frame.body.count
                let header = Data([
                    UInt8(length & 0xFF), UInt8(length >> 8 & 0xFF), UInt8(length >> 16 & 0xFF),
                    frame.type,
                ])
                if let response = MySQLPacket.parse(header + frame.body)?.parseHandshakeResponse() {
                    username = response.username
                    database = response.database
                }
                let compression = Capability.connectWithCompression | Capability.zstdCompression
                if capabilities & (serverCapabilities ?? .max) & compression != 0 {
                    willCompress = true
                    return []
                }
            }
        }
        return []
    }

    /// The SQL of a COM_QUERY, past the attributes that MySQL 8 clients put
    /// before it.
    private func statement(_ body: Data) -> String {
        var rest = body
        // SQL never starts with a NUL, so that is an attribute count of zero.
        let mayHaveAttributes =
            (clientCapabilities ?? 0) & (serverCapabilities ?? .max) & Capability.queryAttributes != 0
            || body.first == 0
        if mayHaveAttributes, let start = Self.skipAttributes(body) { rest = body[start...] }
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

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while true {
            let isWaiting = !pending.isEmpty
            let isGreeting = serverVersion == nil
            guard
                let frame = server.next(
                    header: { Self.header($0) },
                    starts: { header, first in
                        header.type == 1 && isWaiting || header.type == 0 && first == 0x0A && isGreeting
                    },
                    wanted: { [willCompress] in
                        isWaiting || isGreeting && $0.type == 0 ? 4096 : willCompress ? 1 : 0
                    })
            else { return out }

            if isGreeting, frame.type == 0, frame.bytes == frame.body.count + 4 {
                let length = frame.body.count
                let packet = Data([UInt8(length & 0xFF), UInt8(length >> 8), 0, 0]) + frame.body
                if let greeting = MySQLPacket.parse(packet)?.parseInitialHandshake() {
                    serverVersion = greeting.serverVersion
                    serverCapabilities = greeting.capabilities
                    continue
                }
            }
            if willCompress, frame.type > 1, frame.body.first == 0 {
                return out + startCompression(at: now)
            }
            // A reply starts with sequence number 1. Later ones are rows, or
            // the outcome of an upload.
            guard isWaiting, frame.type == 1 || isUploading, let first = frame.body.first else {
                continue
            }
            if first == 0xFB, !isUploading {  // asks for a local file
                isUploading = true
                continue
            }
            isUploading = false
            guard let q = pending.removeFirst() else { continue }
            var response: String?
            var errorText: String?
            switch first {
            case 0x00: response = "OK"
            case 0xFF: errorText = Self.parseErrorMessage(frame.body)
            default: response = "RESULTSET"  // starts with the column count
            }
            out.append(
                makeTransaction(
                    query: q, response: response, errorText: errorText, bytesIn: frame.bytes, at: now))
        }
    }

    private func makeTransaction(
        query: PendingQuery, response: String?, errorText: String?, bytesIn: Int, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .dbQuery: Array(query.sql.utf8)
        ]
        if let username { buffers[.dbUser] = Array(username.utf8) }
        if let database { buffers[.dbName] = Array(database.utf8) }
        if let serverVersion { buffers[.dbServerVersion] = Array(serverVersion.utf8) }
        if let errorText { buffers[.dbError] = Array(errorText.utf8) }

        let status: Transaction.Status
        if errorText != nil {
            status = .error
        } else if response != nil {
            status = .ok
        } else {
            status = .unanswered
        }

        return Transaction(
            type: "mysql",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: query.start,
            latency: (response != nil || errorText != nil) ? (now >= query.start ? now - query.start : .zero) : nil,
            status: status,
            query: query.sql,
            response: errorText ?? response,
            bytesOut: query.bytesOut,
            bytesIn: bytesIn,
            buffers: buffers)
    }

    private static func parseErrorMessage(_ payload: Data) -> String {
        // ERR packet: 0xFF + error_code(2 LE) + ['#' + sql_state(5)] + error_message
        guard payload.count >= 3 else { return "ERR" }
        let b = payload.startIndex
        let code = UInt16(payload[b + 1]) | UInt16(payload[b + 2]) << 8
        var msgStart = 3
        if payload.count >= 9 && payload[b + 3] == UInt8(ascii: "#") {
            msgStart = 9
        }
        if msgStart < payload.count {
            let text = String(decoding: payload[(b + msgStart)..<payload.endIndex], as: UTF8.self)
            return "ERR(\(code)): \(text)"
        }
        return "ERR(\(code))"
    }
}

/// Per-connection Redis RESP2 / RESP3 analyzer (port 6379) with FIFO pipelined
/// command/reply correlation.
public struct RESPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [6379]

    private struct PendingCommand: Sendable {
        enum Kind: Sendable { case other, reset, subscription(String) }

        let kind: Kind
        let summary: String
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var commands = RESPReader(readsCommands: true, textLimit: 8192)
    private var replies = RESPReader(readsCommands: false, textLimit: 128)
    /// Bytes were lost or made no sense, so reading resumes only at a
    /// delivery that looks like the start of a value.
    private var clientLost = false
    private var serverLost = false
    private var pending = ReplyQueue<PendingCommand>(capacity: 512)
    /// The channels and patterns, and the shard channels, that the client
    /// listens to.
    private var subscriptions = 0
    private var shardSubscriptions = 0
    private var isMonitoring = false

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            if clientLost {
                guard let first = data.first, commands.canStart(with: first) else { return [] }
                clientLost = false
            }
            clientBuffer.append(data)
            while !clientBuffer.isEmpty {
                switch commands.next(in: &clientBuffer) {
                case .incomplete:
                    return []
                case .malformed:
                    loseClient()
                    return []
                case .value(let value):
                    // Redis does not answer an empty array.
                    guard !value.arguments.isEmpty || value.text != "[0 items]" else { continue }
                    pending.append(
                        PendingCommand(
                            kind: noteCommand(value.arguments), summary: Self.summary(of: value),
                            start: now, bytesOut: value.bytes))
                }
            }
            return []

        case .data(.serverToClient, let data):
            if serverLost {
                guard let first = data.first, replies.canStart(with: first) else { return [] }
                serverLost = false
            }
            serverBuffer.append(data)
            var out: [Transaction] = []
            while !serverBuffer.isEmpty {
                switch replies.next(in: &serverBuffer) {
                case .incomplete:
                    return out
                case .malformed:
                    return out + loseServer()
                case .value(let value):
                    if answersNoCommand(value) { continue }
                    let command = pending.removeFirst()
                    if case .reset? = command?.kind, !value.isError {
                        (subscriptions, shardSubscriptions, isMonitoring) = (0, 0, false)
                    }
                    out.append(makeTransaction(command, reply: value, at: now))
                }
            }
            return out

        case .gap(.clientToServer, _):
            loseClient()
            return []
        case .gap(.serverToClient, _):
            return loseServer()
        case .closed:
            return unanswered()
        }
    }

    /// Notes a command after which the server sends messages by itself.
    private mutating func noteCommand(_ arguments: [String]) -> PendingCommand.Kind {
        // Few commands do that, so look at the first letter before the name.
        guard let name = arguments.first, let first = name.utf8.first,
            "mprsu".utf8.contains(first | 0x20)
        else { return .other }
        switch name.lowercased() {
        case "reset":
            return .reset
        case "monitor":
            isMonitoring = true
        case let name where Self.confirmations.contains(name):
            replies.keepsElements = true
            // Until the server confirms with the real number.
            switch name {
            case "subscribe", "psubscribe": subscriptions = max(1, subscriptions)
            case "ssubscribe": shardSubscriptions = max(1, shardSubscriptions)
            default: break
            }
            return .subscription(name)
        default:
            break
        }
        return .other
    }

    private static let confirmations: Set<String> = [
        "subscribe", "psubscribe", "ssubscribe", "unsubscribe", "punsubscribe", "sunsubscribe",
    ]

    /// Whether the server sent `value` by itself: a published message, a report
    /// to `MONITOR`, or a push. The confirmation of a subscription answers the
    /// command, but each further channel gets one more.
    private mutating func answersNoCommand(_ value: RESPReader.Value) -> Bool {
        if isMonitoring, value.elements.isEmpty, Self.isMonitorReport(value.text) { return true }
        guard let kind = value.elements.first else { return value.isPush }
        if Self.confirmations.contains(kind), value.elements.count == 3,
            let count = Int(value.elements[2])
        {
            let expected: String? =
                if case .subscription(let name)? = pending.first?.kind { name } else { nil }
            guard value.isPush || expected != nil || subscriptions + shardSubscriptions > 0 else {
                return false  // an ordinary array
            }
            if kind.hasPrefix("s") && kind != "subscribe" {
                shardSubscriptions = count
            } else {
                subscriptions = count
            }
            return expected != kind
        }
        guard !value.isPush else { return true }
        return switch kind {
        case "message": subscriptions > 0 && value.elements.count == 3
        case "pmessage": subscriptions > 0 && value.elements.count == 4
        case "smessage": shardSubscriptions > 0 && value.elements.count == 3
        default: false
        }
    }

    /// Whether `text` looks like `1700000000.123456 [0 10.0.0.9:41000] "GET" "a"`.
    private static func isMonitorReport(_ text: String) -> Bool {
        let parts = text.split(separator: " ", maxSplits: 2)
        guard parts.count == 3, parts[1].hasPrefix("["), let time = Double(parts[0]) else {
            return false
        }
        return time > 0 && parts[0].contains(".")
    }

    private mutating func loseClient() {
        clientBuffer.removeAll()
        commands.reset()
        clientLost = true
    }

    private mutating func loseServer() -> [Transaction] {
        serverBuffer.removeAll()
        replies.reset()
        serverLost = true
        return unanswered()
    }

    private mutating func unanswered() -> [Transaction] {
        pending.removeAll().map { cmd in
            Transaction(
                type: "redis",
                transport: .tcp,
                client: id.client,
                server: id.server,
                start: cmd.start,
                latency: nil,
                status: .unanswered,
                query: cmd.summary,
                response: nil,
                bytesOut: cmd.bytesOut,
                bytesIn: 0,
                buffers: [.dbQuery: Array(cmd.summary.utf8)])
        }
    }

    private func makeTransaction(
        _ command: PendingCommand?, reply: RESPReader.Value, at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if let command { buffers[.dbQuery] = Array(command.summary.utf8) }
        if reply.isError { buffers[.dbError] = Array(reply.text.utf8) }
        let start = command?.start ?? now
        return Transaction(
            type: "redis",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: command != nil ? max(.zero, now - start) : nil,
            status: command == nil ? .unmatched : (reply.isError ? .error : .ok),
            query: command?.summary,
            response: reply.text,
            bytesOut: command?.bytesOut ?? 0,
            bytesIn: reply.bytes,
            buffers: buffers)
    }

    private static func summary(of value: RESPReader.Value) -> String {
        guard !value.arguments.isEmpty else { return value.text }
        let text = redacted(value.arguments).joined(separator: " ")
        return value.isTruncated && !text.hasSuffix("...") ? text + " ..." : text
    }

    /// The command with every password in it replaced by `***`.
    private static func redacted(_ arguments: [String]) -> [String] {
        // Few commands carry one, so look at the first letter before the name.
        switch arguments[0].utf8.first.map({ $0 | 0x20 }) {
        case UInt8(ascii: "a"), UInt8(ascii: "h"), UInt8(ascii: "c"), UInt8(ascii: "m"): break
        default: return arguments
        }
        var arguments = arguments
        func hide(_ index: Int) {
            if arguments.indices.contains(index) { arguments[index] = "***" }
        }
        switch arguments[0].uppercased() {
        case "AUTH":
            // AUTH password, or AUTH user password.
            if arguments.count > 3 { arguments.removeSubrange(3...) }
            hide(arguments.count > 2 ? 2 : 1)
        case "HELLO":
            for index in arguments.indices where arguments[index].uppercased() == "AUTH" {
                hide(index + 2)
            }
        case "CONFIG" where arguments.count > 2 && arguments[1].uppercased() == "SET":
            for index in stride(from: 2, to: arguments.count, by: 2) {
                let name = arguments[index].lowercased()
                if name.contains("pass") || name.contains("auth") { hide(index + 1) }
            }
        case "ACL" where arguments.count > 2 && arguments[1].uppercased() == "SETUSER":
            // Rules that add or remove a password or its hash.
            for index in arguments.indices.dropFirst(3) {
                if let kind = arguments[index].first, "><#!".contains(kind) {
                    arguments[index] = "\(kind)***"
                }
            }
        case "MIGRATE":
            for index in arguments.indices.dropFirst(6) {
                switch arguments[index].uppercased() {
                case "AUTH": hide(index + 1)
                case "AUTH2": hide(index + 2)
                case "KEYS": return arguments
                default: break
                }
            }
        default: break
        }
        return arguments
    }
}
