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
        /// Whether this came from an extended-protocol Parse, which completes
        /// with ParseComplete rather than CommandComplete.
        let isParse: Bool
        let sql: String
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var awaitingSSLReply = false
    private var startupDone = false
    private var dbUser: String?
    private var dbName: String?
    private var pending: [PendingQuery] = []
    private var upgradedTLS: TLSConnectionAnalyzer?
    private let maxBufferBytes = 1_048_576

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
            let out = pending.map { q in
                makeTransaction(query: q, response: nil, errorText: nil, bytesIn: 0, at: now)
            }
            pending.removeAll()
            return out
        }
    }

    private mutating func drainClient(at now: Duration) {
        while !clientBuffer.isEmpty {
            if !startupDone {
                if awaitingSSLReply { break }
                guard let msg = PostgreSQLFramer.parseStartup(clientBuffer.unread) else { break }
                clientBuffer.removeFirst(msg.bytesConsumed)
                switch msg {
                case .sslRequest:
                    awaitingSSLReply = true
                    return
                case let .startup(_, _, params, _):
                    dbUser = params["user"]
                    dbName = params["database"] ?? dbUser
                    startupDone = true
                default:
                    startupDone = true
                }
                continue
            }

            guard let msg = PostgreSQLFramer.parseMessage(clientBuffer.unread) else { break }
            clientBuffer.removeFirst(msg.bytesConsumed)
            switch msg {
            case let .query(sql, consumed):
                if pending.count < 256 {
                    pending.append(
                        PendingQuery(isParse: false, sql: sql, start: now, bytesOut: consumed))
                }
            case let .parse(_, sql, consumed):
                if !sql.isEmpty && pending.count < 256 {
                    pending.append(
                        PendingQuery(isParse: true, sql: sql, start: now, bytesOut: consumed))
                }
            default:
                break
            }
        }
    }

    private mutating func drainServer(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !serverBuffer.isEmpty {
            if awaitingSSLReply {
                let replyByte = serverBuffer.unread.first
                serverBuffer.removeFirst(1)
                awaitingSSLReply = false
                if replyByte == UInt8(ascii: "S") {
                    upgradedTLS = .takingOver(
                        id, keyLog: keyLog, client: &clientBuffer, server: &serverBuffer,
                        at: now, into: &out)
                    return out
                }
                // 'N': server declined SSL; client proceeds with cleartext StartupMessage.
                drainClient(at: now)
                continue
            }

            guard let msg = PostgreSQLFramer.parseMessage(serverBuffer.unread) else { break }
            serverBuffer.removeFirst(msg.bytesConsumed)

            switch msg {
            case let .errorResponse(fields, consumed):
                let severity = fields["S"] ?? "ERROR"
                let message = fields["M"] ?? fields["C"] ?? "error"
                let text = "\(severity): \(message)"
                if !pending.isEmpty {
                    let q = pending.removeFirst()
                    out.append(makeTransaction(query: q, response: nil, errorText: text, bytesIn: consumed, at: now))
                }
            case let .other(type, payload, consumed):
                // 'C' = CommandComplete (NUL-terminated tag e.g. "SELECT 1"), 'I' = EmptyQueryResponse,
                // '1' = ParseComplete.
                if type == UInt8(ascii: "C") || type == UInt8(ascii: "I") || type == UInt8(ascii: "1") {
                    // The server answers in order. A completion of the other
                    // kind belongs to a message we do not track (Execute).
                    guard let first = pending.first,
                        first.isParse == (type == UInt8(ascii: "1"))
                    else { continue }
                    let q = pending.removeFirst()
                    let tagBytes = payload.last == 0 ? payload.dropLast() : payload
                    let tag =
                        type == UInt8(ascii: "1")
                        ? "ParseComplete"
                        : (tagBytes.isEmpty ? "OK" : String(decoding: tagBytes, as: UTF8.self))
                    out.append(makeTransaction(query: q, response: tag, errorText: nil, bytesIn: consumed, at: now))
                }
            default:
                break
            }
        }
        return out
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

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var serverVersion: String?
    private var username: String?
    private var database: String?
    private var handshakeComplete = false
    private var pending: [PendingQuery] = []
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
            while let pkt = MySQLPacket.parse(clientBuffer.unread) {
                clientBuffer.removeFirst(pkt.bytesConsumed)
                if !handshakeComplete, let resp = pkt.parseHandshakeResponse() {
                    username = resp.username
                    database = resp.database
                    handshakeComplete = true
                } else if let sql = pkt.comQuerySQL {
                    handshakeComplete = true
                    if pending.count < 256 {
                        pending.append(PendingQuery(sql: sql, start: now, bytesOut: pkt.bytesConsumed))
                    }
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
            while let pkt = MySQLPacket.parse(serverBuffer.unread) {
                serverBuffer.removeFirst(pkt.bytesConsumed)
                if serverVersion == nil, let greeting = pkt.parseInitialHandshake() {
                    serverVersion = greeting.serverVersion
                    continue
                }
                guard let first = pkt.payload.first else { continue }
                guard !pending.isEmpty else { continue }
                if first == 0x00 {  // OK packet
                    let q = pending.removeFirst()
                    out.append(makeTransaction(query: q, response: "OK", errorText: nil, bytesIn: pkt.bytesConsumed, at: now))
                } else if first == 0xFF {  // ERR packet
                    let q = pending.removeFirst()
                    let errMsg = Self.parseErrorMessage(pkt.payload)
                    out.append(makeTransaction(query: q, response: nil, errorText: errMsg, bytesIn: pkt.bytesConsumed, at: now))
                } else if pkt.sequenceID == 1 {
                    // First packet of a column-count resultset reply to COM_QUERY.
                    let q = pending.removeFirst()
                    out.append(makeTransaction(query: q, response: "RESULTSET", errorText: nil, bytesIn: pkt.bytesConsumed, at: now))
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
            let out = pending.map { q in
                makeTransaction(query: q, response: nil, errorText: nil, bytesIn: 0, at: now)
            }
            pending.removeAll()
            return out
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
        let summary: String
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var pending: [PendingCommand] = []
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
            while !clientBuffer.isEmpty {
                switch RESPFramer.parse(clientBuffer.unread) {
                case .incomplete:
                    return []
                case .malformed:
                    clientBuffer.removeAll()
                    return []
                case let .value(val, consumed):
                    clientBuffer.removeFirst(consumed)
                    let text: String
                    if let args = val.commandArguments, !args.isEmpty {
                        // Redact AUTH password argument to avoid leaking credentials in query logs.
                        if args[0].uppercased() == "AUTH" && args.count >= 2 {
                            text = args.count == 2 ? "AUTH ***" : "AUTH \(args[1]) ***"
                        } else {
                            text = args.joined(separator: " ")
                        }
                    } else {
                        text = Self.summarize(val)
                    }
                    if pending.count < 512 {
                        pending.append(PendingCommand(summary: text, start: now, bytesOut: consumed))
                    }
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
                switch RESPFramer.parse(serverBuffer.unread) {
                case .incomplete:
                    return out
                case .malformed:
                    serverBuffer.removeAll()
                    return out
                case let .value(val, consumed):
                    serverBuffer.removeFirst(consumed)
                    let respText = Self.summarize(val)
                    let isError: Bool
                    if case .error = val { isError = true } else { isError = false }
                    let cmd = pending.isEmpty ? nil : pending.removeFirst()
                    var buffers: [TransactionField: [UInt8]] = [:]
                    if let q = cmd?.summary { buffers[.dbQuery] = Array(q.utf8) }
                    if isError { buffers[.dbError] = Array(respText.utf8) }
                    let start = cmd?.start ?? now
                    out.append(
                        Transaction(
                            type: "redis",
                            transport: .tcp,
                            client: id.client,
                            server: id.server,
                            start: start,
                            latency: cmd != nil ? (now >= start ? now - start : .zero) : nil,
                            status: cmd == nil ? .unmatched : (isError ? .error : .ok),
                            query: cmd?.summary,
                            response: respText,
                            bytesOut: cmd?.bytesOut ?? 0,
                            bytesIn: consumed,
                            buffers: buffers))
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
            let out = pending.map { cmd in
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
            pending.removeAll()
            return out
        }
    }

    private static func summarize(_ val: RESPValue) -> String {
        switch val {
        case let .simpleString(s): return s
        case let .error(e): return e
        case let .integer(n): return "\(n)"
        case let .bulkString(d):
            let s = String(decoding: d.prefix(128), as: UTF8.self)
            return d.count > 128 ? "\(s)..." : s
        case .null: return "(nil)"
        case let .boolean(b): return b ? "true" : "false"
        case let .double(d): return "\(d)"
        case let .array(items): return "[\(items.count) items]"
        }
    }
}
