import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Connections of telephones, log senders, controllers and routers:
// SIP, syslog, Modbus, BGP and TACACS+ over TCP.
// ─────────────────────────────────────────────────────────────────────

extension TCPConnectionID {
    fileprivate func place(from side: StreamDirection, bytes: Int) -> MessagePlace {
        let isClient = side == .clientToServer
        return MessagePlace(
            transport: .tcp, source: isClient ? client : server, destination: isClient ? server : client,
            bytes: bytes)
    }
}

/// The unread bytes of both directions.
private struct StreamPair: Sendable {
    private var client = ByteQueue()
    private var server = ByteQueue()

    subscript(side: StreamDirection) -> ByteQueue {
        get { side == .clientToServer ? client : server }
        _modify {
            if side == .clientToServer { yield &client } else { yield &server }
        }
    }
}

// MARK: - SIP (TCP/5060)

/// Reports the requests of a SIP connection with their final answers.
/// Both sides can ask. The requester is the client of the transaction.
public struct SIPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [5060]

    private let id: TCPConnectionID
    private var streams = StreamPair()
    private var matcher = TransactionMatcher(maxPending: 256)

    public init(connection: TCPConnectionID) { id = connection }

    private static let methods = [
        "INVITE", "ACK", "BYE", "CANCEL", "OPTIONS", "REGISTER", "PRACK", "SUBSCRIBE", "NOTIFY", "PUBLISH", "INFO",
        "REFER", "MESSAGE", "UPDATE",
    ]

    public static func matchesContent(_ data: Data) -> Bool {
        let start = String(decoding: data.prefix(24), as: UTF8.self)
        guard let space = start.firstIndex(of: " "), methods.contains(String(start[..<space])) else { return false }
        let target = start[space...].dropFirst()
        return ["sip:", "sips:", "tel:"].contains { target.hasPrefix($0) }
    }

    /// HTTP also has the method OPTIONS.
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            streams[side].append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            streams[side].removeAll()
            return []
        case .closed: return matcher.flush()
        }
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out = matcher.expire(at: now)
        while !streams[side].isEmpty {
            switch SIPFramer.parse(streams[side].unread, maxBodyLength: 1 << 20) {
            case .incomplete: return out
            case .malformed:
                // The next delivery can start with a message again.
                streams[side].removeAll()
            case .keepAlive(let count): streams[side].removeFirst(count)
            case .message(let sip, let count):
                streams[side].removeFirst(count)
                if let message = ProtocolMessage(sip) {
                    out += matcher.observe(message, id.place(from: side, bytes: count), at: now)
                }
            }
        }
        return out
    }
}

// MARK: - Syslog (TCP/514, TCP/601)

/// Reports each message of a syslog connection (RFC 6587).
public struct SyslogConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [514, 601]
    private static let maximumLength = 65_536

    private let id: TCPConnectionID
    private var buffer = ByteQueue()
    private var hasLost = false

    public init(connection: TCPConnectionID) { id = connection }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            // After a loss, the rest of the cut message can come first.
            if hasLost, let first = data.first, first == 0x3C || (0x31...0x39).contains(first) {
                buffer.removeAll()
                hasLost = false
            }
            buffer.append(data)
            return drain(at: now)
        case .gap(.clientToServer, _):
            buffer.removeAll()
            hasLost = true
            return []
        case .closed:
            // The end of the connection also ends the last line.
            guard buffer.unread.first == 0x3C else { return [] }
            buffer.append(Data([0x0A]))
            return drain(at: now)
        default: return []
        }
    }

    private mutating func drain(at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !buffer.isEmpty {
            switch SyslogTCPFramer.parse(buffer.unread, maxLength: Self.maximumLength) {
            case .incomplete: return out
            case .malformed: buffer.removeAll()
            case .message(let syslog, _, let count):
                buffer.removeFirst(count)
                guard let message = ProtocolMessage(syslog) else { continue }
                let place = id.place(from: .clientToServer, bytes: count)
                out.append(
                    Transaction(
                        type: message.type, transport: .tcp, client: place.source, server: place.destination,
                        start: now, latency: nil, status: .ok, query: message.text, response: nil,
                        bytesOut: count, bytesIn: 0, buffers: message.fields, details: message.details,
                        facts: [message.facts]))
            }
        }
        return out
    }
}

// MARK: - Modbus (TCP/502)

/// Reports the requests of a Modbus connection with their answers.
public struct ModbusConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [502]
    private static let headerBytes = 6

    private let id: TCPConnectionID
    private var streams = StreamPair()
    private var matcher = TransactionMatcher(maxPending: 256)

    public init(connection: TCPConnectionID) { id = connection }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            streams[side].append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            streams[side].removeAll()
            return []
        case .closed: return matcher.flush()
        }
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while streams[side].count >= Self.headerBytes {
            let bytes = streams[side].unread
            let head = [UInt8](bytes.prefix(Self.headerBytes))
            let length = Int(head[4]) << 8 | Int(head[5])
            guard head[2] == 0, head[3] == 0, (2...254).contains(length) else {
                // Messages start with a packet, so try the next one.
                streams[side].removeAll()
                break
            }
            guard bytes.count >= Self.headerBytes + length else { break }
            if let modbus = ModbusTCPMessage.parse(bytes) {
                let message = Self.message(modbus, isRequest: side == .clientToServer)
                let place = id.place(from: side, bytes: Self.headerBytes + length)
                out += matcher.observe(message, place, at: now)
            }
            streams[side].removeFirst(Self.headerBytes + length)
        }
        return out
    }

    private static func message(_ modbus: ModbusTCPMessage, isRequest: Bool) -> ProtocolMessage {
        var message = ProtocolMessage(
            type: "modbus", role: isRequest ? .request : .reply, id: String(modbus.transactionID))
        let function = modbus.functionName ?? "FUNCTION_\(modbus.function)"
        message.set(.modbusFunction, function)
        message.set(.modbusUnit, String(modbus.unitID))
        let body = modbus.body(isRequest: isRequest)
        message.details = ProtocolDetails(modbus, body)
        message.facts.add("transaction", number: modbus.transactionID)
        message.facts.add("unit", number: modbus.unitID)
        message.facts.add("function", number: modbus.functionCode)
        // What a monitor needs to follow the values of holding registers.
        if modbus.functionCode == 3 {
            if case .range(let start, _)? = body { message.facts.add("register", number: start) }
            if case .registers(let values)? = body { message.facts.add("values", values.map(String.init).joined(separator: ",")) }
        }
        if isRequest {
            message.text = "\(function) unit \(modbus.unitID)"
        } else if case .exception(let exception)? = body {
            message.text = exception.description
            message.facts.add("exception", number: exception.rawValue)
            message.isError = true
        } else {
            message.text = "OK"
        }
        return message
    }
}

// MARK: - BGP (TCP/179)

/// Reports the OPEN messages of a BGP session as a pair, each UPDATE and
/// ROUTE-REFRESH, and the NOTIFICATION that ends it.
///
/// A NOTIFICATION about a wrong message is the answer to that message. An
/// UPDATE is therefore reported when the next message arrives.
public struct BGPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [179]
    private static let headerBytes = 19

    private struct Message: Sendable {
        let side: StreamDirection
        let text: String
        let start: Duration
        let bytes: Int
        var fields: [TransactionField: [UInt8]] = [:]
        var details = ProtocolDetails()
    }

    private let id: TCPConnectionID
    private var streams = StreamPair()
    /// Directions whose framing is lost for good.
    private var lost: Set<StreamDirection> = []
    private var opens: [StreamDirection: BGPOpen] = [:]
    /// An OPEN that the peer has not answered.
    private var pendingOpen: Message?
    /// The message before this one, if a NOTIFICATION can be about it.
    private var latest: Message?

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool {
        data.count >= 16 && data.prefix(16).allSatisfy { $0 == 0xFF }
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            guard !lost.contains(side) else {
                // Messages often start with a packet.
                guard Self.matchesContent(data) else { return [] }
                lost.remove(side)
                streams[side].append(data)
                return drain(side, at: now)
            }
            streams[side].append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            streams[side].removeAll()
            lost.insert(side)
            return []
        case .closed: return takeLatest() + takeOpen()
        }
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while streams[side].count >= Self.headerBytes {
            let bytes = streams[side].unread
            let head = [UInt8](bytes.prefix(Self.headerBytes))
            let length = Int(head[16]) << 8 | Int(head[17])
            guard Self.matchesContent(bytes), length >= Self.headerBytes else {
                streams[side].removeAll()
                lost.insert(side)
                break
            }
            guard bytes.count >= length else { break }
            let message = BGPMessage.parse(bytes)
            streams[side].removeFirst(length)
            if let message { out += read(message, side, at: now) }
        }
        return out
    }

    private mutating func read(_ message: BGPMessage, _ side: StreamDirection, at now: Duration) -> [Transaction] {
        let size = Int(message.length)
        func item(_ text: String) -> Message { Message(side: side, text: text, start: now, bytes: size) }
        switch message.type {
        case .keepalive: return takeLatest()
        case .open:
            var out = takeLatest()
            guard let open = message.open else { return out }
            let text = "OPEN AS\(open.autonomousSystem) \(open.identifier)"
            opens[side] = open
            let number = Array(String(open.autonomousSystem).utf8)
            let details = ProtocolDetails(open)
            if var first = pendingOpen, first.side != side {
                pendingOpen = nil
                first.details.add(details)
                out.append(transaction(first, response: text, .ok, bytesIn: size, [.bgpPeerAS: number], at: now))
            } else {
                out += takeOpen()
                pendingOpen = item(text)
                pendingOpen?.fields = [.bgpAS: number]
                pendingOpen?.details = details
            }
            return out
        case .update:
            let out = takeLatest()
            let (text, details) = describe(message, side)
            latest = item(text)
            latest?.details = details
            return out
        case .routeRefresh:
            let out = takeLatest()
            var text = "ROUTE-REFRESH"
            if let refresh = message.routeRefresh {
                text += " \(ProtocolDetails.name(refresh.family))"
                if refresh.kind == .begin { text += " begin" } else if refresh.kind == .end { text += " end" }
            }
            latest = item(text)
            return out
        case .notification:
            guard let notification = message.notification else { return takeLatest() }
            let text = "NOTIFICATION \(notification.name)"
            let code = "\(notification.code).\(notification.subcode)"
            var fields: [TransactionField: [UInt8]] = [:]
            if let reason = notification.shutdownReason { fields[.bgpReason] = Array(reason.utf8) }
            var subject: Message?
            switch notification.code {
            case 2:
                if let open = pendingOpen, open.side != side { (subject, pendingOpen) = (open, nil) }
            case 3, 7:
                let word = notification.code == 3 ? "UPDATE" : "ROUTE-REFRESH"
                // What a wrong message says is not reliable, so only its name is given.
                let isRefresh = latest?.text.hasPrefix("ROUTE-REFRESH") == true
                if let wrong = latest, wrong.side != side, isRefresh == (notification.code == 7) {
                    subject = Message(side: wrong.side, text: word, start: wrong.start, bytes: wrong.bytes)
                    latest = nil
                }
            default: break
            }
            let out = takeLatest() + takeOpen()
            let isAnswer = subject != nil
            var message = subject ?? item(text)
            message.details.add("error", code)
            return out + [
                transaction(
                    message, response: isAnswer ? text : nil, .error, bytesIn: isAnswer ? size : 0, fields, at: now)
            ]
        }
    }

    /// The routes that an UPDATE brings and takes away.
    private func describe(_ message: BGPMessage, _ side: StreamDirection) -> (String, ProtocolDetails) {
        var options = BGPSessionOptions()
        if let own = opens[side], let other = opens[side == .clientToServer ? .serverToClient : .clientToServer] {
            options = BGPSessionOptions(sender: own, receiver: other)
        }
        guard let update = message.update(options: options) else { return ("UPDATE", ProtocolDetails()) }
        let details = ProtocolDetails(update)
        if let family = update.endOfRIB { return ("End-of-RIB \(ProtocolDetails.name(family))", details) }
        var (added, removed) = (update.announced.count, update.withdrawn.count)
        for attribute in update.attributes {
            switch attribute.value {
            case .reachable(_, _, let routes): added += routes.count
            case .unreachable(_, let routes): removed += routes.count
            default: break
            }
        }
        return ("UPDATE +\(added) -\(removed)", details)
    }

    private mutating func takeLatest() -> [Transaction] {
        defer { latest = nil }
        return latest.map { [transaction($0, response: nil, .ok, bytesIn: 0, [:], at: $0.start)] } ?? []
    }

    private mutating func takeOpen() -> [Transaction] {
        defer { pendingOpen = nil }
        return pendingOpen.map { [transaction($0, response: nil, .unanswered, bytesIn: 0, [:], at: $0.start)] } ?? []
    }

    private func transaction(
        _ message: Message, response: String?, _ status: Transaction.Status, bytesIn: Int,
        _ fields: [TransactionField: [UInt8]], at now: Duration
    ) -> Transaction {
        let place = id.place(from: message.side, bytes: message.bytes)
        return Transaction(
            type: "bgp", transport: .tcp, client: place.source, server: place.destination, start: message.start,
            latency: response == nil ? nil : max(.zero, now - message.start), status: status, query: message.text,
            response: response, bytesOut: message.bytes, bytesIn: bytesIn,
            buffers: message.fields.merging(fields) { $1 }, details: message.details)
    }
}

// MARK: - TACACS+ (TCP/49)

/// Reports the logins, permissions and accounts of a TACACS+ connection
/// (RFC 8907).
///
/// The two sides hide the contents with a shared secret. Without it, a
/// transaction only tells what kind of question was asked, and its response
/// is `hidden`. Passwords are never reported.
public struct TACACSConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [49]

    fileprivate struct Session: Sendable {
        let kind: TACACSPlusPacket.PacketType
        let start: Duration
        var bytesOut = 0
        var bytesIn = 0
        /// The request could be read.
        var isReadable = false
        /// `start`, `stop` or `watchdog`.
        var account = ""
        var user = ""
        var fields: [TransactionField: [UInt8]] = [:]
        /// The server asked for the name of the user.
        var asksForUser = false
        var details = ProtocolDetails()
        var lastReply: Duration?
    }

    private let id: TCPConnectionID
    private let secret: Data?
    private var streams = StreamPair()
    private var sessions = LRUMap<UInt32, Session>()

    public init(connection: TCPConnectionID) { self.init(connection: connection, secret: nil) }

    public init(connection: TCPConnectionID, secret: Data?) {
        id = connection
        self.secret = secret
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            streams[side].append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            streams[side].removeAll()
            return []
        case .closed: return finishAll()
        }
    }

    private mutating func finishAll() -> [Transaction] {
        defer { sessions.removeAll() }
        return sessions.values.sorted { $0.start < $1.start }.map(unfinished)
    }

    /// Nobody can see which hidden answer was the last, so the end of the
    /// session tells.
    private func unfinished(_ session: Session) -> Transaction {
        guard !session.isReadable, let end = session.lastReply else {
            return transaction(session, response: nil, .unanswered, at: nil)
        }
        return transaction(session, response: "hidden", .ok, at: end)
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !streams[side].isEmpty {
            switch TACACSPlusPacket.parse(streams[side].unread) {
            case .incomplete: return out
            case .malformed: streams[side].removeAll()
            case .packet(let packet, let count):
                streams[side].removeFirst(count)
                out += read(packet, side, bytes: count, at: now)
            }
        }
        return out
    }

    private mutating func read(
        _ packet: TACACSPlusPacket, _ side: StreamDirection, bytes: Int, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        let message = packet.message(secret: secret)
        guard side == .serverToClient else {
            if packet.sequenceNumber == 1 {
                if let earlier = sessions.remove(packet.sessionID) { out.append(unfinished(earlier)) }
                if sessions.count >= 64, let oldest = sessions.popLRU() { out.append(unfinished(oldest.value)) }
                var session = Session(kind: packet.type, start: now)
                session.bytesOut = bytes
                session.note(message)
                sessions.upsert(packet.sessionID, value: session)
            } else if var session = sessions.remove(packet.sessionID) {
                session.bytesOut += bytes
                session.note(message)
                if case .authenticationContinue(let more)? = message, more.isAbort {
                    out.append(transaction(session, response: nil, .unanswered, at: nil))
                } else {
                    sessions.upsert(packet.sessionID, value: session)
                }
            }
            return out
        }
        guard var session = sessions.remove(packet.sessionID) else { return out }
        session.bytesIn += bytes
        session.lastReply = now
        guard session.isReadable, let message else {
            if packet.type == .authentication {
                sessions.upsert(packet.sessionID, value: session)
                return out
            }
            return [transaction(session, response: "hidden", .ok, at: now)]
        }
        let (name, isGood, isLast, text) = Self.outcome(of: message)
        session.details.add("status", name)
        if !text.isEmpty { session.fields[.tacacsMessage] = Array(text.utf8) }
        if isLast {
            out.append(transaction(session, response: name, isGood ? .ok : .error, at: now))
        } else {
            session.asksForUser = name == "getuser"
            sessions.upsert(packet.sessionID, value: session)
        }
        return out
    }

    private static func outcome(
        of message: TACACSPlusMessage
    ) -> (name: String, isGood: Bool, isLast: Bool, text: String) {
        switch message {
        case .authenticationReply(let reply):
            let name: String
            switch reply.status {
            case .pass: name = "pass"
            case .fail: name = "fail"
            case .getData: name = "getdata"
            case .getUser: name = "getuser"
            case .getPassword: name = "getpass"
            case .restart: name = "restart"
            case .error: name = "error"
            case .follow: name = "follow"
            case nil: name = "status \(reply.statusCode)"
            }
            let asks = [.getData, .getUser, .getPassword].contains(reply.status)
            return (name, reply.status == .pass, !asks, asks ? "" : reply.serverMessage)
        case .authorizationReply(let reply):
            let name: String
            switch reply.status {
            case .passAdd: name = "pass-add"
            case .passReplace: name = "pass-replace"
            case .fail: name = "fail"
            case .error: name = "error"
            case .follow: name = "follow"
            case nil: name = "status \(reply.statusCode)"
            }
            return (name, [.passAdd, .passReplace].contains(reply.status), true, reply.serverMessage)
        case .accountingReply(let reply):
            let name: String
            switch reply.status {
            case .success: name = "success"
            case .error: name = "error"
            case .follow: name = "follow"
            case nil: name = "status \(reply.statusCode)"
            }
            return (name, reply.status == .success, true, reply.serverMessage)
        default: return ("", false, false, "")
        }
    }

    private func transaction(
        _ session: Session, response: String?, _ status: Transaction.Status, at end: Duration?
    ) -> Transaction {
        var words: [String]
        switch session.kind {
        case .authentication: words = ["authentication", session.user]
        case .authorization: words = ["authorization", session.user]
        case .accounting: words = ["accounting", session.account, session.user]
        }
        var fields = session.fields
        if !session.user.isEmpty { fields[.tacacsUser] = Array(session.user.utf8) }
        if session.kind == .authorization, let command = fields[.tacacsCommand] {
            words.append(String(decoding: command.prefix { $0 != 0x20 }, as: UTF8.self))
        }
        return Transaction(
            type: "tacacs", transport: .tcp, client: id.client, server: id.server, start: session.start,
            latency: end.map { max(.zero, $0 - session.start) }, status: status,
            query: words.filter { !$0.isEmpty }.joined(separator: " "), response: response,
            bytesOut: session.bytesOut, bytesIn: session.bytesIn, buffers: fields, details: session.details)
    }
}

extension TACACSConnectionAnalyzer.Session {
    /// A command can set a password, so nothing after such a word is kept.
    private mutating func note(command: String?) {
        guard let command, !command.isEmpty else { return }
        let words = command.split(separator: " ")
        let secrets = ["password", "secret", "key", "key-string", "community", "passphrase"]
        var kept = words
        if let index = words.firstIndex(where: { secrets.contains($0.lowercased()) }), index + 1 < words.count {
            kept = words[...index] + ["***"]
        }
        fields[.tacacsCommand] = Array(kept.joined(separator: " ").utf8)
    }

    private static func method(_ start: TACACSPlusMessage.AuthenticationStart) -> String? {
        if start.action == .changePassword { return "change-password" }
        if start.origin.isEnable { return "enable" }
        switch start.origin.authenticationType {
        case .ascii: return "ascii"
        case .pap: return "pap"
        case .chap: return "chap"
        case .msCHAP: return "mschap"
        case .msCHAPv2: return "mschapv2"
        default: return nil
        }
    }

    /// Notes what a message of the client tells.
    fileprivate mutating func note(_ message: TACACSPlusMessage?) {
        var origin: TACACSPlusOrigin?
        switch message {
        case .authenticationStart(let start):
            origin = start.origin
            details.add("method", Self.method(start))
        case .authenticationContinue(let more):
            if asksForUser, !more.isAbort { user = more.userMessage }
            asksForUser = false
        case .authorizationRequest(let request):
            origin = request.origin
            note(command: request.command)
            details.add("method", request.command == nil ? "shell" : "command")
        case .accountingRequest(let request):
            origin = request.origin
            account = request.isStop ? "stop" : request.isStart ? "start" : request.isWatchdog ? "watchdog" : ""
            note(command: request.command)
        default: return
        }
        isReadable = true
        guard let origin else { return }
        user = origin.user
        if !origin.port.isEmpty { fields[.tacacsPort] = Array(origin.port.utf8) }
        if !origin.remoteAddress.isEmpty { fields[.tacacsRemoteAddress] = Array(origin.remoteAddress.utf8) }
    }
}

extension AnalyzerRegistry {
    /// Registers ``TACACSConnectionAnalyzer`` with the secret that the
    /// devices share with their server.
    public mutating func registerTACACS(secret: Data?, ports: [UInt16]? = nil) {
        register(ports: ports ?? TACACSConnectionAnalyzer.defaultPorts) {
            TACACSConnectionAnalyzer(connection: $0, secret: secret)
        }
    }
}
