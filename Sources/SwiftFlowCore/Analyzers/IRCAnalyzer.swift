import Foundation
import SwiftPacketCore

/// Per-connection IRC analyzer with `STARTTLS` handoff to TLS.
///
/// IRC has no numbers that tell which command an answer is for. A command waits
/// for the codes that can end it, and a message to others is reported without
/// one. What others say in a channel is reported with the detail `from`, and
/// its text is not. Passwords and the keys of channels are replaced by `***`.
public struct IRCConnectionAnalyzer: UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [6666, 6667, 6668, 6669]
    static let service = "irc"

    private struct Request: Sendable {
        let verb: String
        /// The channel or the name that answers repeat.
        var target: String?
        var exchange: OpenExchange
    }

    private static let maxLineBytes = 8192 + 512
    private static let maxPending = 64

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    var upgradedTLS: TLSConnectionAnalyzer?
    private var buffers = BothSides(ByteQueue())
    /// The line that arrives is too long, or its start was lost.
    private var skipsLine = BothSides(false)
    private var pending: [Request] = []
    private var nickname: String?
    /// What the client last asked for, which it may not have.
    private var askedNickname: String?
    private var user: String?

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }
    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) { (id, self.keyLog) = (connection, keyLog) }

    /// The first lines of a client have `NICK` and `USER`. A server can only be
    /// told from others by its welcome.
    public static func matchesContent(_ data: Data) -> Bool {
        guard data.contains(0x0A) else { return false }
        var found: Set<String> = []
        for line in data.split(separator: 0x0A).prefix(8) {
            let line = line.last == 0x0D ? line.dropLast() : line
            guard let message = IRCMessage.parse(String(decoding: line, as: UTF8.self)) else { break }
            if message.source != nil { return message.number == 1 && message.parameters.count > 1 }
            switch message.command {
            case "NICK" where message.parameters.count == 1: found.insert("NICK")
            case "USER" where message.parameters.count >= 4: found.insert("USER")
            case "CAP" where message.parameters.first == "LS": return true
            case "PASS": break
            default: return false
            }
        }
        return found.count == 2
    }

    mutating func read(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            buffers[side].append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            buffers[side].removeAll()
            skipsLine[side] = true
            return side == .serverToClient ? takeAll() : []
        case .closed: return takeAll()
        }
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        // What follows STARTTLS is for the TLS analyzer once the server agrees.
        while true {
            if side == .clientToServer, pending.last?.verb == "STARTTLS" { break }
            guard let line = buffers[side].takeLine() else {
                if buffers[side].count > Self.maxLineBytes {
                    buffers[side].removeAll()
                    skipsLine[side] = true
                }
                break
            }
            if skipsLine[side] {
                skipsLine[side] = false
                continue
            }
            let text = line.dropLast(line.dropLast().last == 0x0D ? 2 : 1)
            guard let message = IRCMessage.parse(String(decoding: text, as: UTF8.self)) else { continue }
            if side == .clientToServer {
                out += readCommand(message, line.count, at: now)
            } else {
                let isSwitch = message.number == 670 && pending.contains { $0.verb == "STARTTLS" }
                out += readAnswer(message, line.count, at: now)
                if isSwitch, upgradedTLS == nil {
                    var (client, server) = (buffers[.clientToServer], buffers[.serverToClient])
                    buffers = BothSides(ByteQueue())
                    upgradedTLS = .takingOver(id, keyLog: keyLog, client: &client, server: &server, at: now, into: &out)
                    break
                }
            }
        }
        return out
    }

    private mutating func takeAll() -> [Transaction] {
        defer { pending = [] }
        return pending.map { request in
            var end = transaction(request.exchange, .unanswered)
            end.isMinor = request.verb == "QUIT"
            return end
        }
    }

    private func transaction(
        _ exchange: OpenExchange, _ status: Transaction.Status, _ answer: String? = nil, _ bytes: Int = 0,
        at now: Duration? = nil
    ) -> Transaction {
        exchange.transaction("irc", id, status, answer: answer, bytes: bytes, at: now)
    }

    // MARK: Commands

    /// The codes that end a command well. An error with its name or its target
    /// ends it too.
    private static let ends: [String: Set<Int>] = [
        "PASS": [1], "NICK": [1], "USER": [1], "AUTHENTICATE": [900, 903, 907], "STARTTLS": [670], "OPER": [381],
        "JOIN": [366], "TOPIC": [331, 332], "NAMES": [366], "LIST": [323], "MODE": [221, 324, 368, 349, 347],
        "INVITE": [341], "WHO": [315], "WHOIS": [318], "WHOWAS": [369], "MOTD": [376, 422], "LUSERS": [255, 266],
        "VERSION": [351], "STATS": [219], "LINKS": [365], "TIME": [391], "ADMIN": [259], "INFO": [374],
        "AWAY": [305, 306], "ISON": [303], "USERHOST": [302], "MAP": [7, 17],
    ]
    /// Commands that the server repeats to those who see their effect.
    private static let repeated: Set<String> = ["NICK", "JOIN", "PART", "MODE", "TOPIC", "KICK", "INVITE"]
    /// Commands with an answer of their own.
    private static let answered: Set<String> = ["CAP", "PING", "QUIT"]
    /// What these say to a service can be a password.
    private static let services: Set<String> = [
        "NICKSERV", "NS", "CHANSERV", "CS", "MEMOSERV", "MS", "OPERSERV", "OS", "HOSTSERV", "HS", "BOTSERV", "BS",
        "AUTHSERV", "AUTH", "IDENTIFY", "ID",
    ]

    private mutating func readCommand(_ message: IRCMessage, _ size: Int, at now: Duration) -> [Transaction] {
        let (verb, parameters) = (message.command, message.parameters)
        func exchange(_ text: String) -> OpenExchange {
            var exchange = OpenExchange(text: text, start: now, bytes: size)
            exchange.set(.ircCommand, verb)
            return exchange
        }
        var out: [Transaction] = []
        func keep(_ request: Request) {
            if pending.count >= Self.maxPending { out.append(transaction(pending.removeFirst().exchange, .unanswered)) }
            pending.append(request)
        }
        /// The command with its parameters, of which `hidden` are not shown.
        func text(hidden: (Int) -> Bool = { _ in false }) -> String {
            ([verb] + parameters.enumerated().map { hidden($0.offset) ? "***" : $0.element }).joined(separator: " ")
        }
        switch verb {
        case "PONG": return []
        case "NICK":
            guard let name = parameters.first else { return [] }
            var new = exchange("NICK \(name)")
            new.set(.ircNick, name)
            addFacts(&new, "NICK", value: name)
            askedNickname = name
            if nickname == nil { nickname = name }
            keep(Request(verb: verb, target: name, exchange: new))
        case "USER":
            guard let name = parameters.first else { return [] }
            var new = exchange("USER \(name)")
            new.set(.ircUser, name)
            new.details.add("realName", parameters.count > 3 ? parameters[3] : nil)
            addFacts(&new, "USER", value: name)
            new.facts.add("parameter", Array(parameters.dropFirst()))
            user = name
            keep(Request(verb: verb, target: nil, exchange: new))
        case "JOIN":
            guard let list = parameters.first else { return [] }
            let keys = parameters.count > 1 ? parameters[1].split(separator: ",").count : 0
            let channels = list.split(separator: ",").prefix(64)
            for (index, channel) in channels.enumerated() {
                var new = exchange("JOIN \(channel)" + (index < keys ? " ***" : ""))
                if index > 0 { new.bytes = 0 }
                new.set(.ircTarget, String(channel))
                addFacts(&new, "JOIN", value: String(channel))
                if index < keys { new.facts.add("hasKey", flag: true) }
                keep(Request(verb: verb, target: String(channel), exchange: new))
            }
        case "PRIVMSG", "NOTICE", "TAGMSG", "SQUERY":
            guard let target = parameters.first else { return [] }
            return [transaction(note(message, exchange("\(verb) \(target)"), target), .ok)]
        case "PASS", "OPER":
            let isName = verb == "OPER"
            keep(
                Request(
                    verb: verb, target: nil,
                    exchange: exchange(text { !isName || $0 > 0 })))
        case "AUTHENTICATE":
            // The first has the mechanism, and the others the credentials.
            if let index = pending.firstIndex(where: { $0.verb == verb }) {
                pending[index].exchange.bytes += size
                if parameters.first == "*" { pending[index].exchange.details.add("auth", "cancelled") }
                return []
            }
            let isMechanism = (parameters.first ?? "").utf8.allSatisfy { 0x41...0x5A ~= $0 || 0x30...0x39 ~= $0 || $0 == 0x2D }
            keep(Request(verb: verb, target: nil, exchange: exchange(text { _ in !isMechanism })))
        case "CAP":
            guard let kind = parameters.first?.uppercased() else { return [] }
            if kind == "END" {
                var end = transaction(exchange("CAP END"), .ok)
                end.isMinor = true
                return [end]
            }
            keep(Request(verb: verb, target: kind, exchange: exchange(text())))
        case "MODE":
            // A key follows the modes that set it, and only those who know it may see it.
            let hasKey = parameters.dropFirst().first?.contains("k") == true
            keep(Request(verb: verb, target: parameters.first, exchange: exchange(text { hasKey && $0 > 1 })))
        case _ where Self.services.contains(verb):
            return [transaction(exchange(text { _ in true }), .ok)]
        case _ where Self.ends[verb] != nil || Self.repeated.contains(verb) || Self.answered.contains(verb):
            keep(Request(verb: verb, target: parameters.first, exchange: exchange(text())))
        default:
            // What an unknown command has may be secret. A server that does not
            // know it says so.
            return [transaction(exchange(parameters.isEmpty ? verb : "\(verb) ***"), .ok)]
        }
        return out
    }

    private func addFacts(_ exchange: inout OpenExchange, _ command: String, value: String? = nil) {
        exchange.facts.add("command", command)
        exchange.facts.add("nick", askedNickname)
        exchange.facts.add("user", user)
        exchange.facts.add("value", value)
    }

    /// Adds what is known about a message to others, but not its text.
    private func note(_ message: IRCMessage, _ exchange: OpenExchange, _ target: String) -> OpenExchange {
        var exchange = exchange
        exchange.set(.ircTarget, target)
        guard let command = message.clientCommand else { return exchange }
        exchange.details.add("ctcp", command.split(separator: " ").first.map { $0.uppercased() })
        guard let offer = message.directOffer else { return exchange }
        exchange.text += " DCC \(offer.kind) \(offer.name)"
        exchange.details.add("dcc", offer.kind)
        exchange.details.add("size", offer.size.map { String($0) })
        exchange.set(.ircFilename, offer.name)
        if let address = offer.address {
            exchange.set(.ircDataEndpoint, address.contains(":") ? "[\(address)]:\(offer.port)" : "\(address):\(offer.port)")
        }
        addFacts(&exchange, "DCC")
        exchange.facts.add("kind", offer.kind)
        exchange.facts.add("size", number: offer.size)
        exchange.facts.add("port", number: offer.port)
        exchange.facts.add("token", offer.token)
        return exchange
    }

    // MARK: Answers

    private mutating func readAnswer(_ message: IRCMessage, _ size: Int, at now: Duration) -> [Transaction] {
        if let number = message.number { return readNumber(number, message, size, at: now) }
        let (verb, parameters) = (message.command, message.parameters)
        func finish(_ index: Int, _ status: Transaction.Status, _ text: String) -> [Transaction] {
            [transaction(pending.remove(at: index).exchange, status, text, size, at: now)]
        }
        switch verb {
        case "PING": return []
        case "PONG": return pending.firstIndex { $0.verb == "PING" }.map { finish($0, .ok, "PONG") } ?? []
        case "ERROR":
            let text = ([verb] + parameters).joined(separator: " ")
            if let index = pending.firstIndex(where: { $0.verb == "QUIT" }) { return finish(index, .ok, text) }
            // The server ends the connection, for the reason it gives.
            guard !pending.isEmpty else {
                var end = OpenExchange(text: text, side: .serverToClient, start: now, bytes: size)
                end.set(.ircCommand, verb)
                return [transaction(end, .error)]
            }
            return finish(0, .error, text)
        case "CAP":
            guard parameters.count > 1 else { return [] }
            let kind = parameters[1].uppercased()
            // "*" says that another line follows.
            let isPart = parameters.count > 3 && parameters[2] == "*"
            let asked = kind == "ACK" || kind == "NAK" ? "REQ" : kind
            guard let index = pending.firstIndex(where: { $0.verb == "CAP" && $0.target == asked }) else { return [] }
            pending[index].exchange.details.add(
                "capability", (parameters.last ?? "").split(separator: " ").map { String($0.prefix { $0 != "=" }) })
            if isPart {
                pending[index].exchange.bytesBack += size
                return []
            }
            return finish(index, kind == "NAK" ? .error : .ok, "CAP \(kind)")
        case "AUTHENTICATE":
            if let index = pending.firstIndex(where: { $0.verb == verb }) { pending[index].exchange.bytesBack += size }
            return []
        case "PRIVMSG", "NOTICE":
            // A server itself has notices for everybody.
            guard message.source?.contains("!") == true, let target = parameters.first else { return [] }
            var new = OpenExchange(text: "\(verb) \(target)", side: .serverToClient, start: now, bytes: size)
            new.set(.ircCommand, verb)
            new.set(.ircNick, message.nickname)
            return [transaction(note(message, new, target), .ok)]
        default:
            guard Self.repeated.contains(verb), let own = nickname,
                message.nickname.map({ Self.isSame($0, own) }) == true,
                let index = pending.firstIndex(where: { $0.verb == verb && Self.names($0.target, in: parameters.prefix(1)) })
            else { return [] }
            if verb == "NICK" { nickname = parameters.first }
            if verb == "JOIN" {
                // The list of names ends the answer.
                pending[index].exchange.bytesBack += size
                return []
            }
            return finish(index, .ok, verb)
        }
    }

    private static func isSame(_ one: String, _ other: String) -> Bool { one.lowercased() == other.lowercased() }

    /// Whether one of `words` is a target, which can be several with commas.
    private static func names(_ target: String?, in words: some Sequence<String>) -> Bool {
        guard let targets = target?.lowercased().split(separator: ",") else { return false }
        return words.contains { word in targets.contains { $0 == word.lowercased() } }
    }

    private mutating func readNumber(
        _ number: Int, _ message: IRCMessage, _ size: Int, at now: Duration
    ) -> [Transaction] {
        // The first parameter is the name of the client.
        let parameters = message.parameters.dropFirst()
        var text = message.command
        if let last = parameters.last { text += " \(last)" }
        if number == 1 {
            nickname = message.parameters.first ?? nickname
            let all = pending.filter { $0.verb == "PASS" || $0.verb == "NICK" || $0.verb == "USER" }
            pending.removeAll { $0.verb == "PASS" || $0.verb == "NICK" || $0.verb == "USER" }
            return all.enumerated().map {
                transaction($0.element.exchange, .ok, text, $0.offset == all.count - 1 ? size : 0, at: now)
            }
        }
        let isError = 400..<600 ~= number && number != 422 || [691, 902, 904, 905, 906].contains(number)
        var index: Int?
        if isError {
            switch number {
            case 431, 432, 433, 436, 437, 484: index = pending.firstIndex { $0.verb == "NICK" }
            case 464: index = pending.firstIndex { $0.verb == "OPER" || $0.verb == "PASS" } ?? (pending.isEmpty ? nil : 0)
            case 462: index = pending.firstIndex { $0.verb == "USER" || $0.verb == "PASS" }
            case 465, 463, 481: index = pending.isEmpty ? nil : 0
            case 491: index = pending.firstIndex { $0.verb == "OPER" }
            case 691: index = pending.firstIndex { $0.verb == "STARTTLS" }
            case 902, 904, 905, 906: index = pending.firstIndex { $0.verb == "AUTHENTICATE" }
            default:
                index = pending.firstIndex { request in
                    parameters.contains(request.verb) || Self.names(request.target, in: parameters)
                }
            }
            guard index != nil else {
                // About a message that was already reported.
                var alone = OpenExchange(text: "", side: .serverToClient, start: now, bytes: size)
                alone.text = ([message.command] + parameters).joined(separator: " ")
                alone.set(.ircTarget, parameters.count > 1 ? parameters.first : nil)
                return [transaction(alone, .error)]
            }
        } else {
            index = pending.firstIndex { request in
                guard Self.ends[request.verb]?.contains(number) == true else { return false }
                guard request.target != nil, ["JOIN", "TOPIC", "MODE", "WHOIS", "NAMES"].contains(request.verb), number != 221
                else { return true }
                return Self.names(request.target, in: parameters)
            }
        }
        guard let index else {
            // A line of a longer answer.
            if !pending.isEmpty { pending[0].exchange.bytesBack += size }
            return []
        }
        if number == 900 {
            // 903 follows, and says that the login went well.
            pending[index].exchange.set(.ircUser, parameters.count > 2 ? parameters[parameters.startIndex + 1] : nil)
            pending[index].exchange.bytesBack += size
            return []
        }
        if pending[index].verb == "JOIN", number == 366 { text = "JOIN" }
        return [transaction(pending.remove(at: index).exchange, isError ? .error : .ok, text, size, at: now)]
    }
}

// MARK: - Files between clients

/// Follows the connections over which IRC clients send files to each other
/// (DCC), from the offers that ``IRCConnectionAnalyzer`` finds. ``FlowEngine``
/// has one of its own.
struct IRCDataTracker: Sendable {
    private struct Offer: Sendable {
        let name: String?
        let port: UInt16
        let controlUID: String?
        let size: Int?
        /// The client that connects has the file.
        let isFromClient: Bool
        /// Where a transfer that was cut goes on.
        var position = 0
        let time: Duration
    }
    private struct Transfer: Sendable {
        let id: TCPConnectionID
        let uid: String?
        let offer: Offer
        let start: Duration
        var hasher: FileHasher
        var bytesOut = 0
        var bytesIn = 0
    }

    static let service = "irc-dcc-data"
    static let maxOffers = 4096
    /// As long as Zeek waits.
    static let timeout = Duration.seconds(300)

    private let fileOptions: FileOptions
    private var offers = LRUMap<FlowEndpoint, Offer>()
    private var transfers: [TCPConnectionID: Transfer] = [:]

    init(fileOptions: FileOptions) { self.fileOptions = fileOptions }

    var isWaiting: Bool { !offers.isEmpty }

    /// Notes an offer in a message.
    mutating func note(_ transaction: Transaction, at now: Duration) {
        guard transaction.type == "irc", let facts = transaction.facts.first, facts["command"] == "DCC",
            let kind = facts["kind"]
        else { return }
        if kind == "ACCEPT", let port = facts["port"], let position = facts["size"].flatMap({ Int($0) }) {
            offers.updateAll { if String($0.port) == port { $0.position = position } }
            return
        }
        guard kind == "SEND" || kind == "SSEND",
            let endpoint = transaction.bufferText(.ircDataEndpoint).flatMap(FlowEndpoint.init(text:)), endpoint.port > 0
        else { return }
        _ = offers.removeAll { now - $0.time > Self.timeout }
        if offers.count >= Self.maxOffers { _ = offers.popLRU() }
        offers.upsert(
            endpoint,
            value: Offer(
                name: transaction.bufferText(.ircFilename), port: endpoint.port, controlUID: transaction.uid,
                size: facts["size"].flatMap { Int($0) }, isFromClient: facts["token"] != nil, time: now))
    }

    /// Takes a new connection if somebody offered it.
    mutating func open(_ id: TCPConnectionID, uid: String?, at now: Duration) -> Bool {
        guard let offer = offers.remove(id.server), now - offer.time <= Self.timeout else { return false }
        var hasher = FileHasher(fileOptions: fileOptions)
        if offer.position > 0 { hasher.lose(offer.position) }
        transfers[id] = Transfer(id: id, uid: uid, offer: offer, start: now, hasher: hasher)
        return true
    }

    mutating func observe(_ event: TCPStreamEvent, at now: Duration) -> [Transaction] {
        let id = event.connection
        switch event {
        case .opened: return []
        case .data(_, let side, let data):
            let isFromClient = side == .clientToServer
            if isFromClient { transfers[id]?.bytesOut += data.count } else { transfers[id]?.bytesIn += data.count }
            // The other side only counts what it has.
            if transfers[id]?.offer.isFromClient == isFromClient { transfers[id]?.hasher.update(data) }
            return []
        case .gap(_, let side, let count):
            if transfers[id]?.offer.isFromClient == (side == .clientToServer) { transfers[id]?.hasher.lose(count) }
            return []
        case .closed: return transfers.removeValue(forKey: id).map { [finish($0, at: now)] } ?? []
        }
    }

    private func finish(_ transfer: Transfer, at now: Duration) -> Transaction {
        let offer = transfer.offer
        var hasher = transfer.hasher
        let count = hasher.totalBytes
        let missing = offer.size.map { $0 - offer.position - count } ?? 0
        if missing > 0 { hasher.lose(missing) }
        var file = hasher.finalize(source: "IRC_DATA", fromClient: offer.isFromClient)
        file?.name = offer.name
        var record = Transaction(
            type: Self.service, transport: .tcp, client: transfer.id.client, server: transfer.id.server,
            start: transfer.start, latency: now - transfer.start, status: .ok, query: offer.name,
            response: "\(count) bytes", bytesOut: transfer.bytesOut, bytesIn: transfer.bytesIn, uid: transfer.uid)
        if let name = offer.name { record.buffers[.ircFilename] = Array(name.utf8) }
        if let uid = offer.controlUID { record.buffers[.ircControlUID] = Array(uid.utf8) }
        if offer.position > 0 { record.details.add("position", "\(offer.position)") }
        if missing > 0 { record.details.add("content", "incomplete") }
        var facts = ProtocolFacts()
        facts.add("size", number: offer.size)
        if !facts.isEmpty { record.facts = [facts] }
        if let file { record.files = [file] }
        return record
    }
}

extension FlowEndpoint {
    /// `10.0.0.1:80` or `[2001:db8::1]:80`.
    init?(text: String) {
        guard let colon = text.lastIndex(of: ":"), let port = UInt16(text[text.index(after: colon)...]) else { return nil }
        let host = text[..<colon].drop { $0 == "[" }.prefix { $0 != "]" }
        guard let address = IPAddress(String(host)) else { return nil }
        self.init(address: address, port: port)
    }
}

/// Reads a connection of one file for the tracker. Nothing else looks at the
/// content, which may resemble any protocol.
struct IRCDataAnalyzer: ProtocolAnalyzer {
    static let defaultPorts: [UInt16] = []
    init(connection: TCPConnectionID) {}
    mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] { [] }
}
