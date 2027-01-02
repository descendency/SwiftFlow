import Foundation
import SwiftPacketCore

/// Per-connection XMPP analyzer, for clients and for servers among themselves,
/// with `STARTTLS` handoff to TLS.
///
/// It reports the start of a stream, logins, dialback and every stanza, with
/// its addresses and the name of its content. The text of messages and the
/// credentials of logins are never reported.
public struct XMPPConnectionAnalyzer: UpgradableAnalyzer {
    public static let defaultPorts: [UInt16] = [5222, 5269]
    static let service = "xmpp"

    /// A child of a stream, as far as it was read.
    private struct Stanza: Sendable {
        var name: String
        var attributes: [String: String]
        var bytes = 0
        /// The elements in it, and those in the last one of these.
        var children: [(name: String, space: String?)] = []
        var conditions: [String] = []
        var mechanisms: [String] = []
        /// The full address that the server gives to a client.
        var address: String?
    }

    private struct Stream: Sendable {
        var buffer = ByteQueue()
        var depth = 0
        var stanza: Stanza?
        /// The element at the third level that has the text that arrives.
        var textOwner: String?
        var isLost = false
    }

    private static let maxTagBytes = 65_536
    private static let maxPending = 256
    private static let maxChildren = 32

    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    var upgradedTLS: TLSConnectionAnalyzer?
    private var streams = BothSides(Stream())
    /// By the side that asked and what the answer repeats.
    private var pending = LRUMap<String, OpenExchange>()

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }
    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?) { (id, self.keyLog) = (connection, keyLog) }

    public static func matchesContent(_ data: Data) -> Bool {
        var text = String(decoding: data.prefix(256), as: UTF8.self)[...]
        if text.hasPrefix("<?xml"), let end = text.range(of: "?>") { text = text[end.upperBound...] }
        return text.drop { $0.isWhitespace }.hasPrefix("<stream:stream")
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    mutating func read(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            if streams[side].isLost {
                // Stanzas often start with a packet.
                guard Self.startsStanza(data) else { return [] }
                streams[side].isLost = false
                streams[side].depth = 1
            }
            streams[side].buffer.append(data)
            return drain(side, at: now)
        case .gap(let side, _):
            lose(side)
            return []
        case .closed: return takeAll()
        }
    }

    private static func startsStanza(_ data: Data) -> Bool {
        let text = String(decoding: data.prefix(16), as: UTF8.self)
        return ["<iq ", "<message", "<presence", "<?xml", "<stream:", "</stream:", "<success", "<failure", "<proceed", "<challenge"]
            .contains { text.hasPrefix($0) }
    }

    private mutating func lose(_ side: StreamDirection) {
        streams[side] = Stream()
        streams[side].isLost = true
    }

    private mutating func takeAll() -> [Transaction] {
        defer { pending.removeAll() }
        return pending.values.sorted { $0.start < $1.start }.map { transaction($0, .unanswered) }
    }

    private func transaction(
        _ exchange: OpenExchange, _ status: Transaction.Status, _ answer: String? = nil, _ bytes: Int = 0,
        at now: Duration? = nil
    ) -> Transaction {
        exchange.transaction("xmpp", id, status, answer: answer, bytes: bytes, at: now)
    }

    /// The name without its prefix.
    private static func local(_ name: String) -> String {
        name.lastIndex(of: ":").map { String(name[name.index(after: $0)...]) } ?? name
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while !streams[side].buffer.isEmpty, !streams[side].isLost {
            // What follows <starttls/> is for the TLS analyzer once the server agrees.
            if side == .clientToServer, upgradedTLS == nil, pending.contains("starttls") { break }
            let reading = XMPPToken.read(streams[side].buffer.unread)
            guard case .token(let token, let size) = reading else {
                if reading == .invalid || streams[side].buffer.count > Self.maxTagBytes { lose(side) }
                break
            }
            streams[side].buffer.removeFirst(size)
            streams[side].stanza?.bytes += size
            switch token {
            case .other: break
            case .text(let text): read(text, side)
            case .open(let name, let attributes, let isClosed):
                if name == "stream:stream" {
                    // A stream starts again after a login, without an end.
                    streams[side].depth = 1
                    streams[side].stanza = nil
                    out += startStream(attributes, size, side, at: now)
                    continue
                }
                open(name, attributes, size, side)
                if isClosed { out += close(side, at: now) } else { streams[side].depth += 1 }
            case .close:
                guard streams[side].depth > 1 else {
                    streams[side].depth = 0
                    continue
                }
                streams[side].depth -= 1
                out += close(side, at: now)
            }
        }
        return out
    }

    private mutating func open(_ name: String, _ attributes: [String: String], _ size: Int, _ side: StreamDirection) {
        switch streams[side].depth {
        case 1: streams[side].stanza = Stanza(name: name, attributes: attributes, bytes: size)
        case 2:
            guard streams[side].stanza != nil, streams[side].stanza!.children.count < Self.maxChildren else { return }
            streams[side].stanza!.children.append((Self.local(name), attributes["xmlns"]))
        case 3:
            streams[side].textOwner = Self.local(name)
            guard streams[side].stanza != nil, streams[side].stanza!.conditions.count < Self.maxChildren else { return }
            if streams[side].stanza!.children.last?.name == "error" {
                streams[side].stanza!.conditions.append(Self.local(name))
            }
        default: break
        }
    }

    private mutating func read(_ text: String, _ side: StreamDirection) {
        guard streams[side].depth == 4, let owner = streams[side].textOwner, streams[side].stanza != nil else { return }
        let child = streams[side].stanza!.children.last?.name
        if owner == "mechanism", child == "mechanisms" || child == "authentication",
            streams[side].stanza!.mechanisms.count < Self.maxChildren
        {
            streams[side].stanza!.mechanisms.append(String(text.prefix(64)))
        } else if owner == "jid", child == "bind" {
            streams[side].stanza!.address = (streams[side].stanza!.address ?? "") + text.prefix(1024)
        }
    }

    /// An element without contents, or the end of one.
    private mutating func close(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        if streams[side].depth == 3 { streams[side].textOwner = nil }
        guard streams[side].depth == 1, let stanza = streams[side].stanza else { return [] }
        streams[side].stanza = nil
        return read(stanza, side, at: now)
    }

    // MARK: Streams and stanzas

    private mutating func keep(_ key: String, _ exchange: OpenExchange) -> [Transaction] {
        var out: [Transaction] = []
        if let earlier = pending.remove(key) { out.append(transaction(earlier, .unanswered)) }
        if pending.count >= Self.maxPending, let oldest = pending.popLRU() {
            out.append(transaction(oldest.value, .unanswered))
        }
        pending.upsert(key, value: exchange)
        return out
    }

    private mutating func answer(
        _ key: String, _ status: Transaction.Status, _ text: String, _ size: Int, at now: Duration
    ) -> [Transaction] {
        pending.remove(key).map { [transaction($0, status, text, size, at: now)] } ?? []
    }

    private mutating func startStream(
        _ attributes: [String: String], _ size: Int, _ side: StreamDirection, at now: Duration
    ) -> [Transaction] {
        guard side == .clientToServer else {
            pending.modify("stream") {
                $0.bytesBack += size
                $0.set(.xmppFrom, attributes["from"])
            }
            // Features follow since version 1.0.
            return attributes["version"] == nil ? answer("stream", .ok, "stream", 0, at: now) : []
        }
        var new = OpenExchange(
            text: ["STREAM", attributes["to"]].compactMap { $0 }.joined(separator: " "), start: now, bytes: size)
        new.set(.xmppTo, attributes["to"])
        new.details.add("namespace", attributes["xmlns"])
        return keep("stream", new)
    }

    private mutating func read(_ stanza: Stanza, _ side: StreamDirection, at now: Duration) -> [Transaction] {
        let isClient = side == .clientToServer
        let (attributes, size) = (stanza.attributes, stanza.bytes)
        func exchange(_ words: String?...) -> OpenExchange {
            var new = OpenExchange(
                text: words.compactMap { $0 }.joined(separator: " "), side: side, start: now, bytes: size)
            new.set(.xmppFrom, attributes["from"])
            new.set(.xmppTo, attributes["to"])
            return new
        }
        let first = stanza.children.first?.name
        switch Self.local(stanza.name) {
        case "features" where !isClient:
            pending.modify("stream") {
                $0.details.add("feature", stanza.children.map(\.name))
                $0.details.add("mechanism", stanza.mechanisms)
            }
            return answer("stream", .ok, "stream", size, at: now)
        case "starttls" where isClient && upgradedTLS == nil: return keep("starttls", exchange("STARTTLS"))
        case "proceed" where !isClient:
            guard pending.contains("starttls") else { return [] }
            var out = answer("starttls", .ok, "proceed", size, at: now)
            var (client, server) = (streams[.clientToServer].buffer, streams[.serverToClient].buffer)
            streams = BothSides(Stream())
            upgradedTLS = .takingOver(id, keyLog: keyLog, client: &client, server: &server, at: now, into: &out)
            return out
        case "auth" where isClient, "authenticate" where isClient:
            return keep("auth", exchange("AUTH", attributes["mechanism"]))
        case "challenge" where !isClient:
            pending.modify("auth") {
                $0.bytesBack += size
                $0.details.add("auth", "challenge")
            }
        case "response" where isClient: pending.modify("auth") { $0.bytes += size }
        case "abort" where isClient: pending.modify("auth") { $0.bytes += size }
        case "success" where !isClient: return answer("auth", .ok, "success", size, at: now)
        case "failure" where !isClient:
            return answer(pending.contains("starttls") ? "starttls" : "auth", .error, first ?? "failure", size, at: now)
        case "compressed" where !isClient:
            lose(.clientToServer)
            lose(.serverToClient)
        case "error":
            let text = first ?? "error"
            for key in ["stream", "auth", "starttls"] where !isClient && pending.contains(key) {
                return answer(key, .error, text, size, at: now)
            }
            return [transaction(exchange("STREAM-ERROR", text), .error)]
        case "iq":
            let id = attributes["id"] ?? ""
            switch attributes["type"] {
            case "result", "error":
                let isError = attributes["type"] == "error"
                let key = "\(side.other) iq \(id)"
                if let address = stanza.address { pending.modify(key) { $0.set(.xmppTo, address) } }
                return answer(key, isError ? .error : .ok, isError ? stanza.conditions.first ?? "error" : "result", size, at: now)
            case let type?:
                var new = exchange("IQ", type, first)
                new.details.add("namespace", stanza.children.first?.space)
                return keep("\(side) iq \(id)", new)
            case nil: return []
            }
        case "message":
            var new = exchange("MESSAGE", attributes["to"])
            new.details.add("type", attributes["type"])
            new.details.add("content", stanza.children.map(\.name))
            let isError = attributes["type"] == "error"
            new.details.add("error", isError ? stanza.conditions.first : nil)
            return [transaction(new, isError ? .error : .ok)]
        case "presence":
            let isError = attributes["type"] == "error"
            var new = exchange("PRESENCE", attributes["type"] ?? "available")
            new.details.add("error", isError ? stanza.conditions.first : nil)
            return [transaction(new, isError ? .error : .ok)]
        case "result" where stanza.name.contains(":"), "verify" where stanza.name.contains(":"):
            // Dialback: a server asks whether another may speak for its domain.
            let kind = Self.local(stanza.name)
            let (from, to) = (attributes["from"] ?? "", attributes["to"] ?? "")
            guard let type = attributes["type"] else {
                return keep("\(side) \(kind) \(from) \(to)", exchange("DIALBACK", kind, from))
            }
            return answer("\(side.other) \(kind) \(to) \(from)", type == "valid" ? .ok : .error, type, size, at: now)
        default: break
        }
        return []
    }
}
