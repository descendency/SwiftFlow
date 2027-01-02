import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// MQTT 3.1, 3.1.1 and 5, and what the analyzers of MQTT, RFB, IRC and XMPP
// have in common.
// ─────────────────────────────────────────────────────────────────────

/// A request that waits for its answer, or a message without one.
///
/// Either side can ask, but the client of the transaction is always that of the
/// connection. The detail `from` tells the other case.
struct OpenExchange: Sendable {
    var text: String
    var side: StreamDirection = .clientToServer
    let start: Duration
    var bytes: Int
    var fields: [TransactionField: [UInt8]] = [:]
    var details = ProtocolDetails()
    var facts = ProtocolFacts()
    /// Bytes of answers that were not the last.
    var bytesBack = 0

    mutating func set(_ field: TransactionField, _ value: String?) {
        if let value, !value.isEmpty { fields[field] = Array(value.utf8) }
    }

    /// The transaction. Without `answer` it is a message of its own, unless
    /// `status` says that an answer is missing.
    func transaction(
        _ type: String, _ id: TCPConnectionID, _ status: Transaction.Status, answer: String? = nil,
        bytes more: Int = 0, at now: Duration? = nil
    ) -> Transaction {
        var (details, facts) = (details, facts)
        let isFromClient = side == .clientToServer
        if !isFromClient { details.add("from", "server") }
        facts.time = start
        facts.isFromClient = isFromClient
        return Transaction(
            type: type, transport: .tcp, client: id.client, server: id.server, start: start,
            latency: now.map { max($0 - start, .zero) }, status: status, query: text, response: answer,
            bytesOut: isFromClient ? bytes : bytesBack + more, bytesIn: isFromClient ? bytesBack + more : bytes,
            buffers: fields, details: details, facts: facts.isEmpty ? [] : [facts])
    }
}

/// Something for each direction of a connection.
struct BothSides<Value: Sendable>: Sendable {
    private var client, server: Value
    init(_ value: Value) { (client, server) = (value, value) }
    subscript(side: StreamDirection) -> Value {
        get { side == .clientToServer ? client : server }
        _modify {
            if side == .clientToServer { yield &client } else { yield &server }
        }
    }
}

extension StreamDirection {
    var other: StreamDirection { self == .clientToServer ? .serverToClient : .clientToServer }
}

/// Per-connection MQTT analyzer.
///
/// A message is a transaction with its acknowledgments: one for quality of
/// service 1, and all four messages for 2. Without one it has no answer.
public struct MQTTConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [1883]

    private struct Key: Hashable, Sendable {
        let side: StreamDirection
        /// Publishing and subscribing have the same numbers.
        let isMessage: Bool
        let id: UInt16
    }

    private struct Stream: Sendable {
        var buffer = ByteQueue()
        /// Bytes of a long message that are still to come, and the message.
        var skipped = 0
        var long: (header: MQTTHeader, body: Data)?
        var isLost = false
        var aliases: [Int: String] = [:]
    }

    /// The bytes that are read of one packet. Only a PUBLISH can be longer.
    private static let maxPacketBytes = 65_536
    private static let maxPending = 256
    private static let maxPayloadBytes = 4096

    private let id: TCPConnectionID
    private var streams = BothSides(Stream())
    /// 4 if the CONNECT was not seen.
    private var version: UInt8 = 4
    private var connect: OpenExchange?
    private var authentication: OpenExchange?
    private var pings = ReplyQueue<OpenExchange>(capacity: 16)
    private var pending = LRUMap<Key, OpenExchange>()

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool {
        guard case .header(let header) = MQTTHeader.read(data), header.kind == .connect else { return false }
        let name = [UInt8](data.dropFirst(header.size).prefix(8))
        return name.starts(with: [0, 4] + Array("MQTT".utf8)) || name == [0, 6] + Array("MQIsdp".utf8)
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            if streams[side].isLost {
                guard Self.isWhole(data) else { return [] }
                streams[side].isLost = false
            }
            streams[side].buffer.append(data)
            return drain(side, at: now)
        case .gap(let side, let count):
            if streams[side].skipped > count {
                streams[side].skipped -= count
            } else {
                streams[side].buffer.removeAll()
                streams[side].skipped = 0
                streams[side].long = nil
                streams[side].isLost = true
            }
            return []
        case .closed: return takeAll()
        }
    }

    /// Whether the bytes are complete packets, which is how a stream is found
    /// again after a loss.
    private static func isWhole(_ data: Data) -> Bool {
        var rest = data
        while !rest.isEmpty {
            guard case .header(let header) = MQTTHeader.read(rest), rest.count - header.size >= header.bodyLength
            else { return false }
            rest = rest.dropFirst(header.size + header.bodyLength)
        }
        return true
    }

    private mutating func drain(_ side: StreamDirection, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        while true {
            if streams[side].skipped > 0 {
                let count = min(streams[side].skipped, streams[side].buffer.count)
                streams[side].buffer.removeFirst(count)
                streams[side].skipped -= count
                guard streams[side].skipped == 0 else { break }
                if let long = streams[side].long {
                    streams[side].long = nil
                    out += read(MQTTPacket(header: long.header, body: long.body), side, at: now)
                }
            }
            let bytes = streams[side].buffer.unread
            guard !bytes.isEmpty else { break }
            switch MQTTHeader.read(bytes) {
            case .incomplete: return out
            case .invalid:
                streams[side].buffer.removeAll()
                streams[side].isLost = true
                return out
            case .header(let header):
                let size = min(header.bodyLength, Self.maxPacketBytes)
                guard bytes.count >= header.size + size else { return out }
                let body = Data(bytes.dropFirst(header.size).prefix(size))
                streams[side].buffer.removeFirst(header.size + size)
                if size == header.bodyLength {
                    out += read(MQTTPacket(header: header, body: body), side, at: now)
                } else {
                    streams[side].skipped = header.bodyLength - size
                    if header.kind == .publish { streams[side].long = (header, body) }
                }
            }
        }
        return out
    }

    private mutating func takeAll() -> [Transaction] {
        let open = [connect, authentication].compactMap { $0 } + pings.removeAll() + pending.values
        (connect, authentication) = (nil, nil)
        pending.removeAll()
        return open.sorted { $0.start < $1.start }.map { transaction($0, .unanswered) }
    }

    private func transaction(
        _ exchange: OpenExchange, _ status: Transaction.Status, _ answer: String? = nil, _ bytes: Int = 0,
        at now: Duration? = nil
    ) -> Transaction {
        exchange.transaction("mqtt", id, status, answer: answer, bytes: bytes, at: now)
    }

    /// Keeps a request. The one that had its number will get no answer.
    private mutating func keep(_ exchange: OpenExchange, _ key: Key) -> [Transaction] {
        var out: [Transaction] = []
        if let earlier = pending.remove(key) { out.append(transaction(earlier, .unanswered)) }
        if pending.count >= Self.maxPending, let oldest = pending.popLRU() {
            out.append(transaction(oldest.value, .unanswered))
        }
        pending.upsert(key, value: exchange)
        return out
    }

    private mutating func answer(
        _ key: Key, _ codes: [UInt8], _ text: String, _ properties: [MQTTProperty], _ size: Int, at now: Duration
    ) -> [Transaction] {
        guard var request = pending.remove(key) else { return [] }
        request.details.add("property", properties.map(\.name))
        return [transaction(request, codes.contains { $0 >= 0x80 } ? .error : .ok, text, size, at: now)]
    }

    private static func name(_ code: UInt8) -> String { MQTTPacket.reasonName(code) ?? "code \(code)" }

    private mutating func read(_ packet: MQTTPacket, _ side: StreamDirection, at now: Duration) -> [Transaction] {
        let size = packet.bytesConsumed
        func exchange(_ text: String, _ properties: [MQTTProperty] = []) -> OpenExchange {
            var exchange = OpenExchange(text: text, side: side, start: now, bytes: size)
            exchange.details.add("property", properties.map(\.name))
            return exchange
        }
        let isClient = side == .clientToServer
        switch packet.kind {
        case .connect: return isClient ? readConnect(packet, at: now) : []
        case .connack:
            guard !isClient, let answer = packet.connectAnswer(version: version), var request = connect else { return [] }
            connect = nil
            request.details.add("property", answer.properties.map(\.name))
            if answer.hasSession { request.details.add("session", "present") }
            request.facts.add("returnCode", number: answer.code)
            let text = MQTTPacket.connectAnswerName(answer.code, version: version) ?? "code \(answer.code)"
            return [transaction(request, answer.code == 0 ? .ok : .error, text, size, at: now)]
        case .publish: return readPublish(packet, side, at: now)
        case .puback, .pubrec, .pubrel, .pubcomp:
            guard let answer = packet.acknowledgment(version: version) else { return [] }
            let sender = packet.kind == .pubrel ? side : side.other
            let key = Key(side: sender, isMessage: true, id: answer.packetID)
            let isLast = packet.kind == .puback || packet.kind == .pubcomp || answer.code >= 0x80
            if isLast { return self.answer(key, [answer.code], Self.name(answer.code), answer.properties, size, at: now) }
            pending.modify(key) {
                if packet.kind == .pubrel { $0.bytes += size } else { $0.bytesBack += size }
                $0.details.add("property", answer.properties.map(\.name))
            }
            return []
        case .subscribe:
            guard isClient, let request = packet.subscribe(version: version) else { return [] }
            let topics = request.subscriptions
            var new = exchange("SUBSCRIBE " + topics.map(\.filter).joined(separator: ", "), request.properties)
            new.set(.mqttTopic, topics.map(\.filter).joined(separator: ","))
            new.details.add("qos", topics.map { String($0.qualityOfService) })
            new.facts.add("kind", "subscribe")
            new.facts.add("topic", topics.map(\.filter))
            new.facts.add("qos", topics.map { String($0.qualityOfService) })
            return keep(new, Key(side: side, isMessage: false, id: request.packetID))
        case .unsubscribe:
            guard isClient, let request = packet.unsubscribe(version: version) else { return [] }
            var new = exchange("UNSUBSCRIBE " + request.filters.joined(separator: ", "), request.properties)
            new.set(.mqttTopic, request.filters.joined(separator: ","))
            new.facts.add("kind", "unsubscribe")
            new.facts.add("topic", request.filters)
            return keep(new, Key(side: side, isMessage: false, id: request.packetID))
        case .suback, .unsuback:
            guard !isClient, let answer = packet.subscribeAnswer(version: version) else { return [] }
            let key = Key(side: side.other, isMessage: false, id: answer.packetID)
            let isGranted = packet.kind == .suback
            if let first = answer.codes.first, isGranted { pending.modify(key) { $0.facts.add("granted", number: first) } }
            let texts = answer.codes.map { code in
                isGranted && code < 3 ? "QoS \(code)" : version < 5 ? "Failure" : Self.name(code)
            }
            return self.answer(
                key, answer.codes, texts.isEmpty ? "Success" : texts.joined(separator: ", "), answer.properties, size,
                at: now)
        case .pingreq:
            if isClient { pings.append(exchange("PINGREQ")) }
            return []
        case .pingresp:
            guard !isClient, let request = pings.removeFirst() else { return [] }
            return [transaction(request, .ok, "PINGRESP", size, at: now)]
        case .disconnect:
            guard let reason = packet.reason(version: version) else { return [] }
            let text = reason.code == 0 ? "" : " " + Self.name(reason.code)
            var end = transaction(
                exchange("DISCONNECT" + text, reason.properties), reason.code >= 0x80 ? .error : .ok)
            end.isMinor = isClient && reason.code == 0
            return [end]
        case .auth:
            guard let reason = packet.reason(version: version) else { return [] }
            return readAuthentication(reason, exchange("AUTH", reason.properties), side, at: now)
        }
    }

    private mutating func readConnect(_ packet: MQTTPacket, at now: Duration) -> [Transaction] {
        guard let request = packet.connect else { return [] }
        version = request.version
        var new = OpenExchange(
            text: request.clientID.isEmpty ? "CONNECT" : "CONNECT \(request.clientID)", start: now,
            bytes: packet.bytesConsumed)
        let versions: [UInt8: String] = [3: "3.1", 4: "3.1.1", 5: "5.0"]
        new.set(.mqttClientID, request.clientID)
        new.set(.mqttUser, request.userName)
        new.set(.mqttVersion, versions[version] ?? "\(version)")
        if request.startsClean { new.details.add("flag", "clean") }
        if request.userName != nil { new.details.add("flag", "user") }
        if request.password != nil { new.details.add("flag", "password") }
        new.details.add("property", request.properties.map(\.name))
        new.facts.add("kind", "connect")
        new.facts.add("protocol", request.protocolName)
        new.facts.add("version", number: version)
        new.facts.add("clientID", request.clientID)
        if let will = request.will {
            new.details.add("will", will.topic)
            if will.isRetained { new.details.add("flag", "will-retain") }
            new.details.add("property", will.properties.map(\.name))
            new.facts.add("willTopic", will.topic)
            new.fields[.mqttPayload] = Array(will.payload.prefix(Self.maxPayloadBytes))
        }
        for case .text(let method) in request.properties.filter({ $0.identifier == 0x15 }).map(\.value) {
            new.details.add("auth", method)
        }
        defer { connect = new }
        return connect.map { [transaction($0, .unanswered)] } ?? []
    }

    private mutating func readPublish(
        _ packet: MQTTPacket, _ side: StreamDirection, at now: Duration
    ) -> [Transaction] {
        guard let message = packet.publish(version: version) else { return [] }
        var topic = message.topic
        for case .number(let alias) in message.properties.filter({ $0.identifier == 0x23 }).map(\.value) {
            if topic.isEmpty {
                topic = streams[side].aliases[alias] ?? ""
            } else if streams[side].aliases.count < 1024 || streams[side].aliases[alias] != nil {
                streams[side].aliases[alias] = topic
            }
        }
        let header = packet.header
        let length = header.bodyLength - message.payloadOffset
        var new = OpenExchange(
            text: topic.isEmpty ? "PUBLISH" : "PUBLISH \(topic)", side: side, start: now, bytes: packet.bytesConsumed)
        new.set(.mqttTopic, topic)
        if !message.payload.isEmpty { new.fields[.mqttPayload] = Array(message.payload.prefix(Self.maxPayloadBytes)) }
        new.details.add("qos", "\(header.qualityOfService)")
        new.details.add("size", "\(length)")
        if header.isRetained { new.details.add("flag", "retain") }
        if header.isDuplicate { new.details.add("flag", "duplicate") }
        new.details.add("property", message.properties.map(\.name))
        new.facts.add("kind", "publish")
        new.facts.add("topic", message.topic)
        new.facts.add("qos", number: header.qualityOfService)
        new.facts.add("retain", flag: header.isRetained)
        new.facts.add("size", number: length)
        guard let number = message.packetID else { return [transaction(new, .ok)] }
        let key = Key(side: side, isMessage: true, id: number)
        if header.isDuplicate, pending.contains(key) {
            pending.modify(key) {
                $0.bytes += packet.bytesConsumed
                $0.details.add("flag", "duplicate")
            }
            return []
        }
        return keep(new, key)
    }

    /// An exchange of MQTT 5 that proves who the client is, in the connection
    /// or as a part of its start.
    private mutating func readAuthentication(
        _ reason: MQTTPacket.Reason, _ message: OpenExchange, _ side: StreamDirection, at now: Duration
    ) -> [Transaction] {
        if connect != nil {
            if side == .clientToServer { connect!.bytes += message.bytes } else { connect!.bytesBack += message.bytes }
            connect!.details.add("property", reason.properties.map(\.name))
            return []
        }
        if side == .clientToServer {
            if reason.code == 0x19 || authentication == nil {
                defer { authentication = message }
                return authentication.map { [transaction($0, .unanswered)] } ?? []
            }
            authentication!.bytes += message.bytes
            authentication!.details.add(message.details)
            return []
        }
        guard var request = authentication else { return [] }
        request.details.add(message.details)
        if reason.code == 0x18 {
            request.bytesBack += message.bytes
            authentication = request
            return []
        }
        authentication = nil
        return [transaction(request, .ok, Self.name(reason.code), message.bytes, at: now)]
    }
}
