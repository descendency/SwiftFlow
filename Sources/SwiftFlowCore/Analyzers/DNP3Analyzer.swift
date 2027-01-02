import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// DNP3 (IEEE 1815), which control centers use to read and command the
// stations of power and water networks, over TCP and UDP.
// ─────────────────────────────────────────────────────────────────────

/// The messages of one TCP connection or UDP flow, paired.
///
/// A master asks, and an outstation answers with the number of the request. It can
/// also report by itself. Either can open the connection, so the function of a message
/// tells who sent it. The master is always the client of a transaction.
struct DNP3Conversation: Sendable {
    /// One side's unread bytes and its incomplete message.
    private struct Side: Sendable {
        var buffer = ByteQueue()
        var reassembler = DNP3Reassembler()
        /// The bytes of the frames of the incomplete message.
        var bytes = 0
    }

    /// The addresses of two stations. Several can share a connection.
    private struct Link: Hashable, Sendable {
        let master: UInt16
        let outstation: UInt16
    }

    private struct Pending: Sendable {
        let request: DNP3Message
        let client: FlowEndpoint
        let server: FlowEndpoint
        let start: Duration
        var lastSeen: Duration
        var bytesOut: Int
        var bytesIn = 0
        /// The number of the next part of the answer.
        var nextPart: UInt8
        /// The device wants to know who asks.
        var isChallenged = false
        var details: ProtocolDetails
        var facts: [ProtocolFacts]
        /// Why the device refuses, from the parts so far.
        var problems: [String] = []
    }

    /// A device on a slow link behind a gateway can need some time.
    private static let timeout = Duration.seconds(30)
    private static let maxPending = 256
    private static let maxFacts = 512

    private let transport: TransportProtocol
    private var sides: [FlowEndpoint: Side] = [:]
    private var pending = LRUMap<Link, Pending>()
    /// The function of the last message of a master, until a device says something. Zeek's
    /// log has it next to what the device said, even if that is no answer to it.
    private var lastRequest: DNP3Function?
    private(set) var lastSeen = Duration.zero

    init(transport: TransportProtocol) { self.transport = transport }

    /// The clock went back to `now`.
    mutating func rewind(to now: Duration) { lastSeen = min(lastSeen, now) }

    /// Reads what one side sent. A frame never continues in the next datagram.
    mutating func read(
        _ data: Data, from source: FlowEndpoint, to destination: FlowEndpoint, at now: Duration
    ) -> [Transaction] {
        lastSeen = max(lastSeen, now)
        var out = expire(at: now)
        sides[source, default: Side()].buffer.append(data)
        loop: while let bytes = sides[source]?.buffer.unread, !bytes.isEmpty {
            switch DNP3Frame.parse(bytes) {
            case .incomplete: break loop
            case .invalid(let count): sides[source]?.buffer.removeFirst(count)
            // The rest of its message is then missing too, which the reassembler finds.
            case .corrupt(let count): sides[source]?.buffer.removeFirst(count)
            case .frame(let frame):
                sides[source]?.buffer.removeFirst(frame.bytesConsumed)
                out += note(frame, from: source, to: destination, at: now)
            }
        }
        if transport == .udp { sides[source]?.buffer.removeAll() }
        return out
    }

    /// Some bytes of a side are missing.
    mutating func lose(from source: FlowEndpoint) { sides[source] = nil }

    private mutating func note(
        _ frame: DNP3Frame, from source: FlowEndpoint, to destination: FlowEndpoint, at now: Duration
    ) -> [Transaction] {
        guard !frame.userData.isEmpty else {
            // A check of the link, and its answer. Only the service of the flow depends on it.
            guard frame.isPrimary else { return [] }
            let isMaster = frame.isFromMaster
            var check = transaction(
                client: isMaster ? source : destination, server: isMaster ? destination : source, start: now,
                query: "\(frame.functionName ?? "LINK_\(frame.function)") outstation \(isMaster ? frame.destination : frame.source)")
            (check.isMinor, check.details) = (true, ProtocolDetails())
            return [check]
        }
        sides[source]?.bytes += frame.bytesConsumed
        guard let message = sides[source]?.reassembler.add(frame) else { return [] }
        let bytes = sides[source]?.bytes ?? 0
        sides[source]?.bytes = 0
        return message.function.isResponse
            ? noteResponse(message, from: source, to: destination, bytes, at: now)
            : noteRequest(message, from: source, to: destination, bytes, at: now)
    }

    private mutating func noteRequest(
        _ message: DNP3Message, from source: FlowEndpoint, to destination: FlowEndpoint, _ bytes: Int, at now: Duration
    ) -> [Transaction] {
        let link = Link(master: message.source, outstation: message.destination)
        lastRequest = message.function
        let facts = Self.facts(of: message, isRequest: true, at: now)
        let details = ProtocolDetails(message)
        let isBroadcast = message.destination >= 0xFFFD
        guard message.function.hasAnswer, !isBroadcast else {
            var report = transaction(
                client: source, server: destination, start: now, query: Self.text(message), bytesOut: bytes,
                fields: Self.fields(message, link), details: details, facts: [facts])
            report.isMinor = message.function == .confirm
            return [report]
        }
        var out: [Transaction] = []
        if var earlier = pending.remove(link) {
            let isCopy = earlier.request == message
            // The proof that a device asked for belongs to the request.
            let isProof = earlier.isChallenged && message.function == .authenticationRequest
            if isCopy || isProof {
                earlier.bytesOut += bytes
                earlier.lastSeen = now
                // A copy says nothing new.
                if isProof, earlier.facts.count < Self.maxFacts { earlier.facts.append(facts) }
                earlier.details.add(details)
                pending.upsert(link, value: earlier)
                return out
            }
            out.append(unanswered(earlier, link))
        }
        if pending.count >= Self.maxPending, let (link, evicted) = pending.popLRU() {
            out.append(unanswered(evicted, link))
        }
        pending.upsert(
            link,
            value: Pending(
                request: message, client: source, server: destination, start: now, lastSeen: now, bytesOut: bytes,
                nextPart: message.sequence, details: details, facts: [facts]))
        return out
    }

    private mutating func noteResponse(
        _ message: DNP3Message, from source: FlowEndpoint, to destination: FlowEndpoint, _ bytes: Int, at now: Duration
    ) -> [Transaction] {
        let link = Link(master: message.destination, outstation: message.source)
        var facts = Self.facts(of: message, isRequest: false, at: now)
        facts.add("lastRequest", lastRequest?.description)
        lastRequest = nil
        let details = ProtocolDetails(message)
        let problems = Self.problems(of: message)
        if message.function == .unsolicitedResponse {
            return [
                transaction(
                    client: destination, server: source, start: now, query: Self.text(message), bytesIn: bytes,
                    fields: Self.fields(message, link), details: details, facts: [facts])
            ]
        }
        guard var request = pending.remove(link) else {
            return [lone(message, link, from: source, to: destination, bytes, problems, details, facts, at: now)]
        }
        guard message.sequence == request.nextPart else {
            // A late answer to an earlier request.
            pending.upsert(link, value: request)
            return [lone(message, link, from: source, to: destination, bytes, problems, details, facts, at: now)]
        }
        request.bytesIn += bytes
        request.lastSeen = now
        request.details.add(details)
        if request.facts.count < Self.maxFacts { request.facts.append(facts) }
        request.problems += problems.filter { !request.problems.contains($0) }
        // Without an error, this asks for a proof.
        let isChallenge = message.function == .authenticationResponse
            && request.request.function != .authenticationRequest && problems.isEmpty
        if isChallenge { request.isChallenged = true }
        if !message.isLast { request.nextPart = (message.sequence + 1) & 0x0F }
        if isChallenge || !message.isLast {
            pending.upsert(link, value: request)
            return []
        }
        return [
            transaction(
                client: request.client, server: request.server, start: request.start, latency: now - request.start,
                status: request.problems.isEmpty ? .ok : .error, query: Self.text(request.request),
                response: Self.answer(request.problems), bytesOut: request.bytesOut, bytesIn: request.bytesIn,
                fields: Self.fields(request.request, link), details: request.details, facts: request.facts)
        ]
    }

    /// An answer whose request was not seen.
    private func lone(
        _ message: DNP3Message, _ link: Link, from source: FlowEndpoint, to destination: FlowEndpoint, _ bytes: Int,
        _ problems: [String], _ details: ProtocolDetails, _ facts: ProtocolFacts, at now: Duration
    ) -> Transaction {
        transaction(
            client: destination, server: source, start: now, status: .unmatched, query: nil,
            response: Self.answer(problems), bytesIn: bytes, fields: Self.fields(message, link), details: details,
            facts: [facts])
    }

    private func unanswered(_ request: Pending, _ link: Link) -> Transaction {
        transaction(
            client: request.client, server: request.server, start: request.start, status: .unanswered,
            query: Self.text(request.request), bytesOut: request.bytesOut, bytesIn: request.bytesIn,
            fields: Self.fields(request.request, link), details: request.details, facts: request.facts)
    }

    private func transaction(
        client: FlowEndpoint, server: FlowEndpoint, start: Duration, latency: Duration? = nil,
        status: Transaction.Status = .ok, query: String?, response: String? = nil, bytesOut: Int = 0, bytesIn: Int = 0,
        fields: [TransactionField: [UInt8]] = [:], details: ProtocolDetails = ProtocolDetails(),
        facts: [ProtocolFacts] = []
    ) -> Transaction {
        Transaction(
            type: "dnp3", transport: transport, client: client, server: server, start: start, latency: latency,
            status: status, query: query, response: response, bytesOut: bytesOut, bytesIn: bytesIn, buffers: fields,
            details: details, facts: facts)
    }

    private mutating func expire(at now: Duration) -> [Transaction] {
        guard let oldest = pending.lruValue, now - oldest.lastSeen > Self.timeout else { return [] }
        return pending.removeAll { now - $0.lastSeen > Self.timeout }
            .map { unanswered($0, Link(master: $0.request.source, outstation: $0.request.destination)) }
    }

    /// Reports everything that still waits.
    mutating func flush() -> [Transaction] {
        defer { pending.removeAll() }
        return pending.values.sorted { $0.start < $1.start }
            .map { unanswered($0, Link(master: $0.request.source, outstation: $0.request.destination)) }
    }

    // MARK: Texts

    private static func text(_ message: DNP3Message) -> String {
        let station = message.function.isResponse ? message.source : message.destination
        return "\(message.function) outstation \(station)"
    }
    private static func answer(_ problems: [String]) -> String {
        problems.isEmpty ? "OK" : problems.joined(separator: ", ")
    }

    /// Why a device did not do all that it was asked to.
    private static func problems(of message: DNP3Message) -> [String] {
        var list = message.indications?.intersection(.refusals).names ?? []
        for object in message.objects.list {
            var failures = (object.relayCommands.map(\.status) + object.setPoints.map(\.status))
                .filter { $0.rawValue != 0 }.map(\.description)
            for file in object.files {
                switch file {
                case .status(_, _, let code), .blockStatus(_, _, let code):
                    if code != 0 { failures.append(DNP3FileStatus(rawValue: code).description) }
                default: break
                }
            }
            failures += object.securityErrors.map(\.description)
            for failure in failures where !list.contains(failure) { list.append(failure) }
        }
        return list
    }

    private static func fields(_ message: DNP3Message, _ link: Link) -> [TransactionField: [UInt8]] {
        [
            .dnp3Function: Array(message.function.description.utf8), .dnp3Master: Array(String(link.master).utf8),
            .dnp3Outstation: Array(String(link.outstation).utf8),
        ]
    }

    private static func facts(of message: DNP3Message, isRequest: Bool, at now: Duration) -> ProtocolFacts {
        var facts = ProtocolFacts()
        facts.add("function", message.function.description)
        facts.add("code", number: message.function.rawValue)
        facts.add("sequence", number: message.sequence)
        facts.add("indications", number: message.indications?.rawValue)
        facts.time = now
        facts.isFromClient = isRequest
        return facts
    }
}

extension ProtocolDetails {
    /// What a message of DNP3 is about: its objects, and the commands and files among them.
    fileprivate init(_ message: DNP3Message) {
        self.init()
        add("indication", message.indications?.names ?? [])
        func number(_ value: Double) -> String { Int64(exactly: value).map(String.init) ?? String(value) }
        func place(_ index: UInt32?) -> String { index.map { "\($0) " } ?? "" }
        for object in message.objects.list {
            add("object", "\(object.group):\(object.variation)")
            for command in object.relayCommands { add("command", "\(place(command.index))\(command.operation)") }
            for point in object.setPoints { add("command", "\(place(point.index))\(number(point.value))") }
            for file in object.files {
                switch file {
                case .login(let user, _): add("user", user)
                case .command(let name, _, _): add("file", name)
                case .description(let name, _, _): add("file", name)
                default: break
                }
            }
            // Attributes of the device, such as its maker.
            if object.group == 0 { add("device", object.texts) }
        }
    }
}

/// Reports the requests of a DNP3 connection with their answers, and what devices
/// report by themselves.
public struct DNP3ConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [20000]

    private let id: TCPConnectionID
    private var conversation = DNP3Conversation(transport: .tcp)

    public init(connection: TCPConnectionID) { id = connection }

    /// The checksum of the first header makes this certain.
    public static func matchesContent(_ data: Data) -> Bool { DNP3Frame.hasHeader(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            let isClient = side == .clientToServer
            return conversation.read(
                data, from: isClient ? id.client : id.server, to: isClient ? id.server : id.client, at: now)
        case .gap(let side, _):
            conversation.lose(from: side == .clientToServer ? id.client : id.server)
            return []
        case .closed: return conversation.flush()
        }
    }
}

/// A datagram of DNP3.
public struct DNP3Sample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let payload: Data
    /// The flow UID. Nil until a consumer stamps it from a `FlowTable`.
    public var uid: String?
}

extension DecodedSession {
    /// The packet's ``DNP3Sample``, on any port: the checksum of the first header makes it
    /// certain.
    public var dnp3Sample: DNP3Sample? { dnp3Sample(for: nil) }

    func dnp3Sample(for known: Identity?) -> DNP3Sample? {
        guard let payload = udp?.payload, DNP3Frame.hasHeader(payload), let identity = known ?? identity else { return nil }
        return DNP3Sample(
            flowKey: identity.key, sourceEndpoint: identity.source, destinationEndpoint: identity.destination,
            payload: Data(payload))
    }
}

/// Pairs the requests and answers of DNP3 over UDP.
public struct DNP3Tracker: Sendable {
    public struct Configuration: Sendable {
        /// Flows to follow at most.
        public var maxActiveFlows: Int

        public init(maxActiveFlows: Int = 10_000) { self.maxActiveFlows = max(1, maxActiveFlows) }
    }

    private struct Entry: Sendable {
        var conversation = DNP3Conversation(transport: .udp)
        var uid: String?
    }

    private static let idle = Duration.seconds(60)
    private let configuration: Configuration
    private var flows = LRUMap<FlowKey, Entry>()
    private var sweepClock = SweepClock()

    public init(configuration: Configuration = Configuration()) { self.configuration = configuration }

    public mutating func observe(_ sample: DNP3Sample, at now: Duration) -> [Transaction] {
        var out = expire(at: now)
        var entry = flows.remove(sample.flowKey) ?? Entry()
        if let uid = sample.uid, uid != entry.uid {
            // Another flow between the same ports.
            if entry.uid != nil {
                out += Self.flush(&entry)
                entry = Entry()
            }
            entry.uid = uid
        }
        if flows.count >= configuration.maxActiveFlows, var (_, evicted) = flows.popLRU() { out += Self.flush(&evicted) }
        out += Self.stamp(
            entry.conversation.read(
                sample.payload, from: sample.sourceEndpoint, to: sample.destinationEndpoint, at: now), entry.uid)
        flows.upsert(sample.flowKey, value: entry)
        return out
    }

    private static func stamp(_ transactions: [Transaction], _ uid: String?) -> [Transaction] {
        transactions.map {
            var copy = $0
            copy.uid = uid
            return copy
        }
    }
    private static func flush(_ entry: inout Entry) -> [Transaction] { stamp(entry.conversation.flush(), entry.uid) }

    /// Ends the flows that were silent for a minute, looking at most once a second.
    private mutating func expire(at now: Duration) -> [Transaction] {
        switch sweepClock.tick(at: now.secondsDouble, interval: 1, timeout: Self.idle.secondsDouble) {
        case .notDue: return []
        case .due: break
        case .rewound: flows.updateAll { $0.conversation.rewind(to: now) }
        }
        return flows.removeAll { now - $0.conversation.lastSeen > Self.idle }.flatMap {
            var entry = $0
            return Self.flush(&entry)
        }
    }

    /// Reports the requests that still wait for an answer.
    public mutating func flush(at now: Duration) -> [Transaction] {
        defer { flows.removeAll() }
        return flows.values.flatMap {
            var entry = $0
            return Self.flush(&entry)
        }.sorted { $0.start < $1.start }
    }
}
