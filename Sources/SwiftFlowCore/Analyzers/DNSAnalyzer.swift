import Foundation
import SwiftPacketCore

/// The DNS facts SwiftFlow's correlator needs, decoupled from SwiftPacket's
/// DNS type so the transaction tracker (and its consumers) stay neutral.
public struct DNSMessageView: Sendable {
    public let transactionID: UInt16
    public let isResponse: Bool
    /// "A example.com" — first question's type and name.
    public let questionSummary: String?
    /// The raw queried name ("example.com"), for the `.dnsQuery` detection
    /// buffer — no qtype prefix.
    public let queryName: String?
    /// "NOERROR, 1 answer(s)" — responses only.
    public let responseSummary: String?
    /// True when a response's code indicates failure (non-NOERROR).
    public let isError: Bool
    /// Structured answer records — responses only.
    public let answers: [DNSAnswer]
    /// Flags, EDNS options and the types of the other records.
    public var details = ProtocolDetails()
    /// The header and the first question.
    public var header: DNSHeader?
    /// Every host of the network got the question, and the one that knows answers from its own address.
    var isBroadcast = false

    public init(
        transactionID: UInt16,
        isResponse: Bool,
        questionSummary: String?,
        queryName: String? = nil,
        responseSummary: String?,
        isError: Bool,
        answers: [DNSAnswer] = []
    ) {
        self.transactionID = transactionID
        self.isResponse = isResponse
        self.questionSummary = questionSummary
        self.queryName = queryName
        self.responseSummary = responseSummary
        self.isError = isError
        self.answers = answers
    }
}

/// The transaction-relevant facts from one DNS packet.
public struct DNSSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let message: DNSMessageView
    public let bytes: Int
    /// The UID of the flow the packet belongs to, when known. A transaction can
    /// outlive its flow record, so the UID is taken when the packet arrives.
    public var uid: String?

    public init(
        flowKey: FlowKey,
        sourceEndpoint: FlowEndpoint,
        message: DNSMessageView,
        bytes: Int,
        uid: String? = nil
    ) {
        self.flowKey = flowKey
        self.sourceEndpoint = sourceEndpoint
        self.message = message
        self.bytes = bytes
        self.uid = uid
    }
}

extension DNSMessageView {
    /// Converts SwiftPacket's decoded `DNS` layer into SwiftFlow's neutral
    /// `DNSMessageView`, using `extendedResponseCode` so EDNS0 errors (like
    /// `BADVERS`, RCODE 16) are classified accurately.
    init(dns: DNS, transactionID: UInt16? = nil) {
        // The root has no labels, and is written as a dot.
        let queryName = dns.questions.first.map { $0.name.isEmpty ? "." : $0.name }
        let questionSummary = dns.questions.first.map { question in
            "\(DNSNames.type(question.type)) \(queryName ?? "")"
        }
        var responseSummary: String?
        var isError = false
        var answers: [DNSAnswer] = []
        if dns.isResponse {
            responseSummary = "\(DNSNames.responseCode(dns.extendedResponseCode)), \(dns.answers.count) answer(s)"
            isError = dns.extendedResponseCode != 0
            answers = dns.answers.map { record in
                var answer = DNSAnswer(
                    name: record.name.isEmpty ? "." : record.name,
                    typeName: DNSNames.type(record.type),
                    rdata: record.rdataDescription,
                    ttl: record.ttl
                )
                if answer.rdata == "\(record.rdata.count) bytes" { answer.bytes = [UInt8](record.rdata) }
                return answer
            }
        }
        self.init(
            transactionID: transactionID ?? dns.id,
            isResponse: dns.isResponse,
            questionSummary: questionSummary,
            queryName: queryName,
            responseSummary: responseSummary,
            isError: isError,
            answers: answers
        )
        details = ProtocolDetails(dns: dns)
        let question = dns.questions.first
        header = DNSHeader(
            id: self.transactionID, opcode: dns.opcode, queryType: question?.type,
            queryClass: question?.recordClass, responseCode: dns.isResponse ? UInt16(dns.extendedResponseCode) : nil,
            isAuthoritative: dns.isResponse && dns.authoritativeAnswer, isTruncated: dns.truncated,
            isRecursionDesired: dns.recursionDesired, isRecursionAvailable: dns.isResponse && dns.recursionAvailable,
            reserved: (dns.authenticData ? 2 : 0) | (dns.checkingDisabled ? 1 : 0),
            recordCount: dns.answers.count + dns.authorities.count + dns.additionals.count)
    }
}

extension ProtocolDetails {
    init(dns: DNS) {
        self.init()
        if dns.opcode != 0 {
            let name = DNSNames.operation(dns.opcode)
            add("opcode", name)
        }
        // One text takes less space than a list.
        var flags = ""
        for (isSet, name) in [
            (dns.isResponse && dns.authoritativeAnswer, "AA"), (dns.truncated, "TC"), (dns.recursionDesired, "RD"),
            (dns.isResponse && dns.recursionAvailable, "RA"), (dns.authenticData, "AD"),
            (dns.checkingDisabled, "CD"),
        ] where isSet { flags += flags.isEmpty ? name : " " + name }
        add("flags", flags)
        if let question = dns.questions.first, question.recordClass != 1 {
            switch question.recordClass & 0x7FFF {
            case 1: add("class", "IN unicast")  // RFC 6762 §5.4
            case 3: add("class", "CH")
            case 4: add("class", "HS")
            case 254: add("class", "NONE")
            case 255: add("class", "ANY")
            default: add("class", "CLASS\(question.recordClass)")
            }
        }
        for record in dns.authorities.prefix(64) { add("authority", DNSNames.type(record.type)) }
        for record in dns.additionals.prefix(64) where record.type != 41 {
            add("additional", DNSNames.type(record.type))
        }
        guard !dns.additionals.isEmpty, let extensions = dns.edns0 else { return }
        add("edns", "size \(extensions.udpPayloadSize)")
        if extensions.dnssecOK { add("edns", "do") }
        for option in extensions.options {
            switch option {
            case .nameServerIdentifier: add("edns", "nsid")
            case let .clientSubnet(family, source, _, address):
                var bytes = [UInt8](address.prefix(family == 1 ? 4 : 16))
                bytes += Array(repeating: 0, count: (family == 1 ? 4 : 16) - bytes.count)
                let text =
                    family == 1
                    ? IPv4Address(Data(bytes))?.description ?? "" : IPv6Address(bytes)?.description ?? ""
                add("edns", "subnet \(text)/\(source)")
            case .cookie: add("edns", "cookie")
            case .keepalive: add("edns", "keepalive")
            case .padding: add("edns", "padding")
            case .extendedError(let code, let text): add("edns", text.isEmpty ? "error \(code)" : "error \(code) \(text)")
            case .other(let code, _): add("edns", "option \(code)")
            }
        }
    }
}

extension DecodedSession {
    /// The DNS sample of the current packet, or nil when it carries no DNS
    /// layer (or no IP layer to key it by) — one more view served by the
    /// single decode. Type mnemonics ("A", RFC 3597 `TYPEn`), rcode names
    /// ("NOERROR", "NXDOMAIN", EDNS0 "BADVERS"), and rdata rendering all come
    /// from SwiftPacket's DNS layer; this is the seam where its types stop.
    public var dnsSample: DNSSample? { dnsSample(for: nil) }

    /// ``dnsSample`` reusing an already computed identity.
    func dnsSample(for known: Identity?) -> DNSSample? {
        guard hasOverflowLayers, let dns = overflowLayer(DNS.self), let identity = known ?? identity else { return nil }
        let isNetBIOS = identity.source.port == DNSMessageView.netBIOSPort || identity.destination.port == DNSMessageView.netBIOSPort
        // The server of names only asks for more time.
        if isNetBIOS, dns.opcode == 7 { return nil }

        return DNSSample(
            flowKey: identity.key,
            sourceEndpoint: identity.source,
            message: isNetBIOS ? DNSMessageView(netBIOS: dns) : DNSMessageView(dns: dns),
            bytes: byteCount
        )
    }
}

/// Extracts structured fields from the DNS analyzer's summary strings. The
/// producer (``DecodedSession/dnsSample``) formats them as
/// `"<QTYPE> <name>"` and `"<RCODE>, <n> answer(s)"`, so parsing here is
/// reliable — both ends are this library's. Renderers (Zeek `dns.log`, EVE)
/// use these instead of re-deriving them.
public enum DNSSummaryFields {
    /// "A example.com" → "A".
    public static func queryType(fromQuerySummary summary: String?) -> String? {
        guard let summary, let space = summary.firstIndex(of: " ") else { return nil }
        return String(summary[..<space])
    }

    /// "NOERROR, 1 answer(s)" → "NOERROR".
    public static func responseCode(fromResponseSummary summary: String?) -> String? {
        guard let summary else { return nil }
        guard let comma = summary.firstIndex(of: ",") else { return summary }
        return String(summary[..<comma])
    }
}

/// Correlates DNS queries with responses by (bidirectional 5-tuple,
/// transaction ID) and emits ``Transaction``s.
///
/// A pure value type driven by injected timestamps, so timeout behavior is
/// deterministically testable; the pending table is bounded by the timeout
/// sweep.
///
/// Semantics:
/// - Query then matching response → one `.ok` or `.error` event with
///   request→response latency.
/// - Query with no response within the timeout → `.unanswered` (swept when
///   later traffic arrives, or at flush).
/// - Response with no pending query → `.unmatched`.
/// - A retransmitted query adds to `bytesOut` but keeps the original request
///   time, so latency measures from the first attempt. The answers to its
///   other copies are part of the same transaction and emit nothing.
/// - Queries that share a transaction ID but ask different questions are
///   different queries, and a response answers the one it repeats.
public struct DNSTransactionTracker: Sendable {
    public struct Configuration: Sendable {
        /// A query unanswered for this long is emitted as `.unanswered`.
        public var timeout: Duration
        /// Hard upper bound on concurrently pending DNS queries; when reached,
        /// the oldest pending query is evicted as `.unanswered`.
        public var maxPendingQueries: Int
        /// Minimum capture-time interval between timeout sweeps. A sweep takes
        /// time in proportion to the queries it expires.
        public var sweepInterval: Duration

        public init(
            timeout: Duration = .seconds(10),
            maxPendingQueries: Int = 100_000,
            sweepInterval: Duration = .seconds(1)
        ) {
            self.timeout = timeout
            self.maxPendingQueries = max(1, maxPendingQueries)
            self.sweepInterval = sweepInterval
        }
    }

    private struct Key: Hashable, Sendable {
        let flow: FlowKey
        let id: UInt16
        /// Zero, or for a query sent while another with the same ID was
        /// pending, a hash of its question.
        var question: UInt32 = 0
    }

    private struct Pending: Sendable {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let transport: TransportProtocol
        let query: String?
        let queryName: String?
        let uid: String?
        let details: ProtocolDetails
        let header: DNSHeader?
        var bytesOut: Int
        /// When the query was first sent or, once answered, the last answer.
        var requestTime: Duration
        /// Responses still expected: one per copy sent.
        var expectedResponses = 1
        /// Whether the transaction was already emitted.
        var isAnswered = false
        /// Whether this entry's key has a question hash.
        var isHashed = false
        /// The host that answered a broadcast.
        var answeredBy: FlowEndpoint?

        func asks(_ question: String?) -> Bool {
            guard let query, let question else { return true }
            return query == question || query.lowercased() == question.lowercased()
        }
    }

    private let configuration: Configuration
    /// Queries awaiting a response, newest first.
    private var pending = LRUMap<Key, Pending>()
    /// Entries of `pending` that were answered and only await more responses.
    private var answeredCount = 0
    /// Entries of `pending` whose key has a question hash.
    private var hashedCount = 0
    private var sweepClock = SweepClock()
    /// The last queries that went to every host, by who asked.
    private var broadcasts = LRUMap<BroadcastKey, Key>()
    private struct BroadcastKey: Hashable, Sendable {
        let client: FlowEndpoint
        let id: UInt16
    }

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Queries currently awaiting a response.
    public var pendingCount: Int {
        pending.count - answeredCount
    }

    public mutating func observe(
        _ sample: DNSSample,
        at now: Duration
    ) -> [Transaction] {
        var events = sweepExpiredIfDue(at: now)
        let question = sample.message.questionSummary
        let key = findKey(for: sample) ?? broadcastKey(for: sample)

        if sample.message.isResponse {
            guard let key, var request = remove(key) else {
                events.append(unmatchedEvent(response: sample, at: now))
                return events
            }
            if !request.isAnswered {
                if request.server != sample.sourceEndpoint { request.answeredBy = sample.sourceEndpoint }
                events.append(completedEvent(request: request, response: sample, at: now))
            }
            // A zone transfer is one answer in any number of messages.
            let isTransfer =
                request.transport == .tcp
                && (request.query?.hasPrefix("AXFR ") == true
                    || request.query?.hasPrefix("IXFR ") == true)
            if !isTransfer { request.expectedResponses -= 1 }
            if request.expectedResponses > 0 {
                request.isAnswered = true
                request.requestTime = now
                insert(request, for: key)
            }
            return events
        }

        if let key, pending[key]?.isAnswered == false {
            // Retransmission: accumulate bytes, keep first timestamp.
            pending.modify(key) {
                $0.bytesOut += sample.bytes
                $0.expectedResponses += 1
            }
            return events
        }
        if let key { _ = remove(key) }
        while pending.count >= configuration.maxPendingQueries, let oldest = pending.popLRU() {
            events += unanswered(removed: [oldest.value])
        }
        var newKey = Key(flow: sample.flowKey, id: sample.message.transactionID)
        if pending.contains(newKey) { newKey.question = Self.hash(question) }
        if sample.message.isBroadcast {
            if broadcasts.count >= 4096 { _ = broadcasts.popLRU() }
            broadcasts.upsert(BroadcastKey(client: sample.sourceEndpoint, id: sample.message.transactionID), value: newKey)
        }
        let responder =
            sample.flowKey.a == sample.sourceEndpoint ? sample.flowKey.b : sample.flowKey.a
        insert(
            Pending(
                client: sample.sourceEndpoint,
                server: responder,
                transport: sample.flowKey.transport,
                query: question,
                queryName: sample.message.queryName,
                uid: sample.uid,
                details: sample.message.details,
                header: sample.message.header,
                bytesOut: sample.bytes,
                requestTime: now),
            for: newKey)
        return events
    }

    /// The key of the pending query that `sample` repeats or answers.
    private func findKey(for sample: DNSSample) -> Key? {
        var key = Key(flow: sample.flowKey, id: sample.message.transactionID)
        let question = sample.message.questionSummary
        if let candidate = pending[key], candidate.asks(question) { return key }
        guard hashedCount > 0, question != nil else { return nil }
        key.question = Self.hash(question)
        return pending.contains(key) ? key : nil
    }

    /// The key of a pending broadcast that `sample` answers.
    private func broadcastKey(for sample: DNSSample) -> Key? {
        guard !broadcasts.isEmpty, sample.message.isResponse else { return nil }
        let client = sample.flowKey.a == sample.sourceEndpoint ? sample.flowKey.b : sample.flowKey.a
        guard let key = broadcasts[BroadcastKey(client: client, id: sample.message.transactionID)], let request = pending[key],
            request.asks(sample.message.questionSummary)
        else { return nil }
        return key
    }

    private mutating func insert(_ request: Pending, for key: Key) {
        var request = request
        request.isHashed = key.question != 0
        pending.upsert(key, value: request)
        if request.isAnswered { answeredCount += 1 }
        if request.isHashed { hashedCount += 1 }
    }

    private mutating func remove(_ key: Key) -> Pending? {
        guard let request = pending.remove(key) else { return nil }
        noteRemoval(request)
        return request
    }

    private mutating func noteRemoval(_ request: Pending) {
        if request.isAnswered { answeredCount -= 1 }
        if request.isHashed { hashedCount -= 1 }
    }

    /// Reports the entries among `removed` that got no response.
    private mutating func unanswered(removed: [Pending]) -> [Transaction] {
        var events: [Transaction] = []
        for request in removed {
            noteRemoval(request)
            if !request.isAnswered { events.append(unansweredEvent(request: request)) }
        }
        return events.sorted { $0.start < $1.start }
    }

    /// Case-insensitive, since resolvers vary the case of names they send.
    /// Never zero.
    private static func hash(_ question: String?) -> UInt32 {
        var hash: UInt32 = 0x811C_9DC5
        for byte in (question ?? "").utf8 {
            let isUppercase = byte >= 0x41 && byte <= 0x5A
            hash = (hash ^ UInt32(isUppercase ? byte | 0x20 : byte)) &* 0x0100_0193
        }
        return hash | 1
    }

    /// Expires queries unanswered longer than `timeout` as of `now`. Useful
    /// for driving timeout sweeps on quiet live captures.
    public mutating func expireIdle(at now: Duration) -> [Transaction] {
        sweepClock.noteSweep(at: now.secondsDouble)
        return sweepExpired(at: now)
    }

    /// Emits `.unanswered` for everything still pending (end of capture).
    public mutating func flush(at now: Duration) -> [Transaction] {
        let remaining = pending.values
        pending.removeAll()
        return unanswered(removed: remaining)
    }

    private mutating func sweepExpiredIfDue(at now: Duration) -> [Transaction] {
        let cadence = min(configuration.sweepInterval, configuration.timeout)
        switch sweepClock.tick(
            at: now.secondsDouble, interval: cadence.secondsDouble,
            timeout: configuration.timeout.secondsDouble)
        {
        case .notDue: return []
        case .due: break
        case .rewound: pending.updateAll { $0.requestTime = min($0.requestTime, now) }
        }
        return sweepExpired(at: now)
    }

    private mutating func sweepExpired(at now: Duration) -> [Transaction] {
        let timeout = configuration.timeout.secondsDouble
        let disorder = sweepClock.disorder(sweepingAt: now.secondsDouble, horizon: timeout)
        let expired = pending.removeIdle(longerThan: timeout, disorder: disorder) {
            (now - $0.requestTime).secondsDouble
        }
        return unanswered(removed: expired)
    }

    /// The `.dnsQuery` detection buffer for an emitted event.
    private func queryBuffer(_ name: String?) -> [TransactionField: [UInt8]] {
        guard let name, !name.isEmpty else { return [:] }
        return [.dnsQuery: Array(name.utf8)]
    }

    private func completedEvent(
        request: Pending,
        response: DNSSample,
        at now: Duration
    ) -> Transaction {
        var event = Transaction(
            type: "dns",
            transport: response.flowKey.transport,
            client: request.client,
            server: request.server,
            start: request.requestTime,
            latency: max(.zero, now - request.requestTime),
            status: response.message.isError ? .error : .ok,
            query: request.query,
            response: response.message.responseSummary,
            bytesOut: request.bytesOut,
            bytesIn: response.bytes,
            uid: request.uid,
            buffers: queryBuffer(request.queryName),
            details: request.details.adding(response.message.details)
        )
        if let host = request.answeredBy { event.details.add("answeredBy", "\(host.address)") }
        event.dnsAnswers = response.message.answers
        var header = response.message.header
        if let query = request.header, query.queryType != nil {
            header?.queryType = query.queryType
            header?.queryClass = query.queryClass
        }
        event.dnsHeader = header
        return event
    }

    private func unansweredEvent(request: Pending) -> Transaction {
        var event = Transaction(
            type: "dns",
            transport: request.transport,
            client: request.client,
            server: request.server,
            start: request.requestTime,
            latency: nil,
            status: .unanswered,
            query: request.query,
            response: nil,
            bytesOut: request.bytesOut,
            bytesIn: 0,
            uid: request.uid,
            buffers: queryBuffer(request.queryName),
            details: request.details
        )
        event.dnsHeader = request.header
        return event
    }

    private func unmatchedEvent(
        response: DNSSample,
        at now: Duration
    ) -> Transaction {
        // The response's destination is the client we never saw ask.
        let client =
            response.flowKey.a == response.sourceEndpoint
            ? response.flowKey.b
            : response.flowKey.a
        var event = Transaction(
            type: "dns",
            transport: response.flowKey.transport,
            client: client,
            server: response.sourceEndpoint,
            start: now,
            latency: nil,
            status: .unmatched,
            query: response.message.questionSummary,
            response: response.message.responseSummary,
            bytesOut: 0,
            bytesIn: response.bytes,
            uid: response.uid,
            buffers: queryBuffer(response.message.queryName),
            details: response.message.details
        )
        event.dnsAnswers = response.message.answers
        event.dnsHeader = response.message.header
        return event
    }
}

/// Per-connection DNS-over-TCP analyzer (RFC 1035 §4.2.2: 2-byte big-endian
/// length-prefixed DNS messages over TCP).
///
/// Uses SwiftPacket's stateless ``DNSTCPFramer`` to extract complete messages
/// from each reassembled TCP direction and correlates queries with responses
/// via ``DNSTransactionTracker``, emitting the exact same `dns`
/// ``Transaction`` schema (with `transport == .tcp`) as UDP DNS.
public struct DNSTCPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [53]

    private struct DirectionBuffer: Sendable {
        private var bytes = ByteQueue()
        /// Maximum single DNS-over-TCP frame is 2 + 65,535 bytes.
        private let maxBuffered = 1 << 17

        mutating func append(_ data: Data) -> [(DNS, Int)] {
            bytes.append(data)
            var messages: [(DNS, Int)] = []
            while bytes.count >= 2 {
                do {
                    switch try DNSTCPFramer.parse(bytes.unread) {
                    case .incomplete:
                        if bytes.count > maxBuffered { reset() }
                        return messages
                    case let .message(dns, consumed):
                        bytes.removeFirst(consumed)
                        messages.append((dns, consumed))
                    }
                } catch {
                    // Skip a message that does not parse: its length is known.
                    let unread = bytes.unread
                    let start = unread.startIndex
                    bytes.removeFirst(2 + (Int(unread[start]) << 8 | Int(unread[start + 1])))
                }
            }
            return messages
        }

        mutating func reset() { bytes.removeAll() }
    }

    private let id: TCPConnectionID
    private let flowKey: FlowKey
    private var clientBuffer = DirectionBuffer()
    private var serverBuffer = DirectionBuffer()
    private var tracker = DNSTransactionTracker()

    public init(connection: TCPConnectionID) {
        self.id = connection
        self.flowKey = FlowKey(transport: .tcp, between: connection.client, and: connection.server)
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            return ingest(
                clientBuffer.append(data), from: id.client, at: now)
        case .data(.serverToClient, let data):
            return ingest(
                serverBuffer.append(data), from: id.server, at: now)
        case .gap(.clientToServer, _):
            clientBuffer.reset()
            return []
        case .gap(.serverToClient, _):
            serverBuffer.reset()
            return []
        case .closed:
            clientBuffer.reset()
            serverBuffer.reset()
            return tracker.flush(at: now)
        }
    }

    private mutating func ingest(
        _ frames: [(DNS, Int)], from source: FlowEndpoint, at now: Duration
    ) -> [Transaction] {
        var events: [Transaction] = []
        for (dns, consumed) in frames {
            let sample = DNSSample(
                flowKey: flowKey,
                sourceEndpoint: source,
                message: DNSMessageView(dns: dns),
                bytes: consumed
            )
            events += tracker.observe(sample, at: now)
        }
        return events
    }
}
