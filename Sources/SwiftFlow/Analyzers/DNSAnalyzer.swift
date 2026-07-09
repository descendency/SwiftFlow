import Foundation
import SwiftPacket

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

    public init(
        flowKey: FlowKey,
        sourceEndpoint: FlowEndpoint,
        message: DNSMessageView,
        bytes: Int
    ) {
        self.flowKey = flowKey
        self.sourceEndpoint = sourceEndpoint
        self.message = message
        self.bytes = bytes
    }
}

extension DecodedSession {
    /// The DNS sample of the current packet, or nil when it carries no DNS
    /// layer (or no IP layer to key it by) — one more view served by the
    /// single decode. Type mnemonics ("A", RFC 3597 `TYPEn`), rcode names
    /// ("NOERROR", "NXDOMAIN"), and rdata rendering all come from
    /// SwiftPacket's DNS layer; this is the seam where its types stop.
    public var dnsSample: DNSSample? {
        guard let dns = layer(DNS.self), let key = flowKey,
            let source = sourceEndpoint
        else { return nil }

        let questionSummary = dns.questions.first.map { question in
            "\(question.typeName) \(question.name)"
        }
        var responseSummary: String?
        var isError = false
        var answers: [DNSAnswer] = []
        if dns.isResponse {
            responseSummary = "\(dns.responseCodeName), \(dns.answers.count) answer(s)"
            isError = dns.responseCode != 0
            answers = dns.answers.map {
                DNSAnswer(
                    name: $0.name,
                    typeName: $0.typeName,
                    rdata: $0.rdataDescription,
                    ttl: $0.ttl
                )
            }
        }

        return DNSSample(
            flowKey: key,
            sourceEndpoint: source,
            message: DNSMessageView(
                transactionID: dns.id,
                isResponse: dns.isResponse,
                questionSummary: questionSummary,
                queryName: dns.questions.first?.name,
                responseSummary: responseSummary,
                isError: isError,
                answers: answers
            ),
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
///   time, so latency measures from the first attempt.
public struct DNSTransactionTracker: Sendable {
    public struct Configuration: Sendable {
        /// A query unanswered for this long is emitted as `.unanswered`.
        public var timeout: Duration

        public init(timeout: Duration = .seconds(10)) {
            self.timeout = timeout
        }
    }

    private struct Key: Hashable {
        let flow: FlowKey
        let id: UInt16
    }

    private struct Pending {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let transport: TransportProtocol
        let query: String?
        let queryName: String?
        var bytesOut: Int
        let requestTime: Duration
    }

    private let configuration: Configuration
    private var pending: [Key: Pending] = [:]

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Queries currently awaiting a response.
    public var pendingCount: Int {
        pending.count
    }

    public mutating func observe(
        _ sample: DNSSample,
        at now: Duration
    ) -> [Transaction] {
        var events = sweepExpired(at: now)
        let key = Key(flow: sample.flowKey, id: sample.message.transactionID)

        if sample.message.isResponse {
            if let request = pending.removeValue(forKey: key) {
                events.append(completedEvent(request: request, response: sample, at: now))
            } else {
                events.append(unmatchedEvent(response: sample, at: now))
            }
        } else {
            if var request = pending[key] {
                // Retransmission: accumulate bytes, keep first timestamp.
                request.bytesOut += sample.bytes
                pending[key] = request
            } else {
                let responder =
                    sample.flowKey.a == sample.sourceEndpoint
                    ? sample.flowKey.b
                    : sample.flowKey.a
                pending[key] = Pending(
                    client: sample.sourceEndpoint,
                    server: responder,
                    transport: sample.flowKey.transport,
                    query: sample.message.questionSummary,
                    queryName: sample.message.queryName,
                    bytesOut: sample.bytes,
                    requestTime: now
                )
            }
        }
        return events
    }

    /// Emits `.unanswered` for everything still pending (end of capture).
    public mutating func flush(at now: Duration) -> [Transaction] {
        let events = pending.values
            .map(unansweredEvent(request:))
            .sorted { $0.start < $1.start }
        pending.removeAll()
        return events
    }

    private mutating func sweepExpired(at now: Duration) -> [Transaction] {
        let expiredKeys = pending.filter {
            now - $0.value.requestTime > configuration.timeout
        }.keys

        var events: [Transaction] = []
        for key in expiredKeys {
            if let request = pending.removeValue(forKey: key) {
                events.append(unansweredEvent(request: request))
            }
        }
        return events.sorted { $0.start < $1.start }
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
            latency: now - request.requestTime,
            status: response.message.isError ? .error : .ok,
            query: request.query,
            response: response.message.responseSummary,
            bytesOut: request.bytesOut,
            bytesIn: response.bytes,
            buffers: queryBuffer(request.queryName)
        )
        event.dnsAnswers = response.message.answers
        return event
    }

    private func unansweredEvent(request: Pending) -> Transaction {
        Transaction(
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
            buffers: queryBuffer(request.queryName)
        )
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
            buffers: queryBuffer(response.message.queryName)
        )
        event.dnsAnswers = response.message.answers
        return event
    }
}
