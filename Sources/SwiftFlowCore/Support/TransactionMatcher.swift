import Foundation

/// What one message of a request and reply protocol means, without the
/// bytes it came in.
struct ProtocolMessage: Sendable, Equatable {
    enum Role: Sendable, Equatable {
        case request
        /// Nothing answers this message, so it is a transaction of its own.
        case report
        /// The peer works on the request and will answer later.
        case progress
        /// More of the same answer follows.
        case partialReply
        case reply
    }

    /// The type of the transaction, such as `sip`.
    var type: String
    var role: Role
    /// What a reply has in common with its request.
    var id: String
    /// Tells a new request from a copy of the one before it with the same
    /// `id`. In a reply, tells it from a copy of the reply before it.
    var instance = ""
    var text: String?
    var isError = false
    var fields: [TransactionField: [UInt8]] = [:]
    /// More facts. A transaction has those of all its messages.
    var details = ProtocolDetails()
    /// How much a request with an answer in parts has returned. The text
    /// then tells the unit, such as `bytes`.
    var count: Int?
    /// How long to wait for an answer after the last sign of the request.
    var timeout: Duration = .seconds(10)
    /// The same conversation can go through different addresses, as when a
    /// DHCP server answers a broadcast.
    var ignoresAddresses = false
    /// Keep the request for a while after its answer. Copies of either are
    /// then recognized.
    var isRemembered = false
    /// Further replies are notifications about the request.
    var isSubscription = false
    /// Report a reply even if its request is unknown.
    var isReportedAlone = true

    mutating func set(_ field: TransactionField, _ value: String?) {
        if let value, !value.isEmpty { fields[field] = Array(value.utf8) }
    }
}

/// Where a message was seen.
struct MessagePlace: Sendable {
    var transport: TransportProtocol
    var source: FlowEndpoint
    var destination: FlowEndpoint
    var bytes: Int
    var uid: String?
}

/// Pairs requests with replies by an identifier in both.
struct TransactionMatcher: Sendable {
    private struct Key: Hashable, Sendable {
        /// The side that asked, then the other. Both can ask.
        let endpoints: [FlowEndpoint]
        let id: String
    }

    private struct Entry: Sendable {
        var request: ProtocolMessage
        var place: MessagePlace
        let start: Duration
        var lastSeen: Duration
        var bytesOut: Int
        var bytesIn = 0
        var count = 0
        var isAnswered = false
        var lastReply: String?

        func isExpired(at now: Duration) -> Bool { now - lastSeen > request.timeout }
    }

    private let maxPending: Int
    private var pending = LRUMap<Key, Entry>()
    private var sweepClock = SweepClock()

    init(maxPending: Int) { self.maxPending = max(1, maxPending) }

    private static func key(_ message: ProtocolMessage, _ place: MessagePlace) -> Key {
        if message.ignoresAddresses { return Key(endpoints: [], id: message.id) }
        switch message.role {
        case .request, .report: return Key(endpoints: [place.source, place.destination], id: message.id)
        case .progress, .partialReply, .reply:
            return Key(endpoints: [place.destination, place.source], id: message.id)
        }
    }

    mutating func observe(_ message: ProtocolMessage, _ place: MessagePlace, at now: Duration) -> [Transaction] {
        let key = Self.key(message, place)
        switch message.role {
        case .report:
            return [
                Transaction(
                    type: message.type, transport: place.transport, client: place.source,
                    server: place.destination, start: now, latency: nil,
                    status: message.isError ? .error : .ok, query: message.text, response: nil,
                    bytesOut: place.bytes, bytesIn: 0, uid: place.uid, buffers: message.fields, details: message.details)
            ]
        case .request: return noteRequest(message, place, key, at: now)
        case .progress:
            pending.modify(key) {
                $0.lastSeen = max($0.lastSeen, now)
                $0.request.details.add(message.details)
            }
            return []
        case .partialReply:
            pending.modify(key) {
                $0.lastSeen = max($0.lastSeen, now)
                $0.bytesIn += place.bytes
                $0.count += message.count ?? 0
                $0.request.details.add(message.details)
            }
            return []
        case .reply: return noteReply(message, place, key, at: now)
        }
    }

    private mutating func noteRequest(
        _ message: ProtocolMessage, _ place: MessagePlace, _ key: Key, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        if var earlier = pending.remove(key) {
            if message.isRemembered, earlier.request.instance == message.instance, !earlier.isExpired(at: now) {
                earlier.bytesOut += place.bytes
                earlier.lastSeen = max(earlier.lastSeen, now)
                pending.upsert(key, value: earlier)
                return out
            }
            if !earlier.isAnswered { out.append(Self.unanswered(earlier)) }
        }
        if pending.count >= maxPending, let evicted = pending.popLRU(), !evicted.value.isAnswered {
            out.append(Self.unanswered(evicted.value))
        }
        pending.upsert(
            key, value: Entry(request: message, place: place, start: now, lastSeen: now, bytesOut: place.bytes))
        return out
    }

    private mutating func noteReply(
        _ message: ProtocolMessage, _ place: MessagePlace, _ key: Key, at now: Duration
    ) -> [Transaction] {
        guard var entry = pending.remove(key) else {
            guard message.isReportedAlone else { return [] }
            return [
                Transaction(
                    type: message.type, transport: place.transport, client: place.destination,
                    server: place.source, start: now, latency: nil, status: .unmatched, query: nil,
                    response: Self.text(message, before: 0), bytesOut: 0, bytesIn: place.bytes,
                    uid: place.uid, buffers: message.fields, details: message.details)
            ]
        }
        entry.lastSeen = max(entry.lastSeen, now)
        let isCopy = entry.isAnswered && (!message.isSubscription || entry.lastReply == message.instance)
        let isNotice = entry.isAnswered
        entry.lastReply = message.instance
        entry.isAnswered = true
        if entry.request.isRemembered { pending.upsert(key, value: entry) }
        if isCopy { return [] }
        entry.request.details.add(message.details)
        let start = isNotice ? now : min(entry.start, now)
        return [
            Transaction(
                type: entry.request.type, transport: entry.place.transport, client: entry.place.source,
                server: entry.place.destination, start: start, latency: isNotice ? nil : now - start,
                status: message.isError ? .error : .ok,
                query: isNotice ? entry.request.noticeText : entry.request.text,
                response: Self.text(message, before: entry.count), bytesOut: isNotice ? 0 : entry.bytesOut,
                bytesIn: entry.bytesIn + place.bytes, uid: entry.place.uid,
                buffers: entry.request.fields.merging(message.fields) { $1 }, details: entry.request.details)
        ]
    }

    private static func text(_ message: ProtocolMessage, before count: Int) -> String? {
        guard let own = message.count else { return message.text }
        return "\(count + own) \(message.text ?? "")"
    }

    private static func unanswered(_ entry: Entry) -> Transaction {
        Transaction(
            type: entry.request.type, transport: entry.place.transport, client: entry.place.source,
            server: entry.place.destination, start: entry.start, latency: nil, status: .unanswered,
            query: entry.request.text, response: nil, bytesOut: entry.bytesOut, bytesIn: entry.bytesIn,
            uid: entry.place.uid, buffers: entry.request.fields, details: entry.request.details)
    }

    /// Reports requests that timed out, scanning at most once a second.
    mutating func expire(at now: Duration) -> [Transaction] {
        switch sweepClock.tick(at: now.secondsDouble, interval: 1, timeout: 60) {
        case .notDue: return []
        case .due: break
        case .rewound: pending.updateAll { $0.lastSeen = min($0.lastSeen, now) }
        }
        guard !pending.isEmpty else { return [] }
        return pending.removeAll { $0.isExpired(at: now) }.filter { !$0.isAnswered }.map(Self.unanswered)
    }

    /// Reports everything that still waits.
    mutating func flush() -> [Transaction] {
        defer { pending.removeAll() }
        return pending.values.filter { !$0.isAnswered }.sorted { $0.start < $1.start }.map(Self.unanswered)
    }
}

extension ProtocolMessage {
    /// A CoAP notification about `GET /door` is `NOTIFY /door`.
    fileprivate var noticeText: String? {
        text.map { text in
            guard let space = text.firstIndex(of: " ") else { return text }
            return "NOTIFY" + text[space...]
        }
    }
}
