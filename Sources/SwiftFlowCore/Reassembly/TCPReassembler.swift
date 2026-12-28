import Foundation

/// The stateful TCP stream layer: tracks connections by canonical 5-tuple,
/// identifies the client (SYN sender), reassembles both directions into
/// ordered byte streams, and emits ``TCPStreamEvent`` lifecycle + data
/// events.
///
/// Uses an O(1) LRU table for connection tracking and eviction, supports
/// configurable ``TCPOverlapPolicy`` (`.firstWins` default, `.lastWins`), and
/// runs entirely on injected packet timestamps for deterministic replay.
public struct TCPReassembler: Sendable {
    public struct Configuration: Sendable {
        /// Close a connection with no packets for this long.
        public var idleTimeout: Duration
        /// Per-direction cap on out-of-order bytes before the earliest gap is
        /// abandoned (bounds memory against capture loss).
        public var maxBufferedBytesPerStream: Int
        /// Hard upper bound on concurrently tracked connections; when reached,
        /// the least-recently-active connection is evicted in O(1) as timed out.
        public var maxActiveConnections: Int
        /// Minimum capture-time interval between idle-expiry sweeps. A sweep
        /// takes time in proportion to the connections it expires.
        public var sweepInterval: Duration
        /// How long after a FIN/RST close to absorb trailing ACKs, duplicate
        /// FINs, and retransmissions on the same 4-tuple instead of opening a
        /// ghost connection. A fresh SYN, or data past the final sequence,
        /// immediately starts a new connection.
        public var closeLinger: Duration
        /// Policy for resolving overlapping out-of-order TCP segments
        /// (default `.firstWins`).
        public var overlapPolicy: TCPOverlapPolicy

        public init(
            idleTimeout: Duration = .seconds(60),
            maxBufferedBytesPerStream: Int = 1 << 20,
            maxActiveConnections: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            closeLinger: Duration = .seconds(5),
            overlapPolicy: TCPOverlapPolicy = .firstWins
        ) {
            self.idleTimeout = idleTimeout
            self.maxBufferedBytesPerStream = maxBufferedBytesPerStream
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
            self.closeLinger = closeLinger
            self.overlapPolicy = overlapPolicy
        }
    }

    private struct Connection: Sendable {
        let id: TCPConnectionID
        var clientStream = TCPStream()
        var serverStream = TCPStream()
        var sequence = TCPSequenceTracker()
        var lastActivity: Date

        /// Delivers whatever is still held behind gaps, then ends the
        /// connection.
        mutating func close(_ reason: StreamCloseReason, into events: inout [TCPStreamEvent]) {
            let id = id
            clientStream.drain { Self.append($0, id, .clientToServer, to: &events) }
            serverStream.drain { Self.append($0, id, .serverToClient, to: &events) }
            events.append(.closed(id, reason))
        }

        static func append(
            _ output: StreamOutput, _ id: TCPConnectionID, _ direction: StreamDirection,
            to events: inout [TCPStreamEvent]
        ) {
            switch output {
            case .data(let data): events.append(.data(id, direction, data))
            case .gap(let length): events.append(.gap(id, direction, length))
            case .finished: break  // the connection closes once both sides end
            }
        }
    }

    private struct ClosedConnection: Sendable {
        let id: TCPConnectionID
        let sequence: TCPSequenceTracker
        var closedAt: Date
    }

    private enum Outcome {
        case open
        /// The connection ended; its sequence facts identify stragglers.
        case closed(TCPConnectionID, TCPSequenceTracker)
        /// The segment is the SYN of a new connection on the same 4-tuple.
        case superseded
    }

    private let configuration: Configuration
    private var connections = LRUMap<FlowKey, Connection>()
    private var recentlyClosed = LRUMap<FlowKey, ClosedConnection>()
    private var sweepClock = SweepClock()
    private let idleTimeout: Double
    private let closeLinger: Double
    private let sweepCadence: Double

    /// Total connections seen over the reassembler's lifetime.
    public private(set) var connectionsOpened = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
        self.idleTimeout = configuration.idleTimeout.secondsDouble
        self.closeLinger = configuration.closeLinger.secondsDouble
        self.sweepCadence = min(configuration.sweepInterval.secondsDouble, idleTimeout)
    }

    /// Connections currently open.
    public var activeConnectionCount: Int {
        connections.count
    }

    /// Processes one TCP segment, returning the events it produced (plus any
    /// idle-timeout closures that became due at `now`).
    ///
    /// A SYN with a new sequence number on a connection that is still open is
    /// the start of another connection on the same 4-tuple: the old one ends
    /// as `.timedOut` and a new one opens.
    public mutating func observe(
        _ segment: TCPSegmentView,
        at now: Date
    ) -> [TCPStreamEvent] {
        observe(segment, hash: LRUMap<FlowKey, Connection>.hash(segment.key), at: now)
    }

    /// ``observe(_:at:)`` for a caller that has the key's hash already.
    mutating func observe(
        _ segment: TCPSegmentView, hash: UInt32, at now: Date
    ) -> [TCPStreamEvent] {
        var events: [TCPStreamEvent] = []
        sweepIfDue(at: now, into: &events)

        var outcome = receive(segment, hash, at: now, into: &events)
        if case .superseded? = outcome {
            connections.remove(segment.key, hash: hash)
            outcome = nil
        } else if outcome == nil, isStraggler(segment, hash, at: now) {
            return events
        }
        if outcome == nil {
            open(segment, hash, at: now, into: &events)
            outcome = receive(segment, hash, at: now, into: &events)
        }
        if case .closed(let id, let sequence)? = outcome {
            connections.remove(segment.key, hash: hash)
            recordClosed(segment.key, hash, id, sequence, at: now)
        }
        return events
    }

    /// Feeds a segment to its tracked connection, or returns `nil` when there
    /// is none. The connection is mutated in place so its out-of-order
    /// buffers are never copied.
    private mutating func receive(
        _ segment: TCPSegmentView, _ hash: UInt32, at now: Date,
        into events: inout [TCPStreamEvent]
    ) -> Outcome? {
        let maxBuffer = configuration.maxBufferedBytesPerStream
        let overlapPolicy = configuration.overlapPolicy
        let isFromA = segment.source == segment.key.a
        return connections.update(segment.key, hash: hash) { connection in
            if connection.sequence.startsNewConnection(
                fromA: isFromA, sequence: segment.sequence,
                syn: segment.syn, ack: segment.ack, rst: segment.rst)
            {
                connection.close(.timedOut, into: &events)
                return .superseded
            }
            if now > connection.lastActivity { connection.lastActivity = now }

            if segment.rst {
                connection.close(.reset, into: &events)
                return .closed(connection.id, connection.sequence)
            }
            connection.sequence.note(
                fromA: isFromA, sequence: segment.sequence,
                payloadCount: segment.wireCount, syn: segment.syn)

            let id = connection.id
            if segment.source == id.client {
                connection.clientStream.process(
                    seq: segment.sequence, syn: segment.syn, fin: segment.fin,
                    payload: segment.payload, truncatedBytes: segment.truncatedBytes,
                    maxBuffer: maxBuffer, overlapPolicy: overlapPolicy
                ) { Connection.append($0, id, .clientToServer, to: &events) }
            } else {
                connection.serverStream.process(
                    seq: segment.sequence, syn: segment.syn, fin: segment.fin,
                    payload: segment.payload, truncatedBytes: segment.truncatedBytes,
                    maxBuffer: maxBuffer, overlapPolicy: overlapPolicy
                ) { Connection.append($0, id, .serverToClient, to: &events) }
            }
            guard connection.clientStream.finished && connection.serverStream.finished else {
                return .open
            }
            connection.close(.finished, into: &events)
            return .closed(connection.id, connection.sequence)
        }
    }

    private mutating func open(
        _ segment: TCPSegmentView, _ hash: UInt32, at now: Date,
        into events: inout [TCPStreamEvent]
    ) {
        let previous = recentlyClosed.remove(segment.key, hash: hash)
        if connections.count >= configuration.maxActiveConnections,
            var evicted = connections.popLRU()?.value
        {
            evicted.close(.timedOut, into: &events)
        }
        let id: TCPConnectionID
        if let previous, !segment.syn, now.timeIntervalSince(previous.closedAt) <= closeLinger {
            // More data after a close that did not end the connection (a
            // forged RST, say): the same two sides keep their roles.
            id = previous.id
        } else {
            let (client, server) = endpoints(for: segment)
            id = TCPConnectionID(client: client, server: server)
        }
        connections.upsert(segment.key, hash: hash, value: Connection(id: id, lastActivity: now))
        connectionsOpened += 1
        events.append(.opened(id))
    }

    /// Whether a segment with no tracked connection belongs to one that just
    /// closed, so it must not open a ghost connection.
    private func isStraggler(_ segment: TCPSegmentView, _ hash: UInt32, at now: Date) -> Bool {
        guard let closed = recentlyClosed.value(for: segment.key, hash: hash),
            now.timeIntervalSince(closed.closedAt) <= closeLinger
        else { return false }
        return closed.sequence.isStraggler(
            fromA: segment.source == segment.key.a, sequence: segment.sequence,
            payloadCount: segment.wireCount,
            syn: segment.syn, ack: segment.ack, rst: segment.rst)
    }

    /// Expires connections that have been idle longer than `idleTimeout` as
    /// of `now`. Useful for driving timeout sweeps on quiet live captures.
    public mutating func expireIdle(at now: Date) -> [TCPStreamEvent] {
        sweepClock.noteSweep(at: now.timeIntervalSinceReferenceDate)
        var events: [TCPStreamEvent] = []
        expire(at: now, into: &events)
        return events
    }

    /// Closes every remaining connection (end of capture), first delivering
    /// any bytes still held behind a gap.
    public mutating func flush(at now: Date) -> [TCPStreamEvent] {
        var events: [TCPStreamEvent] = []
        for var connection in connections.values {
            connection.close(.captureEnded, into: &events)
        }
        connections.removeAll()
        recentlyClosed.removeAll()
        return events
    }

    private mutating func sweepIfDue(at now: Date, into events: inout [TCPStreamEvent]) {
        switch sweepClock.tick(
            at: now.timeIntervalSinceReferenceDate, interval: sweepCadence, timeout: idleTimeout)
        {
        case .notDue:
            return
        case .due:
            break
        case .rewound:
            connections.updateAll { $0.lastActivity = min($0.lastActivity, now) }
            recentlyClosed.updateAll { $0.closedAt = min($0.closedAt, now) }
        }
        expire(at: now, into: &events)
    }

    private mutating func expire(at now: Date, into events: inout [TCPStreamEvent]) {
        let disorder = sweepClock.disorder(
            sweepingAt: now.timeIntervalSinceReferenceDate,
            horizon: max(idleTimeout, closeLinger))
        let idle = connections.removeIdle(longerThan: idleTimeout, disorder: disorder) {
            now.timeIntervalSince($0.lastActivity)
        }
        for var connection in idle {
            connection.close(.timedOut, into: &events)
        }
        _ = recentlyClosed.removeIdle(longerThan: closeLinger, disorder: disorder) {
            now.timeIntervalSince($0.closedAt)
        }
    }

    private mutating func recordClosed(
        _ key: FlowKey, _ hash: UInt32, _ id: TCPConnectionID, _ sequence: TCPSequenceTracker, at now: Date
    ) {
        guard closeLinger > 0 else { return }
        if recentlyClosed.count >= configuration.maxActiveConnections {
            _ = recentlyClosed.popLRU()
        }
        recentlyClosed.upsert(
            key, hash: hash, value: ClosedConnection(id: id, sequence: sequence, closedAt: now))
    }

    /// Assigns client/server from the handshake: the SYN (without ACK) sender
    /// is the client; a SYN-ACK means the sender is the server. With no SYN
    /// (mid-stream capture) the first side seen is assumed to be the client.
    private func endpoints(for segment: TCPSegmentView) -> (client: FlowEndpoint, server: FlowEndpoint) {
        if segment.syn && segment.ack {
            return (segment.destination, segment.source)
        }
        return (segment.source, segment.destination)
    }
}

extension Duration {
    /// The duration as fractional seconds.
    var secondsDouble: Double {
        Double(components.seconds) + Double(components.attoseconds) / 1e18
    }
}
