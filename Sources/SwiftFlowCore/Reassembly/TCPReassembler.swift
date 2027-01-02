import Foundation

/// A stream event and the slot of its connection: a small number that is the
/// connection's own from its `opened` event through its `closed` event, for
/// a consumer to keep what it knows about the connection in an array. The next
/// connection to open can get the same one.
struct SlottedStreamEvent: Sendable {
    let slot: Int
    let event: TCPStreamEvent
}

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
        /// The same once both sides have sent something and neither has ended
        /// the connection. `nil` means five times `idleTimeout`.
        public var establishedTimeout: Duration?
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
            establishedTimeout: Duration? = nil,
            maxBufferedBytesPerStream: Int = 1 << 20,
            maxActiveConnections: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            closeLinger: Duration = .seconds(5),
            overlapPolicy: TCPOverlapPolicy = .firstWins
        ) {
            self.idleTimeout = idleTimeout
            self.establishedTimeout = establishedTimeout
            self.maxBufferedBytesPerStream = maxBufferedBytesPerStream
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
            self.closeLinger = closeLinger
            self.overlapPolicy = overlapPolicy
        }
    }

    private struct Connection: Sendable {
        let id: TCPConnectionID
        let slot: Int
        var clientStream = TCPStream()
        var serverStream = TCPStream()
        var sequence = TCPSequenceTracker()
        var lastActivity: Date
        /// Who has sent something, and whether anybody ended the connection.
        var clientSent = false, serverSent = false, isEnding = false

        /// Delivers whatever is still held behind gaps, then ends the
        /// connection.
        mutating func close(_ reason: StreamCloseReason, into output: inout Output) {
            let id = id
            let slot = slot
            clientStream.drain { Self.append($0, id, slot, .clientToServer, to: &output) }
            serverStream.drain { Self.append($0, id, slot, .serverToClient, to: &output) }
            output.events.append(SlottedStreamEvent(slot: slot, event: .closed(id, reason)))
            output.freeSlots.append(slot)
        }

        static func append(
            _ produced: StreamOutput, _ id: TCPConnectionID, _ slot: Int,
            _ direction: StreamDirection, to output: inout Output
        ) {
            let event: TCPStreamEvent
            switch produced {
            case .data(let data): event = .data(id, direction, data)
            case .gap(let length): event = .gap(id, direction, length)
            case .finished: return  // the connection closes once both sides end
            }
            output.events.append(SlottedStreamEvent(slot: slot, event: event))
        }
    }

    /// Where events go.
    private struct Output: Sendable {
        var events: [SlottedStreamEvent] = []
        /// Slots that no open connection has.
        var freeSlots: [Int] = []
        /// The slots given out so far are all below this.
        var firstUnusedSlot = 0

        mutating func takeSlot() -> Int {
            if let slot = freeSlots.popLast() { return slot }
            defer { firstUnusedSlot += 1 }
            return firstUnusedSlot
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
    private var connections = IdleMap<FlowKey, Connection>()
    private var recentlyClosed = LRUMap<FlowKey, ClosedConnection>()
    private var sweepClock = SweepClock()
    private var output = Output()
    private let idleTimeout: Double
    private let establishedTimeout: Double
    private let closeLinger: Double
    private let sweepCadence: Double

    /// Total connections seen over the reassembler's lifetime.
    public private(set) var connectionsOpened = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
        self.idleTimeout = configuration.idleTimeout.secondsDouble
        self.establishedTimeout = max(
            idleTimeout, configuration.establishedTimeout?.secondsDouble ?? 5 * idleTimeout)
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
        return takeEvents().map(\.event)
    }

    /// The events of the calls since the last one of this, in order.
    mutating func takeEvents() -> [SlottedStreamEvent] {
        guard !output.events.isEmpty else { return [] }
        var events: [SlottedStreamEvent] = []
        swap(&events, &output.events)
        return events
    }

    /// Returns the memory of an array from ``takeEvents()`` once it has been
    /// read, so that the next packet need not allocate its own.
    mutating func recycle(_ events: consuming [SlottedStreamEvent]) {
        guard output.events.isEmpty, events.count <= 64 else { return }
        events.removeAll(keepingCapacity: true)
        output.events = events
    }

    /// ``observe(_:at:)`` for a caller that has the key's hash already, and
    /// gets the events with ``takeEvents()``.
    mutating func observe(_ segment: TCPSegmentView, hash: UInt32, at now: Date) {
        sweepIfDue(at: now)

        var outcome = receive(segment, hash, at: now)
        if case .superseded? = outcome {
            connections.remove(segment.key, hash: hash)
            outcome = nil
        } else if outcome == nil, isStraggler(segment, hash, at: now) {
            return
        }
        if outcome == nil {
            open(segment, hash, at: now)
            outcome = receive(segment, hash, at: now)
        }
        if case .closed(let id, let sequence)? = outcome {
            connections.remove(segment.key, hash: hash)
            recordClosed(segment.key, hash, id, sequence, at: now)
        }
    }

    /// Feeds a segment to its tracked connection, or returns `nil` when there
    /// is none. The connection is mutated in place so its out-of-order
    /// buffers are never copied.
    private mutating func receive(
        _ segment: TCPSegmentView, _ hash: UInt32, at now: Date
    ) -> Outcome? {
        let maxBuffer = configuration.maxBufferedBytesPerStream
        let overlapPolicy = configuration.overlapPolicy
        let isFromA = segment.source == segment.key.a
        return connections.update(segment.key, hash: hash) { connection in
            if connection.sequence.startsNewConnection(
                fromA: isFromA, sequence: segment.sequence,
                syn: segment.syn, ack: segment.ack, rst: segment.rst)
            {
                connection.close(.timedOut, into: &output)
                return .superseded
            }
            if now > connection.lastActivity { connection.lastActivity = now }

            if segment.rst {
                connection.close(.reset, into: &output)
                return .closed(connection.id, connection.sequence)
            }
            connection.sequence.note(
                fromA: isFromA, sequence: segment.sequence,
                payloadCount: segment.wireCount, syn: segment.syn)

            let id = connection.id
            let slot = connection.slot
            if segment.fin { connection.isEnding = true }
            if let number = segment.acknowledgment {
                // Before the data of this segment, which may answer what waited.
                if segment.source == id.client {
                    if connection.serverStream.isWaiting {
                        connection.serverStream.noteAcknowledged(number) {
                            Connection.append($0, id, slot, .serverToClient, to: &output)
                        }
                    }
                } else if connection.clientStream.isWaiting {
                    connection.clientStream.noteAcknowledged(number) {
                        Connection.append($0, id, slot, .clientToServer, to: &output)
                    }
                }
            }
            if segment.source == id.client {
                connection.clientSent = true
                connection.clientStream.process(
                    seq: segment.sequence, syn: segment.syn, fin: segment.fin,
                    payload: segment.payload, truncatedBytes: segment.truncatedBytes,
                    maxBuffer: maxBuffer, overlapPolicy: overlapPolicy
                ) { Connection.append($0, id, slot, .clientToServer, to: &output) }
            } else {
                connection.serverSent = true
                connection.serverStream.process(
                    seq: segment.sequence, syn: segment.syn, fin: segment.fin,
                    payload: segment.payload, truncatedBytes: segment.truncatedBytes,
                    maxBuffer: maxBuffer, overlapPolicy: overlapPolicy
                ) { Connection.append($0, id, slot, .serverToClient, to: &output) }
            }
            guard connection.clientStream.finished && connection.serverStream.finished else {
                return .open
            }
            connection.close(.finished, into: &output)
            return .closed(connection.id, connection.sequence)
        }
    }

    private mutating func open(_ segment: TCPSegmentView, _ hash: UInt32, at now: Date) {
        let previous = recentlyClosed.remove(segment.key, hash: hash)
        if connections.count >= configuration.maxActiveConnections,
            var evicted = connections.popLRU()?.value
        {
            evicted.close(.timedOut, into: &output)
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
        let slot = output.takeSlot()
        connections.upsert(
            segment.key, hash: hash, value: Connection(id: id, slot: slot, lastActivity: now))
        connectionsOpened += 1
        output.events.append(SlottedStreamEvent(slot: slot, event: .opened(id)))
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
        expire(at: now)
        return takeEvents().map(\.event)
    }

    /// Closes every remaining connection (end of capture), first delivering
    /// any bytes still held behind a gap.
    public mutating func flush(at now: Date) -> [TCPStreamEvent] {
        closeAll()
        return takeEvents().map(\.event)
    }

    /// ``flush(at:)`` for a caller that gets the events with ``takeEvents()``.
    mutating func closeAll() {
        for var connection in connections.values {
            connection.close(.captureEnded, into: &output)
        }
        connections.removeAll()
        recentlyClosed.removeAll()
    }

    private mutating func sweepIfDue(at now: Date) {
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
        expire(at: now)
    }

    private mutating func expire(at now: Date) {
        let disorder = sweepClock.disorder(
            sweepingAt: now.timeIntervalSinceReferenceDate,
            horizon: max(establishedTimeout, closeLinger))
        let idle = connections.removeIdle(
            longerThan: idleTimeout, patience: establishedTimeout, disorder: disorder,
            isPatient: { $0.clientSent && $0.serverSent && !$0.isEnding },
            idleTime: { now.timeIntervalSince($0.lastActivity) })
        for var connection in idle {
            connection.close(.timedOut, into: &output)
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
