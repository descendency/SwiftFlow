import Foundation

/// The stateful TCP stream layer: tracks connections by canonical 5-tuple,
/// identifies the client (SYN sender), reassembles both directions into
/// ordered byte streams, and emits ``TCPStreamEvent`` lifecycle + data
/// events.
///
/// A pure value type whose time source is the packet timestamp passed to
/// ``observe(_:at:)``, so idle-timeout behavior is correct when replaying a
/// `.pcap` recorded earlier — and fully deterministic in tests (design
/// principle: value types + injected clocks).
///
/// Every stateful structure is bounded: out-of-order buffering is capped per
/// direction (``Configuration/maxBufferedBytesPerStream``; overflowing
/// abandons the earliest gap and reports it), idle connections expire
/// (``Configuration/idleTimeout``), and ``flush(at:)`` closes whatever
/// remains at end of capture.
public struct TCPReassembler {
    public struct Configuration: Sendable {
        /// Close a connection with no packets for this long.
        public var idleTimeout: Duration
        /// Per-direction cap on out-of-order bytes before the earliest gap is
        /// abandoned (bounds memory against capture loss).
        public var maxBufferedBytesPerStream: Int
        /// Hard upper bound on concurrently tracked connections; when reached,
        /// the least-recently-active connection is evicted as timed out.
        public var maxActiveConnections: Int
        /// Minimum capture-time interval between idle-expiry sweeps, avoiding
        /// O(N) scans on every segment while still respecting short timeouts.
        public var sweepInterval: Duration
        /// How long after a FIN/RST close to absorb trailing bare ACKs /
        /// duplicate FINs on the same 4-tuple instead of opening a ghost
        /// connection. A fresh SYN immediately starts a new connection.
        public var closeLinger: Duration

        public init(
            idleTimeout: Duration = .seconds(60),
            maxBufferedBytesPerStream: Int = 1 << 20,
            maxActiveConnections: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            closeLinger: Duration = .seconds(5)
        ) {
            self.idleTimeout = idleTimeout
            self.maxBufferedBytesPerStream = maxBufferedBytesPerStream
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
            self.closeLinger = closeLinger
        }
    }

    private struct Connection {
        let id: TCPConnectionID
        var clientStream = TCPStream()
        var serverStream = TCPStream()
        var lastActivity: Date
    }

    private let configuration: Configuration
    private var connections: [FlowKey: Connection] = [:]
    private var recentlyClosed: [FlowKey: Date] = [:]
    private var lastSweepAt: Date?

    /// Total connections seen over the reassembler's lifetime.
    public private(set) var connectionsOpened = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// Connections currently open.
    public var activeConnectionCount: Int {
        connections.count
    }

    /// Processes one TCP segment, returning the events it produced (plus any
    /// idle-timeout closures that became due at `now`).
    public mutating func observe(
        _ segment: TCPSegmentView,
        at now: Date
    ) -> [TCPStreamEvent] {
        var events = expireIfDue(at: now)
        let key = segment.key

        var isNew = false
        if connections[key] == nil {
            if let closedAt = recentlyClosed[key] {
                let linger = configuration.closeLinger.secondsDouble
                if !segment.syn && segment.payload.isEmpty
                    && now.timeIntervalSince(closedAt) <= linger
                {
                    return events
                }
                recentlyClosed.removeValue(forKey: key)
            }
            if connections.count >= configuration.maxActiveConnections,
                let oldest = connections.min(by: { $0.value.lastActivity < $1.value.lastActivity })
            {
                connections.removeValue(forKey: oldest.key)
                events.append(.closed(oldest.value.id, .timedOut))
            }
            let (client, server) = endpoints(for: segment)
            connections[key] = Connection(
                id: TCPConnectionID(client: client, server: server),
                lastActivity: now
            )
            isNew = true
            connectionsOpened += 1
        }
        guard var connection = connections[key] else { return events }
        if isNew {
            events.append(.opened(connection.id))
        }
        if now > connection.lastActivity {
            connection.lastActivity = now
        }

        if segment.rst {
            events.append(.closed(connection.id, .reset))
            connections.removeValue(forKey: key)
            recordClosed(key, at: now)
            return events
        }

        let direction: StreamDirection =
            segment.source == connection.id.client ? .clientToServer : .serverToClient

        let outputs: [StreamOutput]
        if direction == .clientToServer {
            outputs = connection.clientStream.process(
                seq: segment.sequence,
                syn: segment.syn,
                fin: segment.fin,
                payload: segment.payload,
                maxBuffer: configuration.maxBufferedBytesPerStream
            )
        } else {
            outputs = connection.serverStream.process(
                seq: segment.sequence,
                syn: segment.syn,
                fin: segment.fin,
                payload: segment.payload,
                maxBuffer: configuration.maxBufferedBytesPerStream
            )
        }

        for output in outputs {
            switch output {
            case .data(let data):
                events.append(.data(connection.id, direction, data))
            case .gap(let length):
                events.append(.gap(connection.id, direction, length))
            case .finished:
                break  // completion handled below once both sides end
            }
        }

        if connection.clientStream.finished && connection.serverStream.finished {
            events.append(.closed(connection.id, .finished))
            connections.removeValue(forKey: key)
            recordClosed(key, at: now)
        } else {
            connections[key] = connection
        }
        return events
    }

    /// Expires connections that have been idle longer than `idleTimeout` as
    /// of `now`. Useful for driving timeout sweeps on quiet live captures.
    public mutating func expireIdle(at now: Date) -> [TCPStreamEvent] {
        lastSweepAt = now
        return expire(at: now)
    }

    /// Closes every remaining connection (end of capture).
    public mutating func flush(at now: Date) -> [TCPStreamEvent] {
        let events = connections.values.map {
            TCPStreamEvent.closed($0.id, .captureEnded)
        }
        connections.removeAll()
        recentlyClosed.removeAll()
        return events
    }

    private mutating func expireIfDue(at now: Date) -> [TCPStreamEvent] {
        let cadence = min(
            configuration.sweepInterval.secondsDouble,
            configuration.idleTimeout.secondsDouble
        )
        if let lastSweepAt, now.timeIntervalSince(lastSweepAt) < cadence {
            return []
        }
        lastSweepAt = now
        return expire(at: now)
    }

    private mutating func expire(at now: Date) -> [TCPStreamEvent] {
        let timeout = configuration.idleTimeout.secondsDouble
        let dead = connections.filter {
            now.timeIntervalSince($0.value.lastActivity) > timeout
        }
        for key in dead.keys {
            connections.removeValue(forKey: key)
        }
        let linger = configuration.closeLinger.secondsDouble
        recentlyClosed = recentlyClosed.filter {
            now.timeIntervalSince($0.value) <= linger
        }
        return dead.values.map { .closed($0.id, .timedOut) }
    }

    private mutating func recordClosed(_ key: FlowKey, at now: Date) {
        let linger = configuration.closeLinger.secondsDouble
        guard linger > 0 else { return }
        recentlyClosed[key] = now
        if recentlyClosed.count > configuration.maxActiveConnections {
            recentlyClosed = recentlyClosed.filter { now.timeIntervalSince($0.value) <= linger }
            if recentlyClosed.count > configuration.maxActiveConnections,
                let oldest = recentlyClosed.min(by: { $0.value < $1.value })
            {
                recentlyClosed.removeValue(forKey: oldest.key)
            }
        }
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
