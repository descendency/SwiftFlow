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

        public init(
            idleTimeout: Duration = .seconds(60),
            maxBufferedBytesPerStream: Int = 1 << 20
        ) {
            self.idleTimeout = idleTimeout
            self.maxBufferedBytesPerStream = maxBufferedBytesPerStream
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
        var events = expire(at: now)
        let key = segment.key

        var isNew = false
        if connections[key] == nil {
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
        connection.lastActivity = now

        if segment.rst {
            events.append(.closed(connection.id, .reset))
            connections.removeValue(forKey: key)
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
        } else {
            connections[key] = connection
        }
        return events
    }

    /// Closes every remaining connection (end of capture).
    public mutating func flush(at now: Date) -> [TCPStreamEvent] {
        let events = connections.values.map {
            TCPStreamEvent.closed($0.id, .captureEnded)
        }
        connections.removeAll()
        return events
    }

    private mutating func expire(at now: Date) -> [TCPStreamEvent] {
        let timeout = configuration.idleTimeout.secondsDouble
        let dead = connections.filter {
            now.timeIntervalSince($0.value.lastActivity) > timeout
        }
        for key in dead.keys {
            connections.removeValue(forKey: key)
        }
        return dead.values.map { .closed($0.id, .timedOut) }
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
