import Foundation

/// A per-connection view of the reassembler's output. A `ProtocolAnalyzer`
/// is bound to one connection, so it never needs the connection id or an
/// `opened` case — the registry handles those.
public enum ConnectionStreamEvent: Sendable {
    case data(StreamDirection, Data)
    case gap(StreamDirection, Int)
    case closed(StreamCloseReason)
}

/// A protocol-specific analyzer for a single TCP connection. One instance is
/// created per connection by ``AnalyzerRegistry``, fed that connection's
/// reassembled byte streams, and emits ``Transaction``s.
///
/// Implementations are `Sendable` value types driven by injected `Duration`
/// timestamps (offsets from capture start), matching the rest of the engine,
/// so they stay deterministically testable and safe to hand across
/// concurrency domains.
public protocol ProtocolAnalyzer: Sendable {
    /// Ports this analyzer claims by default (e.g. HTTP → 80, 8080).
    static var defaultPorts: [UInt16] { get }

    /// Whether the connection's opening client bytes look like this
    /// protocol — for dynamic protocol detection when no port matched.
    /// The default returns false (port-only dispatch).
    static func matchesContent(_ data: Data) -> Bool

    /// Creates an analyzer bound to one connection.
    init(connection: TCPConnectionID)

    /// Processes one per-connection event, emitting any completed
    /// transactions.
    mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction]
}

extension ProtocolAnalyzer {
    public static func matchesContent(_ data: Data) -> Bool { false }
}

/// Routes reassembled TCP connections to protocol analyzers, creating one
/// analyzer instance per connection and retiring it when the connection
/// closes.
///
/// Dispatch is by server port first; a connection on an unregistered port is
/// held pending until its opening client bytes arrive, then matched by
/// content (`matchesContent`) — so HTTP on 8081 or TLS on 9443 is still
/// analyzed. Content-based dispatch is built in from day one, not bolted on
/// (design principle 7). The registry consumes the reassembler's
/// ``TCPStreamEvent``s directly, so a pipeline only has to chain
/// reassembler → registry.
public struct AnalyzerRegistry: Sendable {
    typealias Factory = @Sendable (TCPConnectionID) -> any ProtocolAnalyzer

    private var factories: [UInt16: Factory] = [:]
    /// Content detectors for dynamic protocol detection, in registration
    /// order: `(does this look like my protocol?, make one)`.
    private var detectors: [(matches: @Sendable (Data) -> Bool, make: Factory)] = []
    private var active: [TCPConnectionID: any ProtocolAnalyzer] = [:]
    /// Connections opened on an unregistered port, awaiting content-based
    /// detection on their first client bytes.
    private var pending: Set<TCPConnectionID> = []

    public init() {}

    /// Registers `type` for its default ports, or for `ports` if given.
    /// Later registrations for the same port win. The analyzer's content
    /// detector (if any) is added for off-port dynamic detection.
    public mutating func register<A: ProtocolAnalyzer>(
        _ type: A.Type,
        ports: [UInt16]? = nil
    ) {
        let make: Factory = { A(connection: $0) }
        for port in ports ?? A.defaultPorts {
            factories[port] = make
        }
        detectors.append((matches: { A.matchesContent($0) }, make: make))
    }

    /// The set of ports currently claimed by some analyzer.
    public var registeredPorts: [UInt16] {
        factories.keys.sorted()
    }

    /// Connections currently under analysis.
    public var activeConnectionCount: Int {
        active.count
    }

    /// Feeds one reassembler event through to the owning analyzer,
    /// returning any completed transactions.
    public mutating func observe(
        _ event: TCPStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .opened(let id):
            if let factory = factories[id.server.port] {
                active[id] = factory(id)
            } else if !detectors.isEmpty {
                pending.insert(id)  // decide by content on first data
            }
            return []

        case .data(let id, let direction, let data):
            // A pending (off-port) connection: detect by content on the
            // first client bytes, then dispatch this same data to it.
            if pending.contains(id) {
                guard direction == .clientToServer else { return [] }
                pending.remove(id)
                guard let make = detectors.first(where: { $0.matches(data) })?.make else {
                    return []  // not a protocol we analyze
                }
                active[id] = make(id)
            }
            guard var analyzer = active[id] else { return [] }
            let events = analyzer.handle(.data(direction, data), at: now)
            active[id] = analyzer
            return events

        case .gap(let id, let direction, let length):
            guard var analyzer = active[id] else { return [] }
            let events = analyzer.handle(.gap(direction, length), at: now)
            active[id] = analyzer
            return events

        case .closed(let id, let reason):
            pending.remove(id)
            guard var analyzer = active.removeValue(forKey: id) else { return [] }
            return analyzer.handle(.closed(reason), at: now)
        }
    }
}
