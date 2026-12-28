import Foundation
import SwiftPacketCore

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

    private struct PendingProbe: Sendable {
        var clientProbe = Data()
        var serverProbe = Data()
        var events: [(event: ConnectionStreamEvent, at: Duration)] = []
        var bufferedBytes = 0
    }

    /// Maximum bytes buffered per direction while attempting content-based
    /// dynamic protocol detection on an unregistered port.
    public let maxDPDBytes: Int

    /// Whether carved files get an MD5 as well as a SHA-256. MD5 is the
    /// larger part of the cost of hashing a file, so turn it off when nothing
    /// needs it. ``FileObject/md5`` is then empty, and the Zeek and EVE
    /// renderers leave the field unset.
    ///
    /// Applies to analyzers registered by type or with
    /// ``registerTLS(keyLog:ports:)``. A custom factory passes its own choice
    /// to the analyzers it creates.
    public let computesMD5: Bool

    private var factories: [UInt16: Factory] = [:]
    /// Content detectors for dynamic protocol detection, in registration
    /// order: `(does this look like my protocol?, make one)`.
    private var detectors: [(matches: @Sendable (Data) -> Bool, make: Factory)] = []
    private var active: [TCPConnectionID: any ProtocolAnalyzer] = [:]
    /// Connections opened on an unregistered port, awaiting content-based
    /// detection across their opening bytes in either direction.
    private var pending: [TCPConnectionID: PendingProbe] = [:]

    public init(maxDPDBytes: Int = 256, computesMD5: Bool = true) {
        self.maxDPDBytes = max(16, maxDPDBytes)
        self.computesMD5 = computesMD5
    }

    /// Registers `type` for its default ports, or for `ports` if given.
    /// Later registrations for the same port win. The analyzer's content
    /// detector (if any) is added for off-port dynamic detection.
    public mutating func register<A: ProtocolAnalyzer>(
        _ type: A.Type,
        ports: [UInt16]? = nil
    ) {
        let make: Factory
        if !computesMD5, let carver = A.self as? any FileCarvingAnalyzer.Type {
            make = { carver.init(connection: $0, computesMD5: false) }
        } else {
            make = { A(connection: $0) }
        }
        for port in ports ?? A.defaultPorts {
            factories[port] = make
        }
        detectors.append((matches: { A.matchesContent($0) }, make: make))
    }

    /// Registers `TLSConnectionAnalyzer` configured with an `SSLKeyLog` for
    /// offline TLS 1.2/1.3 decryption into inner HTTP/1.x or HTTP/2 streams.
    public mutating func registerTLS(
        keyLog: SSLKeyLog?,
        ports: [UInt16]? = nil
    ) {
        let computesMD5 = computesMD5
        let make: Factory = {
            TLSConnectionAnalyzer(connection: $0, keyLog: keyLog, computesMD5: computesMD5)
        }
        for port in ports ?? TLSConnectionAnalyzer.defaultPorts {
            factories[port] = make
        }
        detectors.append((matches: { TLSConnectionAnalyzer.matchesContent($0) }, make: make))
    }

    /// Registers a custom analyzer factory for `ports` and an optional DPD
    /// content detector.
    public mutating func register(
        ports: [UInt16],
        matches: @escaping @Sendable (Data) -> Bool = { _ in false },
        factory: @escaping @Sendable (TCPConnectionID) -> any ProtocolAnalyzer
    ) {
        for port in ports {
            factories[port] = factory
        }
        detectors.append((matches: matches, make: factory))
    }

    /// The set of ports currently claimed by some analyzer.
    public var registeredPorts: [UInt16] {
        factories.keys.sorted()
    }

    /// Connections currently under analysis.
    public var activeConnectionCount: Int {
        active.count
    }

    /// Connections on unregistered ports still awaiting content-based
    /// protocol detection.
    public var pendingConnectionCount: Int {
        pending.count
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
                pending[id] = PendingProbe()  // decide by content across opening bytes
            }
            return []

        case .data(let id, let direction, let data):
            // A pending (off-port) connection: accumulate a bounded opening
            // probe in each direction (handling both fragmented client opening
            // segments and server-speaks-first protocols like SSH), match by
            // content, and replay every buffered delivery once matched.
            if !pending.isEmpty, var probe = pending.removeValue(forKey: id) {
                if direction == .clientToServer {
                    if probe.clientProbe.isEmpty {
                        probe.clientProbe = data.prefix(maxDPDBytes)
                    } else if probe.clientProbe.count < maxDPDBytes {
                        probe.clientProbe.append(data.prefix(maxDPDBytes - probe.clientProbe.count))
                    }
                } else {
                    if probe.serverProbe.isEmpty {
                        probe.serverProbe = data.prefix(maxDPDBytes)
                    } else if probe.serverProbe.count < maxDPDBytes {
                        probe.serverProbe.append(data.prefix(maxDPDBytes - probe.serverProbe.count))
                    }
                }
                probe.events.append((.data(direction, data), now))
                probe.bufferedBytes += data.count

                let sample = direction == .clientToServer ? probe.clientProbe : probe.serverProbe
                if let make = detectors.first(where: { $0.matches(sample) })?.make {
                    var analyzer = make(id)
                    var emitted: [Transaction] = []
                    for (bufferedEvent, at) in probe.events {
                        emitted += analyzer.handle(bufferedEvent, at: at)
                    }
                    active[id] = analyzer
                    return emitted
                }

                // Abandon DPD once we have seen enough bytes without a match
                // so unrecognized off-port traffic doesn't hold probe buffers.
                if probe.clientProbe.count < maxDPDBytes, probe.bufferedBytes < maxDPDBytes * 4 {
                    pending[id] = probe
                }
                return []
            }
            // In place: copying the analyzer out would copy its buffers.
            return active[id]?.handle(.data(direction, data), at: now) ?? []

        case .gap(let id, let direction, let length):
            if !pending.isEmpty, pending.removeValue(forKey: id) != nil {
                return []  // opening bytes lost; cannot safely fingerprint
            }
            return active[id]?.handle(.gap(direction, length), at: now) ?? []

        case .closed(let id, let reason):
            if !pending.isEmpty { pending.removeValue(forKey: id) }
            guard var analyzer = active.removeValue(forKey: id) else { return [] }
            return analyzer.handle(.closed(reason), at: now)
        }
    }
}
