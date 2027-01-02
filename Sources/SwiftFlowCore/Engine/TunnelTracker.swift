import Foundation
import SwiftPacketCore

/// Knows the tunnels that packets came through. The connections that are
/// tunnels are in the flow table, like all others; this has who carries whom.
struct TunnelTracker: Sendable {
    /// What following the tunnels of one packet brought.
    struct Findings {
        /// The UID of the innermost tunnel around the packet.
        var parent: String?
        var events: [TunnelEvent] = []
    }

    private struct Tunnel: Sendable {
        let discovery: TunnelEvent
        var lastSeen: Date
    }

    /// How many are known at once. The one that was quiet the longest goes first.
    private let limit: Int
    private let timeout: Double
    /// A pair of hosts has the protocol number 0 here, a proxy's client no port.
    private var tunnels = LRUMap<FlowKey, Tunnel>()
    private var sweepClock = SweepClock()

    init(limit: Int, timeout: Duration) {
        self.limit = max(1, limit)
        self.timeout = timeout.secondsDouble
    }

    var isEmpty: Bool { tunnels.count == 0 }

    /// Accounts for every packet that the current one was in. `noteClosed` gets
    /// the flows that this ended.
    mutating func follow(
        _ session: DecodedSession, in flows: inout FlowTable, at time: CaptureTime, noteClosed: ([Flow], Set<String>) -> Void
    ) -> Findings {
        var findings = Findings()
        let headers = session.tunnels
        for (index, header) in headers.enumerated() {
            let kind = TunnelEvent.Kind(header)
            let (from, to) = header.addresses.neutral
            if let ports = header.ports {
                let source = FlowEndpoint(address: from, port: ports.source)
                let destination = FlowEndpoint(address: to, port: ports.destination)
                let key = FlowKey(transport: .udp, between: source, and: destination)
                let hash = LRUMap<FlowKey, Tunnel>.hash(key)
                let packet = FlowPacket(
                    key: key, source: source, destination: destination, transport: .udp, ipBytes: session.byteCount,
                    payloadBytes: header.payloadLength, timestamp: time.wallClock, vlanIDs: session.vlanIDs,
                    tunnel: index == 0 ? nil : session.tunnelInfo, datagramBytes: header.length)
                let closed = flows.observe(packet, hash: hash, in: findings.parent)
                if !closed.isEmpty {
                    noteClosed(closed, flows.closedWithGuess)
                    // Before a new connection with the same ports takes the place.
                    for flow in closed { if let end = self.noteClosed(flow, at: time) { findings.events.append(end) } }
                }
                // GRE has its own tunnel, whatever UDP ports it uses.
                if kind != .gre {
                    let uid = kind.service.flatMap { flows.uid(for: key, hash: hash, identifiedAs: $0) }
                        ?? flows.uid(for: key, hash: hash)
                    if !touch(key, hash, uid: uid, at: time), index < headers.count - 1 || !session.isEmptyPacket {
                        let isInitiator = flows.isInitiator(source, of: key, hash: hash) ?? true
                        add(
                            TunnelEvent(
                                time: time, action: .discover, kind: kind, uid: uid,
                                originator: isInitiator ? source : destination,
                                responder: isInitiator ? destination : source, transport: .udp, parent: findings.parent),
                            key, hash, to: &findings.events)
                    }
                    findings.parent = uid
                    continue
                }
            }
            let (source, destination) = (FlowEndpoint(address: from), FlowEndpoint(address: to))
            let key = FlowKey(transport: TransportProtocol(rawValue: 0), between: source, and: destination)
            let hash = LRUMap<FlowKey, Tunnel>.hash(key)
            if touch(key, hash, uid: nil, at: time) {
                findings.parent = tunnels.read(key, hash: hash) { $0.discovery.uid } ?? nil
            } else if index < headers.count - 1 || !session.isEmptyPacket {
                let uid = FlowUID.generate()
                add(
                    TunnelEvent(
                        time: time, action: .discover, kind: kind, uid: uid, originator: source, responder: destination,
                        transport: TransportProtocol(rawValue: header.ipProtocol.rawValue), parent: findings.parent),
                    key, hash, to: &findings.events)
                findings.parent = uid
            }
        }
        return findings
    }

    /// A client has used a proxy. All of its connections there are one tunnel.
    mutating func noteProxy(
        _ kind: TunnelEvent.Kind, of client: FlowEndpoint, at server: FlowEndpoint, time: CaptureTime
    ) -> [TunnelEvent] {
        let client = FlowEndpoint(address: client.address)
        let key = FlowKey(transport: .tcp, between: client, and: server)
        let hash = LRUMap<FlowKey, Tunnel>.hash(key)
        guard !touch(key, hash, uid: nil, at: time) else { return [] }
        var events: [TunnelEvent] = []
        add(
            TunnelEvent(
                time: time, action: .discover, kind: kind, uid: nil, originator: client, responder: server,
                transport: .tcp),
            key, hash, to: &events)
        return events
    }

    /// A flow has ended. Returns what to report if it was a tunnel.
    mutating func noteClosed(_ flow: Flow, at time: CaptureTime) -> TunnelEvent? {
        guard flow.transport == .udp, !isEmpty else { return nil }
        let key = FlowKey(transport: .udp, between: flow.originator, and: flow.responder)
        let hash = LRUMap<FlowKey, Tunnel>.hash(key)
        guard tunnels.read(key, hash: hash, { $0.discovery.uid == flow.uid }) == true else { return nil }
        return tunnels.remove(key, hash: hash)?.discovery.ending(.close, at: time)
    }

    /// The tunnels that were quiet for too long.
    mutating func expire(at time: CaptureTime) -> [TunnelEvent] {
        let now = time.wallClock
        switch sweepClock.tick(at: now.timeIntervalSinceReferenceDate, interval: min(60, timeout), timeout: timeout) {
        case .notDue: return []
        case .due: break
        case .rewound: tunnels.updateAll { $0.lastSeen = min($0.lastSeen, now) }
        }
        let disorder = sweepClock.disorder(sweepingAt: now.timeIntervalSinceReferenceDate, horizon: timeout)
        return tunnels.removeIdle(longerThan: timeout, disorder: disorder) { now.timeIntervalSince($0.lastSeen) }
            .map { $0.discovery.ending(.expire, at: time) }
    }

    /// Notes that a tunnel was used. Returns whether it is known, with this UID
    /// if there is one.
    private mutating func touch(_ key: FlowKey, _ hash: UInt32, uid: String?, at time: CaptureTime) -> Bool {
        tunnels.update(key, hash: hash) { tunnel in
            guard uid == nil || tunnel.discovery.uid == uid else { return false }
            tunnel.lastSeen = max(tunnel.lastSeen, time.wallClock)
            return true
        } ?? false
    }

    private mutating func add(_ event: TunnelEvent, _ key: FlowKey, _ hash: UInt32, to events: inout [TunnelEvent]) {
        if tunnels.count >= limit, let oldest = tunnels.popLRU()?.value {
            events.append(oldest.discovery.ending(.expire, at: event.time))
        }
        tunnels.upsert(key, hash: hash, value: Tunnel(discovery: event, lastSeen: event.time.wallClock))
        events.append(event)
    }
}

extension TunnelEvent.Kind {
    init(_ header: TunnelHeader) {
        self = header.layerType.flatMap(Self.init(layerType:)) ?? .ip
    }

    init?(layerType: LayerType) {
        switch layerType {
        case .vxlan: self = .vxlan
        case .geneve: self = .geneve
        case .gre, .erspan: self = .gre
        case .gtpv1: self = .gtpv1
        case .teredo: self = .teredo
        case .l2tp: self = .l2tp
        case .etherIP: self = .etherIP
        default: return nil
        }
    }
}

extension TunnelHeader.Addresses {
    var neutral: (source: IPAddress, destination: IPAddress) {
        switch self {
        case .ipv4(let source, let destination): (IPAddress(source), IPAddress(destination))
        case .ipv6(let source, let destination): (IPAddress(source), IPAddress(destination))
        }
    }
}

extension DecodedSession {
    /// The service of a UDP connection that is a tunnel, when this packet of it
    /// has no IP packet inside. `nil` for other packets.
    var carrierService: String? {
        guard hasOverflowLayers || decodeFailure != nil, let type = tunnelCarrier, udp != nil else { return nil }
        // The other messages of GTP manage the tunnel, or are no GTP at all.
        if type == .gtpv1, overflowLayer(GTPv1.self)?.messageType != 255 { return nil }
        return TunnelEvent.Kind(layerType: type)?.service
    }
}

/// What the router of a parallel run tells a worker about a packet.
struct RoutedTunnel: Sendable {
    /// The UID of the innermost tunnel around it.
    var parent: String?
    /// The UID of the connection that it belongs to, if that is a tunnel itself.
    /// The router has accounted for the packet then.
    var carrier: String?
}

/// Follows tunnels for a parallel run. The packets of one tunnel go to several
/// workers, so the router accounts for the connections that are tunnels.
///
/// A datagram of such a connection without a tunnel protocol in it goes to a
/// worker, which makes a flow of its own from it.
struct TunnelRouter {
    private var session: DecodedSession
    private var flows: FlowTable
    private var tracker: TunnelTracker
    private var events: [FlowEvent] = []

    init(configuration: FlowEngine.Configuration) {
        session = DecodedSession(
            registry: configuration.decoders.selectingApplications(.none), tunnelLimit: configuration.maxTunnelDepth)
        flows = FlowTable(configuration: configuration.flowTable)
        tracker = TunnelTracker(limit: configuration.maxTunnels, timeout: configuration.tunnelTimeout)
    }

    var flowsCreated: Int { flows.flowsCreated }

    mutating func follow(_ packet: CapturedPacket, at time: CaptureTime) -> RoutedTunnel {
        session.decode(packet)
        defer { session.reset() }
        var closed: [Flow] = []
        let findings = tracker.follow(session, in: &flows, at: time) { flows, _ in closed += flows }
        events += findings.events.map { .tunnel($0) }
        var routed = RoutedTunnel(parent: findings.parent)
        if let identity = session.identity, session.tunnelCarrier != nil, identity.transport == .udp,
            let sample = session.flowPacket(for: identity)
        {
            let hash = LRUMap<FlowKey, Bool>.hash(identity.key)
            closed += flows.observe(sample, hash: hash, in: findings.parent)
            routed.carrier = session.carrierService.flatMap { flows.uid(for: identity.key, hash: hash, identifiedAs: $0) }
                ?? flows.uid(for: identity.key, hash: hash)
        }
        note(closed, at: time)
        return routed
    }

    /// What happened since the last call, with the tunnels that have timed out.
    mutating func takeEvents(at time: CaptureTime) -> [FlowEvent] {
        if flows.activeFlowCount > 0 { note(flows.sweepIfDue(at: time.wallClock), at: time) }
        if !tracker.isEmpty { events += tracker.expire(at: time).map { .tunnel($0) } }
        guard !events.isEmpty else { return [] }
        defer { events = [] }
        return events
    }

    mutating func flush(at time: CaptureTime) -> [FlowEvent] {
        note(flows.flush(), at: time)
        return takeEvents(at: time)
    }

    private mutating func note(_ closed: [Flow], at time: CaptureTime) {
        for flow in closed {
            events.append(.flow(flow))
            if let event = tracker.noteClosed(flow, at: time) { events.append(.tunnel(event)) }
        }
    }
}
