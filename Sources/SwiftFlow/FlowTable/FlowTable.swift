import Foundation

/// Tracks bidirectional flows and emits neutral ``Flow`` records with Zeek
/// `conn_state` / history semantics, per-direction accounting, service
/// attribution, and a Community ID stamped at record time.
///
/// A pure value type driven by injected packet timestamps, so every behavior
/// is deterministic and testable against in-memory fixtures (design
/// principle: value types + injected clocks).
///
/// A flow is emitted when it terminates (both FINs, or a RST) or when it
/// passes the inactivity timeout; ``flush()`` emits whatever remains at end
/// of capture. The originator is the side that sent the first packet we saw
/// for the flow (the SYN, typically). ICMP folds to one flow per address
/// pair (the key carries no ports); the record reports type/code Zeek-style
/// through ``Flow/reportedOriginatorPort`` / ``Flow/reportedResponderPort``.
public struct FlowTable {
    public struct Configuration: Sendable {
        /// A flow with no packets for this long is closed and emitted.
        public var inactivityTimeout: Duration
        /// The Community ID seed (0 for cross-tool correlation).
        public var communityIDSeed: UInt16
        /// Hard upper bound on concurrently tracked flows; when reached, the
        /// least-recently-seen flow is evicted and emitted.
        public var maxActiveFlows: Int
        /// Minimum capture-time interval between idle-expiry sweeps, avoiding
        /// O(N) scans on every packet while still respecting short timeouts.
        public var sweepInterval: Duration
        /// How long after a TCP FIN/RST close to retain the flow's UID (so
        /// closing-packet transactions can still be stamped) and absorb
        /// trailing bare ACKs / duplicate FINs instead of creating ghost flows.
        public var closeLinger: Duration

        public init(
            inactivityTimeout: Duration = .seconds(60),
            communityIDSeed: UInt16 = 0,
            maxActiveFlows: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            closeLinger: Duration = .seconds(5)
        ) {
            self.inactivityTimeout = inactivityTimeout
            self.communityIDSeed = communityIDSeed
            self.maxActiveFlows = max(1, maxActiveFlows)
            self.sweepInterval = sweepInterval
            self.closeLinger = closeLinger
        }
    }

    private struct Entry {
        let uid: String
        let initiator: FlowEndpoint
        let responder: FlowEndpoint
        let transport: TransportProtocol
        var service: String?
        let firstSeen: Date
        var lastSeen: Date

        var origPackets = 0, origBytes = 0, origIPBytes = 0
        var respPackets = 0, respBytes = 0, respIPBytes = 0

        // TCP handshake / teardown state.
        var origSyn = false, respSynAck = false
        var origFin = false, respFin = false
        var origRst = false, respRst = false

        var history = ""
        var historySeen: Set<Character> = []

        // ICMP type/code from the first packet (reported in the port columns
        // Zeek-style; the flow key itself carries no ports).
        var icmpType: UInt8?
        var icmpCode: UInt8?
    }

    private struct ClosedFlow {
        let uid: String
        let closedAt: Date
    }

    private let configuration: Configuration
    private var flows: [FlowKey: Entry] = [:]
    private var generator = SystemRandomNumberGenerator()
    /// When the last periodic active snapshot was taken (anchored by the
    /// first ``snapshotIfDue(at:every:)`` call).
    private var lastSnapshotAt: Date?
    private var lastSweepAt: Date?

    /// Recently-closed TCP flows, retained briefly (bounded by `closeLinger`
    /// and `maxActiveFlows`) so a transaction completing on the closing
    /// packet can still be stamped and trailing bare ACKs don't spawn ghost
    /// flows.
    private var recentlyClosed: [FlowKey: ClosedFlow] = [:]

    /// Total distinct flows created over the table's lifetime.
    public private(set) var flowsCreated = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var activeFlowCount: Int { flows.count }

    /// The UID assigned to a flow, if currently active or recently closed.
    public func uid(for key: FlowKey) -> String? {
        flows[key]?.uid ?? recentlyClosed[key]?.uid
    }

    /// Records an analyzer-derived service (e.g. `http`, `ssl`) on an open
    /// flow, so its record reflects the real protocol rather than the port
    /// heuristic. A no-op once closed.
    public mutating func noteService(_ service: String, for key: FlowKey) {
        flows[key]?.service = service
    }

    /// Accounts for one packet. Returns records that became due: any flows
    /// that timed out (or were evicted at capacity), plus this flow if the
    /// packet terminated it (both FINs, or a RST).
    public mutating func observe(_ packet: FlowPacket) -> [Flow] {
        var emitted = expireIfDue(before: packet.timestamp)

        var entry: Entry
        if let existing = flows[packet.key] {
            entry = existing
        } else {
            if packet.transport == .tcp, let closed = recentlyClosed[packet.key] {
                let linger = configuration.closeLinger.secondsDouble
                if !packet.syn && packet.payloadBytes == 0
                    && packet.timestamp.timeIntervalSince(closed.closedAt) <= linger
                {
                    return emitted
                }
                recentlyClosed.removeValue(forKey: packet.key)
            }
            if flows.count >= configuration.maxActiveFlows,
                let oldest = flows.min(by: { $0.value.lastSeen < $1.value.lastSeen })
            {
                flows.removeValue(forKey: oldest.key)
                emitted.append(record(for: oldest.value))
            }
            flowsCreated += 1
            let uid = FlowUID.generate(using: &generator)
            let (initiator, responder): (FlowEndpoint, FlowEndpoint) =
                (packet.transport == .tcp && packet.syn && packet.ack)
                ? (packet.destination, packet.source)
                : (packet.source, packet.destination)
            entry = Entry(
                uid: uid,
                initiator: initiator,
                responder: responder,
                transport: packet.transport,
                service: Self.service(forPort: responder.port, transport: packet.transport),
                firstSeen: packet.timestamp,
                lastSeen: packet.timestamp,
                icmpType: packet.icmpType,
                icmpCode: packet.icmpCode
            )
        }

        let fromOriginator = packet.source == entry.initiator
        if fromOriginator {
            entry.origPackets += 1
            entry.origBytes += packet.payloadBytes
            entry.origIPBytes += packet.ipBytes
        } else {
            entry.respPackets += 1
            entry.respBytes += packet.payloadBytes
            entry.respIPBytes += packet.ipBytes
        }
        if packet.timestamp > entry.lastSeen {
            entry.lastSeen = packet.timestamp
        }

        if packet.transport == .tcp {
            updateTCPState(&entry, packet: packet, fromOriginator: fromOriginator)
        }
        appendHistory(&entry, packet: packet, fromOriginator: fromOriginator)
        flows[packet.key] = entry

        if packet.transport == .tcp, isTerminated(entry) {
            flows.removeValue(forKey: packet.key)
            recordClosed(key: packet.key, uid: entry.uid, at: packet.timestamp)
            emitted.append(record(for: entry))
        }
        return emitted
    }

    /// Expires flows that have been inactive longer than `inactivityTimeout`
    /// as of `now`. Useful for driving timeout sweeps on quiet live captures.
    public mutating func expireIdle(at now: Date) -> [Flow] {
        lastSweepAt = now
        return expire(before: now)
    }

    // MARK: - Active snapshots (periodic reporting)

    /// Cumulative records for every currently active flow, **without**
    /// closing anything: counters, state, history, and Community ID reflect
    /// what has been seen so far, and the same flow keeps accumulating (and
    /// keeps its UID) afterwards. This is the primitive behind periodic
    /// "live flows" reporting; the flow's *final* record still arrives from
    /// ``observe(_:)`` (termination/expiry) or ``flush()``.
    ///
    /// Records are sorted (first seen, then originator) so repeated
    /// snapshots render stably.
    public func snapshot() -> [Flow] {
        flows.values
            .map(record(for:))
            .sorted {
                ($0.start, $0.originator.description) < ($1.start, $1.originator.description)
            }
    }

    /// Packet-driven periodic snapshots: returns ``snapshot()`` whenever
    /// `interval` has elapsed since the last report, `nil` otherwise. The
    /// first call anchors the cadence (and returns `nil`), so nothing is
    /// reported until a full interval has passed — call it once per packet
    /// alongside ``observe(_:)``:
    ///
    /// ```swift
    /// closed += table.observe(sample)
    /// if let actives = table.snapshotIfDue(at: sample.timestamp, every: .seconds(10)) {
    ///     report(actives)
    /// }
    /// ```
    ///
    /// Time is the injected packet timestamp, so replaying a capture
    /// reproduces the same snapshot cadence it had live. (Like expiry, this
    /// is evaluated when packets arrive; a silent interface reports nothing
    /// until the next packet.)
    public mutating func snapshotIfDue(at now: Date, every interval: Duration) -> [Flow]? {
        guard let last = lastSnapshotAt else {
            lastSnapshotAt = now
            return nil
        }
        guard now.timeIntervalSince(last) >= interval.secondsDouble else { return nil }
        lastSnapshotAt = now
        return snapshot()
    }

    /// Closes and returns every remaining flow (end of capture), oldest
    /// first.
    public mutating func flush() -> [Flow] {
        let records = flows.values
            .map(record(for:))
            .sorted { $0.start < $1.start }
        flows.removeAll()
        recentlyClosed.removeAll()
        return records
    }

    // MARK: - State transitions

    private func updateTCPState(_ entry: inout Entry, packet: FlowPacket, fromOriginator: Bool) {
        if packet.syn && !packet.ack && fromOriginator { entry.origSyn = true }
        if packet.syn && packet.ack && !fromOriginator { entry.respSynAck = true }
        if packet.fin { if fromOriginator { entry.origFin = true } else { entry.respFin = true } }
        if packet.rst { if fromOriginator { entry.origRst = true } else { entry.respRst = true } }
    }

    private func isTerminated(_ entry: Entry) -> Bool {
        (entry.origFin && entry.respFin) || entry.origRst || entry.respRst
    }

    /// Appends Zeek history letters for the packet, once per direction+kind:
    /// uppercase from the originator, lowercase from the responder. S=SYN,
    /// H=SYN+ACK, A=pure ACK, D=data, F=FIN, R=RST.
    private func appendHistory(_ entry: inout Entry, packet: FlowPacket, fromOriginator: Bool) {
        func add(_ base: Character) {
            let letter = fromOriginator ? base : Character(base.lowercased())
            if entry.historySeen.insert(letter).inserted {
                entry.history.append(letter)
            }
        }
        if packet.syn && packet.ack {
            add("H")
        } else if packet.syn {
            add("S")
        }
        if packet.rst {
            add("R")
            return
        }
        if packet.payloadBytes > 0 {
            add("D")
        }
        if packet.fin {
            add("F")
        }
        if packet.ack && !packet.syn && !packet.fin && packet.payloadBytes == 0 {
            add("A")
        }
    }

    /// A pragmatic subset of Zeek's `conn_state` vocabulary.
    private func connectionState(_ entry: Entry) -> ConnState {
        guard entry.transport == .tcp else {
            // UDP/ICMP/other: a reply seen means the exchange completed.
            return entry.respPackets > 0 ? .finished : .attempted
        }
        let established = entry.origSyn && entry.respSynAck
        if !entry.origSyn && !entry.respSynAck { return .other }  // midstream
        if entry.origSyn && !entry.respSynAck {
            if entry.respRst { return .rejected }
            if entry.origRst { return .resetBeforeEstablished }
            if entry.origFin { return .halfOpenClose }
            return .attempted
        }
        if established && entry.origFin && entry.respFin { return .finished }
        if entry.origRst { return .resetByOriginator }
        if entry.respRst { return .resetByResponder }
        return .established  // established, not cleanly closed
    }

    private mutating func expireIfDue(before now: Date) -> [Flow] {
        let cadence = min(
            configuration.sweepInterval.secondsDouble,
            configuration.inactivityTimeout.secondsDouble
        )
        if let lastSweepAt, now.timeIntervalSince(lastSweepAt) < cadence {
            return []
        }
        lastSweepAt = now
        return expire(before: now)
    }

    private mutating func expire(before now: Date) -> [Flow] {
        let timeout = configuration.inactivityTimeout.secondsDouble
        let expiredKeys = flows.filter {
            now.timeIntervalSince($0.value.lastSeen) > timeout
        }.keys
        var records: [Flow] = []
        for key in expiredKeys {
            if let entry = flows.removeValue(forKey: key) {
                records.append(record(for: entry))
            }
        }
        let linger = configuration.closeLinger.secondsDouble
        recentlyClosed = recentlyClosed.filter {
            now.timeIntervalSince($0.value.closedAt) <= linger
        }
        return records.sorted { $0.start < $1.start }
    }

    private mutating func recordClosed(key: FlowKey, uid: String, at now: Date) {
        let linger = configuration.closeLinger.secondsDouble
        guard linger > 0 else { return }
        recentlyClosed[key] = ClosedFlow(uid: uid, closedAt: now)
        if recentlyClosed.count > configuration.maxActiveFlows {
            recentlyClosed = recentlyClosed.filter {
                now.timeIntervalSince($0.value.closedAt) <= linger
            }
            if recentlyClosed.count > configuration.maxActiveFlows,
                let oldest = recentlyClosed.min(by: { $0.value.closedAt < $1.value.closedAt })
            {
                recentlyClosed.removeValue(forKey: oldest.key)
            }
        }
    }

    private func record(for entry: Entry) -> Flow {
        Flow(
            start: entry.firstSeen,
            uid: entry.uid,
            originator: entry.initiator,
            responder: entry.responder,
            transport: entry.transport,
            service: entry.service,
            duration: max(0, entry.lastSeen.timeIntervalSince(entry.firstSeen)),
            originatorBytes: entry.origBytes,
            responderBytes: entry.respBytes,
            originatorPackets: entry.origPackets,
            responderPackets: entry.respPackets,
            originatorIPBytes: entry.origIPBytes,
            responderIPBytes: entry.respIPBytes,
            state: connectionState(entry),
            history: entry.history,
            communityID: CommunityID.compute(
                transport: entry.transport,
                source: entry.initiator,
                destination: entry.responder,
                icmpType: entry.icmpType,
                icmpCode: entry.icmpCode,
                seed: configuration.communityIDSeed),
            icmpType: entry.icmpType,
            icmpCode: entry.icmpCode
        )
    }

    /// A first-cut, port-based service guess. Analyzer-derived service
    /// (via ``noteService(_:for:)``) overrides it when the analyzer framework
    /// identifies the real protocol.
    private static func service(forPort port: UInt16, transport: TransportProtocol) -> String? {
        if port == 53 && (transport == .udp || transport == .tcp) {
            return "dns"
        }
        guard transport == .tcp else { return nil }
        switch port {
        case 80, 8080, 8000, 8888: return "http"
        case 443, 8443: return "ssl"
        case 22: return "ssh"
        case 21: return "ftp"
        case 23: return "telnet"
        case 25, 587: return "smtp"
        default: return nil
        }
    }
}
