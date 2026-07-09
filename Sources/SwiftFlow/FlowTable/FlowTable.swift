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

        public init(
            inactivityTimeout: Duration = .seconds(60),
            communityIDSeed: UInt16 = 0
        ) {
            self.inactivityTimeout = inactivityTimeout
            self.communityIDSeed = communityIDSeed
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

    private let configuration: Configuration
    private var flows: [FlowKey: Entry] = [:]
    private var generator = SystemRandomNumberGenerator()
    /// When the last periodic active snapshot was taken (anchored by the
    /// first ``snapshotIfDue(at:every:)`` call).
    private var lastSnapshotAt: Date?

    /// UIDs kept keyed by flow, retained past terminal close so a transaction
    /// completing on the closing packet can still be stamped. Cleared at
    /// flush.
    private var uidByKey: [FlowKey: String] = [:]

    /// Total distinct flows created over the table's lifetime.
    public private(set) var flowsCreated = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var activeFlowCount: Int { flows.count }

    /// The UID assigned to a flow, if seen (including one that has already
    /// closed this session).
    public func uid(for key: FlowKey) -> String? { uidByKey[key] }

    /// Records an analyzer-derived service (e.g. `http`, `ssl`) on an open
    /// flow, so its record reflects the real protocol rather than the port
    /// heuristic. A no-op once closed.
    public mutating func noteService(_ service: String, for key: FlowKey) {
        flows[key]?.service = service
    }

    /// Accounts for one packet. Returns records that became due: any flows
    /// that timed out, plus this flow if the packet terminated it (both FINs,
    /// or a RST).
    public mutating func observe(_ packet: FlowPacket) -> [Flow] {
        var emitted = expire(before: packet.timestamp)

        var entry: Entry
        if let existing = flows[packet.key] {
            entry = existing
        } else {
            flowsCreated += 1
            let uid = FlowUID.generate(using: &generator)
            uidByKey[packet.key] = uid
            entry = Entry(
                uid: uid,
                initiator: packet.source,
                responder: packet.destination,
                transport: packet.transport,
                service: Self.service(forPort: packet.destination.port),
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
        entry.lastSeen = packet.timestamp

        if packet.transport == .tcp {
            updateTCPState(&entry, packet: packet, fromOriginator: fromOriginator)
        }
        appendHistory(&entry, packet: packet, fromOriginator: fromOriginator)
        flows[packet.key] = entry

        if packet.transport == .tcp, isTerminated(entry) {
            flows.removeValue(forKey: packet.key)
            emitted.append(record(for: entry))
        }
        return emitted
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
        uidByKey.removeAll()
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

    /// Appends a Zeek history letter for the packet, once per direction+kind:
    /// uppercase from the originator, lowercase from the responder. S=SYN,
    /// H=SYN+ACK, A=ACK, D=data, F=FIN, R=RST.
    private func appendHistory(_ entry: inout Entry, packet: FlowPacket, fromOriginator: Bool) {
        guard let base = Self.historyLetter(packet) else { return }
        let letter = fromOriginator ? base : Character(base.lowercased())
        if entry.historySeen.insert(letter).inserted {
            entry.history.append(letter)
        }
    }

    private static func historyLetter(_ packet: FlowPacket) -> Character? {
        if packet.syn && packet.ack { return "H" }
        if packet.syn { return "S" }
        if packet.rst { return "R" }
        if packet.fin { return "F" }
        if packet.payloadBytes > 0 { return "D" }
        if packet.ack { return "A" }
        return nil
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
            if entry.origFin { return .halfOpenClose }
            return .attempted
        }
        if established && entry.origFin && entry.respFin { return .finished }
        if entry.origRst { return .resetByOriginator }
        if entry.respRst { return .resetByResponder }
        return .established  // established, not cleanly closed
    }

    private mutating func expire(before now: Date) -> [Flow] {
        let timeout = configuration.inactivityTimeout.secondsDouble
        let expiredKeys = flows.filter {
            now.timeIntervalSince($0.value.lastSeen) > timeout
        }.keys
        var records: [Flow] = []
        for key in expiredKeys {
            if let entry = flows.removeValue(forKey: key) {
                uidByKey.removeValue(forKey: key)
                records.append(record(for: entry))
            }
        }
        return records.sorted { $0.start < $1.start }
    }

    private func record(for entry: Entry) -> Flow {
        Flow(
            start: entry.firstSeen,
            uid: entry.uid,
            originator: entry.initiator,
            responder: entry.responder,
            transport: entry.transport,
            service: entry.service,
            duration: entry.lastSeen.timeIntervalSince(entry.firstSeen),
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
    private static func service(forPort port: UInt16) -> String? {
        switch port {
        case 80, 8080: "http"
        case 443: "ssl"
        case 53: "dns"
        case 22: "ssh"
        case 21: "ftp"
        case 23: "telnet"
        case 25, 587: "smtp"
        default: nil
        }
    }
}
