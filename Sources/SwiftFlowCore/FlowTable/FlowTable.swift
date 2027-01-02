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
        /// The same for a TCP connection in which both sides have sent something
        /// and neither has ended it. `nil` means five times `inactivityTimeout`,
        /// which by default is 5 minutes, as in Zeek.
        public var establishedTimeout: Duration?
        /// The Community ID seed (0 for cross-tool correlation).
        public var communityIDSeed: UInt16
        /// Hard upper bound on concurrently tracked flows; when reached, the
        /// least-recently-seen flow is evicted and emitted.
        public var maxActiveFlows: Int
        /// Minimum capture-time interval between idle-expiry sweeps. A sweep
        /// takes time in proportion to the flows it expires.
        public var sweepInterval: Duration
        /// How long after a TCP FIN/RST close to retain the flow's UID (so
        /// closing-packet transactions can still be stamped) and absorb
        /// trailing ACKs, duplicate FINs, and retransmissions instead of
        /// creating ghost flows.
        public var closeLinger: Duration

        public init(
            inactivityTimeout: Duration = .seconds(60),
            establishedTimeout: Duration? = nil,
            communityIDSeed: UInt16 = 0,
            maxActiveFlows: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            closeLinger: Duration = .seconds(5)
        ) {
            self.inactivityTimeout = inactivityTimeout
            self.establishedTimeout = establishedTimeout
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
        /// Only the port suggests `service` so far.
        var isServiceGuessed = true
        /// The service noted last, which is usually noted again.
        var lastService: String?
        var details: ProtocolDetails?
        let firstSeen: Date
        var lastSeen: Date

        var origPackets = 0, origBytes = 0, origIPBytes = 0, origDatagramBytes = 0
        var respPackets = 0, respBytes = 0, respIPBytes = 0, respDatagramBytes = 0

        // TCP handshake / teardown state.
        var origSyn = false, respSynAck = false
        var origFin = false, respFin = false
        var origRst = false, respRst = false

        var history = ""
        /// Which history letters are already present, as ``HistoryEvent`` bits
        /// (the responder's in the high byte).
        var historySeen: UInt16 = 0
        var sequence = TCPSequenceTracker()
        var origAccount = TCPByteAccount(), respAccount = TCPByteAccount()

        // ICMP type/code from the first packet (reported in the port columns
        // Zeek-style; the flow key itself carries no ports).
        var icmpType: UInt8?
        var icmpCode: UInt8?

        // TCP SYN / SYN-ACK fingerprints (FoxIO JA4T / JA4TS).
        var ja4t: String?
        var ja4ts: String?
        // VLAN IDs & outer tunnel provenance from the first packet.
        var vlanIDs: [UInt16] = []
        var tunnel: TunnelInfo?
        var tunnelParents: [String] = []
        /// Kept once a transaction has needed it.
        var communityID: String?

        /// Whether this is a TCP connection that may be silent for long.
        var isEstablished: Bool {
            transport == .tcp && respPackets > 0 && !origFin && !respFin && !origRst && !respRst
        }

        mutating func note(_ name: String) {
            guard name != lastService else { return }
            service = Flow.services(isServiceGuessed ? nil : service, adding: name)
            (isServiceGuessed, lastService) = (false, name)
        }
    }

    private struct ClosedFlow {
        let uid: String
        let initiator: FlowEndpoint
        var closedAt: Date
        /// `nil` when the flow's packets carried no sequence numbers.
        let sequence: TCPSequenceTracker?
    }

    private enum Outcome {
        case open
        case terminated
        /// The packet is the SYN of a new connection on the same 4-tuple.
        case superseded
    }

    private let configuration: Configuration
    private let inactivityTimeout: Double
    private let establishedTimeout: Double
    private let closeLinger: Double
    private let sweepCadence: Double
    /// Active flows, most recently seen first.
    private var flows = IdleMap<FlowKey, Entry>()
    private var generator = SystemRandomNumberGenerator()
    /// When the last periodic active snapshot was taken (anchored by the
    /// first ``snapshotIfDue(at:every:)`` call).
    private var lastSnapshotAt: Date?
    private var sweepClock = SweepClock()

    /// Recently-closed TCP flows, retained briefly (bounded by `closeLinger`
    /// and `maxActiveFlows`) so a transaction completing on the closing
    /// packet can still be stamped and trailing packets don't spawn ghost
    /// flows.
    private var recentlyClosed = LRUMap<FlowKey, ClosedFlow>()

    /// Total distinct flows created over the table's lifetime.
    public private(set) var flowsCreated = 0

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
        self.inactivityTimeout = configuration.inactivityTimeout.secondsDouble
        self.establishedTimeout = max(
            inactivityTimeout, configuration.establishedTimeout?.secondsDouble ?? 5 * inactivityTimeout)
        self.closeLinger = configuration.closeLinger.secondsDouble
        self.sweepCadence = min(configuration.sweepInterval.secondsDouble, inactivityTimeout)
    }

    public var activeFlowCount: Int { flows.count }

    /// The UID assigned to a flow, if currently active or recently closed.
    public func uid(for key: FlowKey) -> String? {
        uid(for: key, hash: LRUMap<FlowKey, Entry>.hash(key))
    }

    func uid(for key: FlowKey, hash: UInt32) -> String? {
        flows.read(key, hash: hash) { $0.uid } ?? recentlyClosed.read(key, hash: hash) { $0.uid }
    }

    /// Whether `source` opened a flow that is active or closed recently.
    func isInitiator(_ source: FlowEndpoint, of key: FlowKey, hash: UInt32) -> Bool? {
        flows.read(key, hash: hash) { $0.initiator == source }
            ?? recentlyClosed.read(key, hash: hash) { $0.initiator == source }
    }

    /// ``uid(for:hash:)`` that also records the service of an open flow that
    /// has none, for protocols that one packet identifies.
    mutating func uid(for key: FlowKey, hash: UInt32, identifiedAs service: String) -> String? {
        var uid: String?
        flows.modify(key, hash: hash) { entry in
            if entry.isServiceGuessed { entry.note(service) }
            uid = entry.uid
        }
        return uid ?? recentlyClosed.read(key, hash: hash) { $0.uid }
    }

    /// Records an analyzer-derived service (e.g. `http`, `ssl`) on an open
    /// flow, so its record reflects the real protocol rather than the port
    /// heuristic. Further services are added to the first, as in `smtp,ssl`.
    /// A no-op once closed.
    public mutating func noteService(_ service: String, for key: FlowKey) {
        flows.modify(key) { $0.note(service) }
    }

    /// ``noteService(_:for:)`` for the flow with this exact UID, leaving a
    /// newer flow on the same key alone. Returns the flow's Community ID,
    /// `nil` when it is not open.
    mutating func noteService(
        _ service: String, for key: FlowKey, hash: UInt32, uid: String
    ) -> String? {
        let seed = configuration.communityIDSeed
        var communityID: String?
        flows.modify(key, hash: hash) { entry in
            guard entry.uid == uid else { return }
            entry.note(service)
            if entry.communityID == nil {
                entry.communityID = Self.communityID(of: entry, seed: seed)
            }
            communityID = entry.communityID
        }
        return communityID
    }

    /// Adds facts about an open flow to its record. Returns whether it is open.
    mutating func noteDetails(_ details: ProtocolDetails, for key: FlowKey, hash: UInt32, uid: String) -> Bool {
        var isOpen = false
        flows.modify(key, hash: hash) { entry in
            guard entry.uid == uid else { return }
            isOpen = true
            entry.details = entry.details?.adding(details) ?? details
        }
        return isOpen
    }

    private static func communityID(of entry: Entry, seed: UInt16) -> String? {
        CommunityID.compute(
            transport: entry.transport,
            source: entry.initiator,
            destination: entry.responder,
            icmpType: entry.icmpType,
            icmpCode: entry.icmpCode,
            seed: seed)
    }

    /// Accounts for one packet. Returns records that became due: any flows
    /// that timed out (or were evicted at capacity), plus this flow if the
    /// packet terminated it (both FINs and what acknowledges them, or a RST). A SYN with a new sequence
    /// number on an open TCP flow also ends it: the packet belongs to the
    /// next connection on the same 4-tuple.
    public mutating func observe(_ packet: FlowPacket) -> [Flow] {
        observe(packet, hash: LRUMap<FlowKey, Entry>.hash(packet.key))
    }

    /// ``observe(_:)`` for a caller that has the key's hash already.
    ///
    /// - Parameter parent: The UID of the innermost tunnel around the packet.
    mutating func observe(_ packet: FlowPacket, hash: UInt32, in parent: String? = nil) -> [Flow] {
        if !closedWithGuess.isEmpty { closedWithGuess.removeAll() }
        var emitted = expireIfDue(before: packet.timestamp)
        let isFromA = packet.source == packet.key.a

        var outcome = account(packet, hash, fromA: isFromA, in: parent)
        if case .superseded? = outcome {
            if let entry = flows.remove(packet.key, hash: hash) { emitted.append(closingRecord(for: entry)) }
            outcome = nil
        } else if outcome == nil, isStraggler(packet, hash, fromA: isFromA) {
            return emitted
        }
        if outcome == nil {
            if let evicted = open(packet, hash) { emitted.append(closingRecord(for: evicted)) }
            outcome = account(packet, hash, fromA: isFromA, in: parent)
        }
        if case .terminated? = outcome, let entry = flows.remove(packet.key, hash: hash) {
            recordClosed(
                key: packet.key, hash: hash, uid: entry.uid, initiator: entry.initiator,
                sequence: packet.sequence == nil ? nil : entry.sequence, at: packet.timestamp)
            emitted.append(closingRecord(for: entry))
        }
        return emitted
    }

    /// Adds a packet to its flow in place, or returns `nil` when none is
    /// open.
    private mutating func account(
        _ packet: FlowPacket, _ hash: UInt32, fromA isFromA: Bool, in parent: String?
    ) -> Outcome? {
        flows.update(packet.key, hash: hash) { entry in
            var isFIN = packet.fin
            if packet.transport == .tcp, let sequence = packet.sequence {
                if entry.sequence.startsNewConnection(
                    fromA: isFromA, sequence: sequence,
                    syn: packet.syn, ack: packet.ack, rst: packet.rst)
                {
                    return .superseded
                }
                if isFIN,
                    entry.sequence.isStaleFIN(
                        fromA: isFromA, sequence: sequence,
                        payloadCount: packet.payloadBytes, syn: packet.syn)
                {
                    isFIN = false
                }
                if !packet.rst {
                    entry.sequence.note(
                        fromA: isFromA, sequence: sequence,
                        payloadCount: packet.payloadBytes, syn: packet.syn)
                }
            }

            if let parent, entry.tunnelParents.last != parent {
                Self.note(parent, in: &entry.tunnelParents)
            }
            let fromOriginator = packet.source == entry.initiator
            if let sequence = packet.sequence, !packet.rst {
                Self.count(packet, sequence, fin: isFIN, fromOriginator: fromOriginator, in: &entry)
            }
            if fromOriginator {
                entry.origPackets += 1
                entry.origBytes += packet.payloadBytes
                entry.origIPBytes += packet.ipBytes
                entry.origDatagramBytes += packet.datagramBytes
            } else {
                entry.respPackets += 1
                entry.respBytes += packet.payloadBytes
                entry.respIPBytes += packet.ipBytes
                entry.respDatagramBytes += packet.datagramBytes
            }
            // As in Zeek, the last acknowledgment does not prolong a closed connection.
            if packet.timestamp > entry.lastSeen, !(entry.origFin && entry.respFin) {
                entry.lastSeen = packet.timestamp
            }
            if packet.transport == .tcp {
                Self.updateTCPState(
                    &entry, packet: packet, fin: isFIN, fromOriginator: fromOriginator)
            }
            Self.appendHistory(&entry, packet: packet, fromOriginator: fromOriginator)
            return packet.transport == .tcp && Self.isTerminated(entry) ? .terminated : .open
        }
    }

    /// A flow may move between many tunnels, but not without end.
    private static func note(_ parent: String, in parents: inout [String]) {
        if parents.count < 64, !parents.contains(parent) { parents.append(parent) }
    }

    private static func count(
        _ packet: FlowPacket, _ sequence: UInt32, fin: Bool, fromOriginator: Bool, in entry: inout Entry
    ) {
        if fromOriginator {
            entry.origAccount.note(
                sequence: sequence, payloadCount: packet.payloadBytes, syn: packet.syn, fin: fin)
            if let number = packet.acknowledgment { entry.respAccount.noteAcknowledgment(number) }
        } else {
            entry.respAccount.note(
                sequence: sequence, payloadCount: packet.payloadBytes, syn: packet.syn, fin: fin)
            if let number = packet.acknowledgment { entry.origAccount.noteAcknowledgment(number) }
        }
    }

    /// Creates the flow for a packet that has none, returning the flow
    /// evicted to make room, if any.
    private mutating func open(_ packet: FlowPacket, _ hash: UInt32) -> Entry? {
        let previous = recentlyClosed.remove(packet.key, hash: hash)
        let evicted = flows.count >= configuration.maxActiveFlows ? flows.popLRU()?.value : nil
        flowsCreated += 1
        let isReply: Bool
        if packet.transport == .tcp, packet.syn {
            isReply = packet.ack
        } else if let previous,
            packet.timestamp.timeIntervalSince(previous.closedAt) <= closeLinger
        {
            // More data after a close that did not end the connection (a
            // forged RST, say): the same two sides keep their roles.
            isReply = packet.source != previous.initiator
        } else {
            isReply = false
        }
        let (initiator, responder) =
            isReply ? (packet.destination, packet.source) : (packet.source, packet.destination)
        var entry = Entry(
            uid: FlowUID.generate(using: &generator),
            initiator: initiator,
            responder: responder,
            transport: packet.transport,
            service: Self.service(forPort: responder.port, transport: packet.transport),
            firstSeen: packet.timestamp,
            lastSeen: packet.timestamp,
            icmpType: packet.icmpType,
            icmpCode: packet.icmpCode,
            vlanIDs: packet.vlanIDs,
            tunnel: packet.tunnel
        )
        // The first packet went the other way.
        if isReply, packet.syn { entry.history = "^" }
        flows.upsert(packet.key, hash: hash, value: entry)
        return evicted
    }

    /// Whether a packet with no open flow belongs to one that just closed, so
    /// it must not create a ghost flow.
    private func isStraggler(_ packet: FlowPacket, _ hash: UInt32, fromA isFromA: Bool) -> Bool {
        guard packet.transport == .tcp, let closed = recentlyClosed.value(for: packet.key, hash: hash),
            packet.timestamp.timeIntervalSince(closed.closedAt) <= closeLinger
        else { return false }
        guard let sequence = packet.sequence, let tracker = closed.sequence else {
            return !packet.syn && packet.payloadBytes == 0
        }
        return tracker.isStraggler(
            fromA: isFromA, sequence: sequence, payloadCount: packet.payloadBytes,
            syn: packet.syn, ack: packet.ack, rst: packet.rst)
    }

    /// Expires flows that have been inactive longer than `inactivityTimeout`
    /// as of `now`. Useful for driving timeout sweeps on quiet live captures.
    public mutating func expireIdle(at now: Date) -> [Flow] {
        closedWithGuess.removeAll()
        sweepClock.noteSweep(at: now.timeIntervalSinceReferenceDate)
        return expire(before: now)
    }

    /// ``expireIdle(at:)`` at the pace of ``observe(_:)``.
    mutating func sweepIfDue(at now: Date) -> [Flow] {
        closedWithGuess.removeAll()
        return expireIfDue(before: now)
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
                $0.start != $1.start
                    ? $0.start < $1.start
                    : $0.originator.description < $1.originator.description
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
        guard now.timeIntervalSince(last) >= interval.secondsDouble else {
            // One packet stamped far in the future must not end reporting:
            // once the table's clock has moved back, re-anchor the cadence.
            if let latest = sweepClock.latest, last.timeIntervalSinceReferenceDate > latest {
                lastSnapshotAt = now
            }
            return nil
        }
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

    private static func updateTCPState(
        _ entry: inout Entry, packet: FlowPacket, fin: Bool, fromOriginator: Bool
    ) {
        if packet.syn && !packet.ack && fromOriginator {
            entry.origSyn = true
            if entry.ja4t == nil, let fp = packet.ja4t { entry.ja4t = fp }
        }
        if packet.syn && packet.ack && !fromOriginator {
            entry.respSynAck = true
            if entry.ja4ts == nil, let fp = packet.ja4ts { entry.ja4ts = fp }
        }
        if fin { if fromOriginator { entry.origFin = true } else { entry.respFin = true } }
        if packet.rst { if fromOriginator { entry.origRst = true } else { entry.respRst = true } }
    }

    private static func isTerminated(_ entry: Entry) -> Bool {
        if entry.origRst || entry.respRst { return true }
        // The last acknowledgment is part of the connection too.
        return entry.origFin && entry.respFin && entry.origAccount.isFinishSettled && entry.respAccount.isFinishSettled
    }

    /// The Zeek history letters a packet can add, as bits of
    /// `Entry.historySeen`.
    private enum HistoryEvent: UInt16 {
        case synAck = 1, syn = 2, rst = 4, data = 8, fin = 16, ack = 32

        func letter(fromOriginator: Bool) -> Character {
            switch self {
            case .synAck: fromOriginator ? "H" : "h"
            case .syn: fromOriginator ? "S" : "s"
            case .rst: fromOriginator ? "R" : "r"
            case .data: fromOriginator ? "D" : "d"
            case .fin: fromOriginator ? "F" : "f"
            case .ack: fromOriginator ? "A" : "a"
            }
        }
    }

    /// Appends Zeek history letters for the packet, once per direction+kind:
    /// uppercase from the originator, lowercase from the responder. S=SYN,
    /// H=SYN+ACK, A=pure ACK, D=data, F=FIN, R=RST.
    private static func appendHistory(
        _ entry: inout Entry, packet: FlowPacket, fromOriginator: Bool
    ) {
        func add(_ event: HistoryEvent) {
            let bit = fromOriginator ? event.rawValue : event.rawValue << 8
            guard entry.historySeen & bit == 0 else { return }
            entry.historySeen |= bit
            entry.history.append(event.letter(fromOriginator: fromOriginator))
        }
        if packet.syn { add(packet.ack ? .synAck : .syn) }
        if packet.rst {
            add(.rst)
            return
        }
        if packet.payloadBytes > 0 || packet.transport == .udp { add(.data) }
        if packet.fin { add(.fin) }
        if packet.ack && !packet.syn && !packet.fin && packet.payloadBytes == 0 { add(.ack) }
    }

    /// A pragmatic subset of Zeek's `conn_state` vocabulary.
    private func connectionState(_ entry: Entry) -> ConnState {
        guard entry.transport == .tcp else {
            // UDP/ICMP/other: a reply seen means the exchange completed.
            return entry.respPackets > 0 ? .finished : .attempted
        }
        if !entry.origSyn && !entry.respSynAck { return .other }  // midstream
        if entry.origPackets == 0 {
            if entry.respRst { return .resetWithoutOriginator }
            return entry.respFin ? .halfOpenCloseByResponder : .other
        }
        // Data or a FIN from the responder shows the handshake completed even
        // when the capture missed the SYN-ACK.
        let answered = entry.respSynAck || entry.respBytes > 0 || entry.respFin
        if !answered {
            if entry.respRst { return .rejected }
            if entry.origRst { return .resetBeforeEstablished }
            if entry.origFin { return .halfOpenClose }
            return .attempted
        }
        if entry.origFin && entry.respFin { return .finished }
        if entry.origRst { return .resetByOriginator }
        if entry.respRst { return .resetByResponder }
        if entry.origFin { return .closedByOriginator }
        return entry.respFin ? .closedByResponder : .established
    }

    private mutating func expireIfDue(before now: Date) -> [Flow] {
        switch sweepClock.tick(
            at: now.timeIntervalSinceReferenceDate, interval: sweepCadence,
            timeout: inactivityTimeout)
        {
        case .notDue:
            return []
        case .due:
            break
        case .rewound:
            flows.updateAll { $0.lastSeen = min($0.lastSeen, now) }
            recentlyClosed.updateAll { $0.closedAt = min($0.closedAt, now) }
        }
        return expire(before: now)
    }

    private mutating func expire(before now: Date) -> [Flow] {
        let disorder = sweepClock.disorder(
            sweepingAt: now.timeIntervalSinceReferenceDate,
            horizon: max(establishedTimeout, closeLinger))
        let expired = flows.removeIdle(
            longerThan: inactivityTimeout, patience: establishedTimeout, disorder: disorder,
            isPatient: \.isEstablished, idleTime: { now.timeIntervalSince($0.lastSeen) })
        _ = recentlyClosed.removeIdle(longerThan: closeLinger, disorder: disorder) {
            now.timeIntervalSince($0.closedAt)
        }
        return expired.map { closingRecord(for: $0) }.sorted { $0.start < $1.start }
    }

    private mutating func recordClosed(
        key: FlowKey, hash: UInt32, uid: String, initiator: FlowEndpoint, sequence: TCPSequenceTracker?,
        at now: Date
    ) {
        guard closeLinger > 0 else { return }
        if recentlyClosed.count >= configuration.maxActiveFlows {
            _ = recentlyClosed.popLRU()
        }
        recentlyClosed.upsert(
            key, hash: hash,
            value: ClosedFlow(uid: uid, initiator: initiator, closedAt: now, sequence: sequence))
    }

    /// The closed flows of the last call whose service only the port suggests.
    private(set) var closedWithGuess: Set<String> = []

    /// The record of a flow that leaves the table.
    private mutating func closingRecord(for entry: Entry) -> Flow {
        if entry.isServiceGuessed, entry.service != nil { closedWithGuess.insert(entry.uid) }
        return record(for: entry)
    }

    private func record(for entry: Entry) -> Flow {
        let isCounted = entry.origAccount.isUsed || entry.respAccount.isUsed
        let sent = isCounted ? entry.origAccount.totals : nil
        let received = isCounted ? entry.respAccount.totals : nil
        var flow = Flow(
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
            communityID: entry.communityID
                ?? Self.communityID(of: entry, seed: configuration.communityIDSeed),
            icmpType: entry.icmpType,
            icmpCode: entry.icmpCode,
            ja4t: entry.ja4t,
            ja4ts: entry.ja4ts,
            vlanIDs: entry.vlanIDs,
            tunnel: entry.tunnel,
            originatorDatagramBytes: entry.origDatagramBytes,
            responderDatagramBytes: entry.respDatagramBytes,
            originatorStreamBytes: sent?.sent,
            responderStreamBytes: received?.sent,
            missedBytes: sent.flatMap { sent in received.map { sent.missing + $0.missing } }
        )
        flow.details = entry.details
        if !entry.tunnelParents.isEmpty { flow.tunnelParents = entry.tunnelParents }
        return flow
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
