import Foundation
import SwiftPacketCore

/// The one-pass analysis loop: a single decode of each packet drives flow
/// tracking, packet inspection, anomaly detection, correlation of DNS, QUIC,
/// DTLS and other UDP protocols,
/// and app-layer TCP stream analysis, publishing typed ``FlowEvent``s to a bus.
///
/// Every transaction is stamped with its flow UID and feeds its
/// analyzer-derived service back to the flow table, so flow records,
/// transaction events, and file events all share one connection identity.
/// Detection engines and log renderers subscribe like any other sink.
///
/// Supports both arbitrary `AsyncSequence<CapturedPacket>` pipelines
/// (``run(_:bus:)``) and SwiftPacket 0.4's zero-copy ``PacketSource`` borrow
/// loop (``run(source:bus:batchSize:)``).
public struct FlowEngine: Sendable {
    public struct Configuration: Sendable {
        public var reassembler: TCPReassembler.Configuration
        public var flowTable: FlowTable.Configuration
        public var dns: DNSTransactionTracker.Configuration
        public var quic: QUICConnectionTracker.Configuration
        public var dtls: DTLSConnectionTracker.Configuration
        public var kerberos: KerberosUDPTracker.Configuration
        /// SIP, DHCP, NTP, CoAP, syslog, RADIUS and SNMP over UDP.
        public var datagrams: DatagramTracker.Configuration
        /// DNP3 over UDP. Over TCP it is an ordinary analyzer.
        public var dnp3: DNP3Tracker.Configuration
        /// Follows the data connections of FTP, and reports each as an
        /// `ftp-data` transaction with its file. Needs an analyzer for FTP.
        /// `nil` turns it off.
        public var ftpData: FTPDataChannelTracker.Configuration?
        /// Reads the flow records of NetFlow and IPFIX, and reports each as an
        /// `.exportedFlow` event. `nil` turns it off.
        public var flowExports: FlowExportReader.Configuration?
        /// The decoder registry backing the shared session.
        public var decoders: DecoderRegistry
        /// Publish a `.packet` event for every decoded IP packet. On by
        /// default; turn off when no sink inspects packets.
        public var packetEvents: Bool
        /// Publish `.weird` events for per-packet anomalies, reassembly gaps,
        /// and HTTP framing/smuggling anomalies. Off by default so pipelines
        /// that don't consume them pay nothing (checksum validation costs per
        /// packet).
        public var weirdDetection: Bool
        /// When set, re-report every active flow (cumulative records) as an
        /// `.activeFlows` event each time this interval elapses — "emit
        /// active flows every N seconds". Packet-driven like expiry, so
        /// replaying a capture reproduces the live cadence; nil (the
        /// default) publishes none.
        public var activeFlowInterval: Duration?
        /// When true, republish every reassembler delivery
        /// (`opened`/`data`/`gap`/`closed`) as a `.stream` event, so sinks
        /// can consume raw reassembled bytes (feed them to a
        /// `TCPStreamTap` for previews). Off by default — stream data can
        /// dwarf every other event type.
        public var streamEvents: Bool
        /// Also report messages that nothing answers and that only end or
        /// confirm something: see ``Transaction/isMinor``.
        public var minorTransactions: Bool
        /// How many tunnels inside each other are opened. Zeek opens 2. The
        /// packet in one more belongs to the connection that is that tunnel.
        public var maxTunnelDepth: Int
        /// How many tunnels are remembered at once.
        public var maxTunnels: Int
        /// After this time without a packet in it, a tunnel has expired. One
        /// over UDP ends with its connection, which is earlier by default.
        public var tunnelTimeout: Duration

        public init(
            reassembler: TCPReassembler.Configuration = .init(),
            flowTable: FlowTable.Configuration = .init(),
            dns: DNSTransactionTracker.Configuration = .init(),
            quic: QUICConnectionTracker.Configuration = .init(),
            dtls: DTLSConnectionTracker.Configuration = .init(),
            kerberos: KerberosUDPTracker.Configuration = .init(),
            datagrams: DatagramTracker.Configuration = .init(),
            dnp3: DNP3Tracker.Configuration = .init(),
            ftpData: FTPDataChannelTracker.Configuration? = .init(),
            flowExports: FlowExportReader.Configuration? = .init(),
            decoders: DecoderRegistry = .standard,
            packetEvents: Bool = true,
            weirdDetection: Bool = false,
            activeFlowInterval: Duration? = nil,
            streamEvents: Bool = false,
            minorTransactions: Bool = false,
            maxTunnelDepth: Int = 4,
            maxTunnels: Int = 50_000,
            tunnelTimeout: Duration = .seconds(3600)
        ) {
            self.reassembler = reassembler
            self.flowTable = flowTable
            self.dns = dns
            self.quic = quic
            self.dtls = dtls
            self.kerberos = kerberos
            self.datagrams = datagrams
            self.dnp3 = dnp3
            self.ftpData = ftpData
            self.flowExports = flowExports
            self.decoders = decoders
            self.packetEvents = packetEvents
            self.weirdDetection = weirdDetection
            self.activeFlowInterval = activeFlowInterval
            self.streamEvents = streamEvents
            self.minorTransactions = minorTransactions
            self.maxTunnelDepth = max(0, maxTunnelDepth)
            self.maxTunnels = maxTunnels
            self.tunnelTimeout = tunnelTimeout
        }
    }

    /// End-of-run totals.
    public struct Summary: Sendable {
        public var packets = 0
        public var flows = 0
        public var transactions = 0
        public var files = 0
        public var weirds = 0
        /// Flows that exporters reported.
        public var exportedFlows = 0
        /// Reports of counters that came with sFlow.
        public var exportedCounters = 0
        /// Frames without any protocol that the decoder knows.
        public var unread = UnreadFrames()
        public var duration: Duration = .zero
    }

    /// The flow records one packet closed, held back until its transactions
    /// have noted their service on them.
    private struct ClosedFlows {
        private(set) var flows: [Flow]
        /// Those whose service only the port suggests.
        private var guessed: Set<String>
        /// Positions by UID, built once there are enough records that scanning
        /// them for every transaction adds up: a single packet can time out
        /// thousands of connections.
        private var indexByUID: [String: Int]?

        init(_ flows: [Flow] = [], guessed: Set<String> = []) { (self.flows, self.guessed) = (flows, guessed) }

        mutating func add(_ more: [Flow], guessed: Set<String>) {
            if flows.isEmpty {
                self = ClosedFlows(more, guessed: guessed)
            } else {
                flows += more
                self.guessed.formUnion(guessed)
                indexByUID = nil
            }
        }

        /// Returns the flow's Community ID, `nil` when it is not here.
        mutating func noteService(_ service: String, uid: String) -> String? {
            guard let index = index(of: uid) else { return nil }
            let earlier = guessed.remove(uid) == nil ? flows[index].service : nil
            let services = Flow.services(earlier, adding: service)
            if services != flows[index].service { flows[index] = flows[index].withService(services) }
            return flows[index].communityID
        }

        /// Returns whether the flow is here.
        mutating func noteDetails(_ details: ProtocolDetails, uid: String) -> Bool {
            guard let index = index(of: uid) else { return false }
            flows[index].details = flows[index].details?.adding(details) ?? details
            return true
        }

        private mutating func index(of uid: String) -> Int? {
            guard !flows.isEmpty else { return nil }
            if flows.count <= 8 { return flows.firstIndex { $0.uid == uid } }
            if indexByUID == nil {
                indexByUID = Dictionary(
                    flows.enumerated().map { ($1.uid, $0) }, uniquingKeysWith: { first, _ in first })
            }
            return indexByUID?[uid]
        }
    }

    /// Single-owner mutable state shared by ``run(_:bus:)`` and the zero-copy
    /// ``run(source:bus:batchSize:)`` borrow loop.
    ///
    /// `@unchecked Sendable` is sound because `PacketSource.forEachBorrowedPacket`
    /// transfers exclusive `inout` ownership to its read queue for the duration
    /// of one batch and moves it back before returning — never accessing it
    /// concurrently from two threads.
    struct RunState: @unchecked Sendable {
        var session: DecodedSession
        var clock = CaptureClock()
        /// The same for the files that analyzers read.
        let files = FileClock()
        var flows: FlowTable
        var reassembler: TCPReassembler
        var dnsTracker: DNSTransactionTracker
        var quicTracker: QUICConnectionTracker
        var dtlsTracker: DTLSConnectionTracker
        var kerberosTracker: KerberosUDPTracker
        var datagramTracker: DatagramTracker
        var dnp3Tracker: DNP3Tracker
        var rpcTracker: RPCDatagramTracker
        var peerTracker: PeerDatagramTracker
        var ftpTracker: FTPDataChannelTracker?
        /// The files that IRC clients send to each other.
        var ircTracker: IRCDataTracker
        var exportReader: FlowExportReader?
        var tunnels: TunnelTracker
        /// What the router of ``runParallel(_:bus:workers:batchSize:)`` knows
        /// about the tunnels of the current packet.
        var routed: RoutedTunnel?
        /// Whether that router follows the tunnels.
        var isRouted = false
        var analyzers: AnalyzerRegistry
        var summary = Summary()
        /// What is known about each open TCP connection, by the slot that the
        /// reassembler gave it.
        var connections: [Connection] = []
        let configuration: Configuration
        var bus: FlowEventBus

        struct Connection {
            var analysis = ConnectionAnalysis()
            var flow: FlowReference?
            var isFTPData = false
            var isIRCData = false
            /// The connection goes to a collector of flow records.
            var exports: FlowExportStream?
        }

        /// The flow that something belongs to.
        struct FlowReference {
            let key: FlowKey
            let hash: UInt32
            /// A connection's last transactions can arrive after its flow has
            /// expired, or once a new flow has taken over its key, when looking
            /// the UID up by key would find nothing or the wrong flow.
            let uid: String?
        }

        init(analyzers: AnalyzerRegistry, configuration: Configuration, bus: FlowEventBus) {
            var decoders = configuration.decoders
            // TLS is parsed from the reassembled stream. Parsing each segment
            // as well would be work nobody sees, unless the caller has a
            // decoder of their own there.
            if decoders.decoder(for: .tls) is TLSDecoder {
                decoders.tcpSniffers.removeAll { $0.name == "tls" && $0.layerType == .tls }
            }
            self.session = DecodedSession(registry: decoders, tunnelLimit: configuration.maxTunnelDepth)
            self.tunnels = TunnelTracker(limit: configuration.maxTunnels, timeout: configuration.tunnelTimeout)
            var analyzers = analyzers
            analyzers.fileOptions.clock = files
            self.flows = FlowTable(configuration: configuration.flowTable)
            self.reassembler = TCPReassembler(configuration: configuration.reassembler)
            self.dnsTracker = DNSTransactionTracker(configuration: configuration.dns)
            var quic = configuration.quic
            quic.fileOptions = analyzers.fileOptions
            self.quicTracker = QUICConnectionTracker(configuration: quic)
            self.dtlsTracker = DTLSConnectionTracker(configuration: configuration.dtls)
            self.kerberosTracker = KerberosUDPTracker(configuration: configuration.kerberos)
            self.datagramTracker = DatagramTracker(configuration: configuration.datagrams)
            self.dnp3Tracker = DNP3Tracker(configuration: configuration.dnp3)
            self.rpcTracker = RPCDatagramTracker(maxPending: configuration.datagrams.maxPending)
            self.peerTracker = PeerDatagramTracker(maxPending: configuration.datagrams.maxPending)
            self.ftpTracker = configuration.ftpData.map {
                var ftp = $0
                ftp.fileOptions = analyzers.fileOptions
                return FTPDataChannelTracker(configuration: ftp)
            }
            self.ircTracker = IRCDataTracker(fileOptions: analyzers.fileOptions)
            self.exportReader = configuration.flowExports.map { FlowExportReader(configuration: $0) }
            self.analyzers = analyzers
            self.configuration = configuration
            self.bus = bus
        }

        mutating func processDecodedPacket(timestampNanoseconds: Int64) {
            summary.packets += 1
            let time = clock.note(nanoseconds: timestampNanoseconds)
            files.now = time.offset

            // Flow accounting first, so the UID exists before any transaction
            // or weird on this packet is stamped. Closed flows are held until
            // after this packet's analyzers run so any transaction completing
            // on the closing packet can still note its service back onto the
            // flow record.
            var closedFlows = ClosedFlows()
            let identity = session.identity
            // Every table that knows this packet's connection uses its key.
            let hash = identity.map { LRUMap<FlowKey, Bool>.hash($0.key) } ?? 0
            let parent = session.tunnels.isEmpty ? nil : followTunnels(at: time, closing: &closedFlows)
            if let identity, routed?.carrier == nil, let sample = session.flowPacket(for: identity) {
                let closed = flows.observe(sample, hash: hash, in: parent)
                if !closed.isEmpty { closedFlows.add(closed, guessed: flows.closedWithGuess) }
                if identity.transport == .udp, let service = session.carrierService {
                    _ = flows.uid(for: identity.key, hash: hash, identifiedAs: service)
                }
            }
            if !tunnels.isEmpty { for event in tunnels.expire(at: time) { bus.publish(.tunnel(event)) } }
            if identity == nil, let reason = session.unreadReason { summary.unread.add(reason) }

            if configuration.packetEvents, let identity {
                var packet = session.packetSummary(for: identity, at: time)
                packet.isFromInitiator = flows.isInitiator(identity.source, of: identity.key, hash: hash)
                bus.publish(.packet(packet))
            }

            if configuration.weirdDetection {
                let packetUID = identity.flatMap { flows.uid(for: $0.key, hash: hash) } ?? routed?.carrier
                for var weird in session.weirds {
                    if weird.uid == nil { weird.uid = packetUID }
                    summary.weirds += 1
                    bus.publish(.weird(weird))
                }
            }

            // Paired DNS: query↔response correlated by transaction ID.
            if var sample = session.dnsSample(for: identity) {
                // An unanswered query can outlast its flow, too late to name
                // the service.
                sample.uid = flows.uid(for: sample.flowKey, hash: hash, identifiedAs: "dns")
                for transaction in dnsTracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            // QUIC v1/v2 Initial handshakes (multi-datagram CRYPTO reassembly
            // + Server Initial decryption & JA4S/CYU correlation).
            if var sample = session.quicSample(for: identity) {
                // As for DNS: a handshake without an answer can outlast its flow.
                sample.uid = flows.uid(for: sample.flowKey, hash: hash, identifiedAs: "quic")
                for transaction in quicTracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }
            if let identity, let payload = session.udp?.payload,
                let uid = quicTracker.follow(
                    payload, from: identity.source, to: identity.destination, on: identity.key, at: time.offset)
            {
                linkMovedFlow(identity.key, hash, to: uid)
            }
            if quicTracker.opensContents, let identity, let payload = session.udp?.payload {
                let transactions = quicTracker.observe(
                    datagram: Data(payload), flowKey: identity.key, source: identity.source,
                    at: time.offset)
                for transaction in transactions {
                    publishTransaction(transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }
            let quicPacket = session.quicPacketType
            if let identity, quicTracker.opensContents || quicPacket != nil {
                if let quicPacket { quicTracker.note(quicPacket, of: identity.key) }
            }
            if let identity, quicTracker.opensContents || quicPacket != nil || quicTracker.hasMoves,
                let (details, key, uid) = quicTracker.takeDetails(of: identity.key),
                !closedFlows.noteDetails(details, uid: uid),
                !flows.noteDetails(
                    details, for: key, hash: key == identity.key ? hash : LRUMap<FlowKey, Bool>.hash(key), uid: uid),
                key != identity.key, let current = flows.uid(for: identity.key, hash: hash)
            {
                // The first flow of a connection that moved has ended since.
                _ = flows.noteDetails(details, for: identity.key, hash: hash, uid: current)
            }

            // DTLS 1.0/1.2/1.3 handshakes (multi-datagram handshake reassembly,
            // d12/d13 JA4/JA4S, certificates, and alerts).
            if var sample = session.dtlsSample(for: identity) {
                sample.uid = flows.uid(for: sample.flowKey, hash: hash)
                for transaction in dtlsTracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            // Kerberos v5 over UDP. Over TCP it is an ordinary analyzer.
            if var sample = session.kerberosUDPSample {
                sample.uid = flows.uid(for: sample.flowKey, hash: hash, identifiedAs: "krb5")
                for transaction in kerberosTracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            if var sample = session.datagramSample(for: identity) {
                sample.uid = sample.namesService
                    ? flows.uid(for: sample.flowKey, hash: hash, identifiedAs: sample.type)
                    : flows.uid(for: sample.flowKey, hash: hash)
                for transaction in datagramTracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            if var sample = session.dnp3Sample(for: identity) {
                sample.uid = flows.uid(for: sample.flowKey, hash: hash, identifiedAs: "dnp3")
                for transaction in dnp3Tracker.observe(sample, at: time.offset) {
                    publishTransaction(
                        transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            // ONC RPC has no fixed port, so its content tells.
            if let identity, session.hasUnknownDatagram, let payload = session.udp?.payload,
                rpcTracker.accepts(payload, from: identity.source, to: identity.destination)
            {
                let uid = flows.uid(for: identity.key, hash: hash, identifiedAs: rpcTracker.service(of: payload, from: identity.source))
                let place = MessagePlace(
                    transport: .udp, source: identity.source, destination: identity.destination, bytes: session.byteCount,
                    uid: uid)
                for transaction in rpcTracker.observe(Data(payload), place, at: time.offset) {
                    publishTransaction(transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            // The datagrams of NetBIOS, and those of BitTorrent on any port.
            if let identity, session.hasUnknownDatagram, let payload = session.udp?.payload,
                let message = peerTracker.message(payload, from: identity.source, to: identity.destination)
            {
                let place = MessagePlace(
                    transport: .udp, source: identity.source, destination: identity.destination, bytes: session.byteCount,
                    uid: flows.uid(for: identity.key, hash: hash, identifiedAs: message.type))
                for transaction in peerTracker.observe(message, place, at: time.offset) {
                    publishTransaction(transaction, at: time, pendingClosedFlows: &closedFlows)
                }
            }

            if exportReader != nil, let udp = session.udp, exportReader!.expects(port: udp.destinationPort),
                let identity,
                let message = exportReader!.read(
                    Data(udp.payload), from: identity.source, to: identity.destination)
            {
                let uid = flows.uid(
                    for: identity.key, hash: hash,
                    identifiedAs: message.format)
                publish(message, from: identity.source, to: identity.destination, uid: uid, at: time)
            }

            if let identity, let segment = session.tcpSegment(for: identity) {
                reassembler.observe(segment, hash: hash, at: time.wallClock)
                let events = reassembler.takeEvents()
                for event in events {
                    process(event, at: time, pendingClosedFlows: &closedFlows)
                }
                reassembler.recycle(events)
            }

            for flow in closedFlows.flows { publish(flow, at: time) }
            if let interval = configuration.activeFlowInterval,
                let actives = flows.snapshotIfDue(at: time.wallClock, every: interval)
            {
                bus.publish(.activeFlows(actives, time))
            }
        }

        /// Accounts for the packets around this one. Returns the UID of the
        /// innermost tunnel.
        private mutating func followTunnels(at time: CaptureTime, closing closedFlows: inout ClosedFlows) -> String? {
            if isRouted { return routed?.parent }
            let findings = tunnels.follow(session, in: &flows, at: time) { closedFlows.add($0, guessed: $1) }
            for event in findings.events { bus.publish(.tunnel(event)) }
            return findings.parent
        }

        /// A tunnel ends with the flow that it is.
        private mutating func publish(_ flow: Flow, at time: CaptureTime) {
            bus.publish(.flow(flow))
            if let event = tunnels.noteClosed(flow, at: time) { bus.publish(.tunnel(event)) }
        }

        /// As in Zeek, a client that asks a SOCKS proxy for a connection has a
        /// tunnel there, and one of an HTTP proxy when that has agreed.
        private mutating func noteProxy(_ transaction: Transaction, at time: CaptureTime) {
            let kind: TunnelEvent.Kind
            switch transaction.type {
            case "socks" where transaction.buffers[.socksHost] != nil: kind = .socks
            case "http" where transaction.mayOpenTunnel: kind = .http
            default: return
            }
            for event in tunnels.noteProxy(kind, of: transaction.client, at: transaction.server, time: time) {
                bus.publish(.tunnel(event))
            }
        }

        /// Notes on a flow that it continues the connection of another.
        private mutating func linkMovedFlow(_ key: FlowKey, _ hash: UInt32, to first: String) {
            guard let uid = flows.uid(for: key, hash: hash) else { return }
            _ = flows.noteService("quic", for: key, hash: hash, uid: uid)
            var details = ProtocolDetails()
            details.add("quic.connection", first)
            _ = flows.noteDetails(details, for: key, hash: hash, uid: uid)
        }

        mutating func flush() -> Summary {
            let end = clock.end
            var noPendingClosed = ClosedFlows()
            reassembler.closeAll()
            for event in reassembler.takeEvents() {
                process(event, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in dnsTracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in quicTracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in dtlsTracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in kerberosTracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in datagramTracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in dnp3Tracker.flush(at: end.offset) {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in rpcTracker.flush() {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in peerTracker.flush() {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for transaction in ftpTracker?.flush() ?? [] {
                publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
            for flow in flows.flush() { publish(flow, at: end) }

            summary.flows = flows.flowsCreated
            summary.duration = clock.duration
            return summary
        }

        /// Publishes one reassembler event and whatever the connection's
        /// analyzer makes of it.
        private mutating func process(
            _ slotted: SlottedStreamEvent,
            at time: CaptureTime,
            pendingClosedFlows: inout ClosedFlows
        ) {
            let slot = slotted.slot
            let event = slotted.event
            if configuration.streamEvents {
                bus.publish(.stream(event, time))
            }
            let id = event.connection
            guard let streamEvent = event.streamEvent else {
                let key = FlowKey(transport: .tcp, between: id.client, and: id.server)
                let hash = LRUMap<FlowKey, Bool>.hash(key)
                var connection = Connection()
                if ftpTracker != nil, ftpTracker!.expectedChannelCount > 0 {
                    _ = ftpTracker!.observe(event, at: time.offset, uid: flows.uid(for: key, hash: hash))
                    connection.isFTPData = ftpTracker!.isTracking(id)
                }
                let uid: String?
                if connection.isFTPData {
                    uid = flows.uid(for: key, hash: hash, identifiedAs: "ftp-data")
                    connection.analysis = ConnectionAnalysis(analyzer: FTPDataAnalyzer(tls: analyzers.tlsAnalyzer(of: id)))
                } else if ircTracker.isWaiting, ircTracker.open(id, uid: flows.uid(for: key, hash: hash), at: time.offset) {
                    connection.isIRCData = true
                    uid = flows.uid(for: key, hash: hash, identifiedAs: IRCDataTracker.service)
                    connection.analysis = ConnectionAnalysis(analyzer: IRCDataAnalyzer(connection: id))
                } else {
                    uid = flows.uid(for: key, hash: hash)
                    connection.analysis = analyzers.analysis(of: id)
                }
                connection.flow = FlowReference(key: key, hash: hash, uid: uid)
                if exportReader?.expects(port: id.server.port) == true { connection.exports = FlowExportStream() }
                if slot == connections.count {
                    connections.append(connection)
                } else {
                    connections[slot] = connection
                }
                return
            }
            if case .gap(_, let length) = streamEvent, configuration.weirdDetection {
                summary.weirds += 1
                bus.publish(
                    .weird(
                        FlowEngine.gapWeird(id, length, uid: connections[slot].flow?.uid, at: time)))
            }
            // In place: copying the analyzer out would copy its buffers.
            let transactions = analyzers.advance(
                &connections[slot].analysis, of: id, with: streamEvent, at: time.offset)
            if configuration.weirdDetection, connections[slot].analysis.isTooDeep {
                connections[slot].analysis.isTooDeep = false
                summary.weirds += 1
                bus.publish(
                    .weird(
                        Weird(
                            timestamp: time.wallClock, name: Weird.Name.tunnelDepth, source: id.client,
                            destination: id.server, uid: connections[slot].flow?.uid)))
            }
            for transaction in transactions {
                // The switch to TLS can come before any transaction of the protocol.
                if transaction.type == "tls", let flow = connections[slot].flow, let uid = flow.uid,
                    let outer = connections[slot].analysis.analyzer as? any UpgradableAnalyzer
                {
                    let service = type(of: outer).service
                    if pendingClosedFlows.noteService(service, uid: uid) == nil {
                        _ = flows.noteService(service, for: flow.key, hash: flow.hash, uid: uid)
                    }
                }
                publishTransaction(
                    transaction, of: connections[slot].flow, at: time,
                    pendingClosedFlows: &pendingClosedFlows)
            }
            if connections[slot].isFTPData {
                followTransfer(slot, event, at: time, pendingClosedFlows: &pendingClosedFlows)
            }
            if connections[slot].isIRCData {
                for transaction in ircTracker.observe(event, at: time.offset) {
                    publishTransaction(
                        transaction, of: connections[slot].flow, at: time, pendingClosedFlows: &pendingClosedFlows)
                }
            }
            if connections[slot].exports != nil {
                followExports(slot, id, streamEvent, at: time, pendingClosedFlows: &pendingClosedFlows)
            }
            if case .closed = streamEvent {
                if let details = connections[slot].analysis.analyzer?.connectionDetails, !details.isEmpty,
                    let flow = connections[slot].flow, let uid = flow.uid,
                    !pendingClosedFlows.noteDetails(details, uid: uid)
                {
                    _ = flows.noteDetails(details, for: flow.key, hash: flow.hash, uid: uid)
                }
                connections[slot] = Connection()
            }
        }

        private mutating func followExports(
            _ slot: Int, _ id: TCPConnectionID, _ event: ConnectionStreamEvent, at time: CaptureTime,
            pendingClosedFlows: inout ClosedFlows
        ) {
            switch event {
            case .data(.clientToServer, let data):
                for message in connections[slot].exports?.add(data) ?? [] {
                    guard let result = exportReader?.read(message, from: id.client, to: id.server) else { continue }
                    let flow = connections[slot].flow
                    if let flow, let uid = flow.uid, pendingClosedFlows.noteService("ipfix", uid: uid) == nil {
                        _ = flows.noteService("ipfix", for: flow.key, hash: flow.hash, uid: uid)
                    }
                    publish(result, from: id.client, to: id.server, uid: flow?.uid, at: time)
                }
            case .gap(.clientToServer, _): connections[slot].exports?.lose()
            case .closed: exportReader?.forget(from: id.client, to: id.server)
            default: break
            }
        }

        private mutating func publish(
            _ message: FlowExportReader.Message, from exporter: FlowEndpoint, to collector: FlowEndpoint,
            uid: String?, at time: CaptureTime
        ) {
            if configuration.weirdDetection {
                func note(_ name: String, _ detail: String) {
                    summary.weirds += 1
                    bus.publish(
                        .weird(
                            Weird(
                                timestamp: time.wallClock, name: name, detail: detail, source: exporter,
                                destination: collector, uid: uid)))
                }
                if message.isMalformed { note(Weird.Name.malformedFlowExport, "") }
                if message.missed > 0 { note(Weird.Name.flowExportGap, "\(message.missed) missing") }
                if message.unreadSets > 0 {
                    note(Weird.Name.flowExportWithoutTemplate, "\(message.unreadSets) sets")
                }
            }
            for var flow in message.flows {
                flow.uid = uid
                summary.exportedFlows += 1
                bus.publish(.exportedFlow(flow, time))
            }
            for var counters in message.counters {
                counters.uid = uid
                summary.exportedCounters += 1
                bus.publish(.exportedCounters(counters, time))
            }
        }

        /// Passes the content of an FTP data connection to its tracker.
        private mutating func followTransfer(
            _ slot: Int, _ event: TCPStreamEvent, at time: CaptureTime, pendingClosedFlows: inout ClosedFlows
        ) {
            let id = event.connection
            if var analyzer = connections[slot].analysis.analyzer as? FTPDataAnalyzer {
                // Only one reference to the analyzer's buffers may remain.
                connections[slot].analysis = ConnectionAnalysis()
                for part in analyzer.takeParts() {
                    switch part {
                    case .content(let direction, let data):
                        _ = ftpTracker?.observe(.data(id, direction, data), at: time.offset)
                    case .gap(let direction, let count):
                        _ = ftpTracker?.observe(.gap(id, direction, count), at: time.offset)
                    case .sealed(let direction, let count): ftpTracker?.noteSealed(id, direction, count)
                    }
                }
                connections[slot].analysis = ConnectionAnalysis(analyzer: analyzer)
            }
            guard case .closed = event else { return }
            for transaction in ftpTracker?.observe(event, at: time.offset) ?? [] {
                publishTransaction(transaction, at: time, pendingClosedFlows: &pendingClosedFlows)
            }
        }

        /// - Parameter flow: the owning flow when the caller knows it;
        ///   otherwise it is found by the transaction's UID or 5-tuple.
        private mutating func publishTransaction(
            _ transaction: Transaction,
            of flow: FlowReference? = nil,
            at time: CaptureTime,
            pendingClosedFlows: inout ClosedFlows
        ) {
            if transaction.isMinor, !configuration.minorTransactions { return }
            let stamped = stampAndNote(
                transaction, of: flow, pendingClosedFlows: &pendingClosedFlows)
            summary.transactions += 1
            bus.publish(.transaction(stamped, time))
            noteProxy(stamped, at: time)
            if stamped.type == "irc" { ircTracker.note(stamped, at: time.offset) }
            // The data connection may have closed before its command was answered.
            if stamped.type == "ftp", ftpTracker != nil {
                for transfer in ftpTracker!.noteControlTransaction(stamped, at: time.offset) {
                    publishTransaction(transfer, at: time, pendingClosedFlows: &pendingClosedFlows)
                }
            }

            if configuration.weirdDetection,
                let anomalies = stamped.bufferText(.httpAnomalies),
                !anomalies.isEmpty
            {
                summary.weirds += 1
                bus.publish(
                    .weird(
                        Weird(
                            timestamp: time.wallClock,
                            name: Weird.Name.httpFramingAnomaly,
                            detail: anomalies,
                            source: stamped.client,
                            destination: stamped.server,
                            uid: stamped.uid)))
            }

            for file in stamped.files {
                summary.files += 1
                bus.publish(
                    .file(
                        FileEvent(
                            file: file,
                            uid: stamped.uid,
                            communityID: stamped.communityID,
                            time: time,
                            client: stamped.client,
                            server: stamped.server,
                            transport: stamped.transport)))
            }
        }

        private mutating func stampAndNote(
            _ transaction: Transaction,
            of flow: FlowReference?,
            pendingClosedFlows: inout ClosedFlows
        ) -> Transaction {
            let key: FlowKey
            let hash: UInt32
            if let flow {
                (key, hash) = (flow.key, flow.hash)
            } else {
                key = FlowKey(
                    transport: transaction.transport,
                    between: transaction.client, and: transaction.server)
                hash = LRUMap<FlowKey, Bool>.hash(key)
            }
            var stamped = transaction
            stamped.uid = flow?.uid ?? transaction.uid ?? flows.uid(for: key, hash: hash)
            let service = FlowEngine.serviceName(for: transaction.type)
            // A request for RDP that nobody answers proves no service, as in Zeek. Scanners send them anywhere.
            if let uid = stamped.uid, !["rdp", "rdpeudp"].contains(service) || transaction.status != .unanswered {
                stamped.communityID =
                    pendingClosedFlows.noteService(service, uid: uid)
                    ?? flows.noteService(service, for: key, hash: hash, uid: uid)
            }
            if stamped.communityID == nil {
                stamped.communityID = CommunityID.compute(
                    transport: transaction.transport,
                    source: transaction.client,
                    destination: transaction.server,
                    seed: configuration.flowTable.communityIDSeed)
            }
            return stamped
        }
    }

    let analyzers: AnalyzerRegistry
    let configuration: Configuration

    public init(analyzers: AnalyzerRegistry, configuration: Configuration = Configuration()) {
        self.analyzers = analyzers
        self.configuration = configuration
    }

    /// Runs one pass over `source`, publishing every observation to `bus`.
    /// Cancellation is graceful: in-flight state is flushed before the
    /// summary returns. If `source` throws (a truncated capture file, say),
    /// in-flight state is flushed to `bus` before the error is rethrown.
    public func run<Source: AsyncSequence>(
        _ source: Source,
        bus: FlowEventBus
    ) async throws -> Summary where Source.Element == CapturedPacket {
        var state = RunState(analyzers: analyzers, configuration: configuration, bus: bus)
        do {
            for try await captured in source {
                state.session.decode(captured)  // the ONE decode per packet
                state.processDecodedPacket(
                    timestampNanoseconds: captured.info.timestampNanoseconds)
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Graceful shutdown: fall through to the flush.
        } catch {
            _ = state.flush()
            throw error
        }
        return state.flush()
    }

    /// Zero-copy fast path directly over any SwiftPacket 0.4 ``PacketSource``
    /// (`CaptureFileReader`, `PcapFileReader`, `LiveCapture`, `AFPacketCapture`).
    ///
    /// Uses `PacketSource.forEachBorrowedPacket(maxCount:state:)` to decode
    /// directly from libpcap / `AF_PACKET` / memory-mapped file buffers with
    /// one executor hop per batch rather than per packet and zero full-packet
    /// buffer copies on the hot path.
    public func run(
        source: any PacketSource,
        bus: FlowEventBus,
        batchSize: Int = 64
    ) async throws -> Summary {
        let count = max(1, batchSize)
        var state = RunState(analyzers: analyzers, configuration: configuration, bus: bus)
        do {
            while !Task.isCancelled {
                let lent = try await source.forEachBorrowedPacket(
                    maxCount: count, state: &state
                ) { view, state in
                    state.session.decode(view)
                    state.processDecodedPacket(
                        timestampNanoseconds: view.info.timestampNanoseconds)
                    state.session.reset()
                }
                if lent == 0 { break }
            }
        } catch is CancellationError {
            // Graceful shutdown: fall through to the flush.
        } catch {
            _ = state.flush()
            throw error
        }
        return state.flush()
    }

    /// The `conn.log`-style service label for an analyzer type.
    static func serviceName(for type: String) -> String {
        switch type {
        case "tls": "ssl"
        // Parts of one SSH connection.
        case "ssh-auth", "ssh-channel", "ssh-forward": "ssh"
        default: type
        }
    }

    /// A `content_gap` weird for a reassembly gap the reassembler gave up
    /// on (capture loss), attributed to the connection's endpoints.
    private static func gapWeird(
        _ id: TCPConnectionID, _ length: Int, uid: String?, at time: CaptureTime
    ) -> Weird {
        Weird(
            timestamp: time.wallClock,
            name: Weird.Name.contentGap,
            detail: "\(length) bytes missing",
            source: id.client,
            destination: id.server,
            uid: uid)
    }
}
