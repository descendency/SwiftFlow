import Foundation
import SwiftPacket

/// The one-pass analysis loop: a single decode of each packet drives flow
/// tracking, packet inspection, anomaly detection, DNS correlation, and
/// app-layer stream analysis, publishing typed ``FlowEvent``s to a bus.
///
/// Every transaction is stamped with its flow UID and feeds its
/// analyzer-derived service back to the flow table, so flow records,
/// transaction events, and file events all share one connection identity.
/// Detection engines and log renderers subscribe like any other sink.
///
/// This is SwiftBeat's `AnalysisEngine` generalized onto SwiftFlow's
/// decode-once session: where SwiftBeat decoded each packet 4–5 times (once
/// per consumer), the engine decodes once and hands out views.
public struct FlowEngine: Sendable {
    public struct Configuration: Sendable {
        public var reassembler: TCPReassembler.Configuration
        public var flowTable: FlowTable.Configuration
        public var dns: DNSTransactionTracker.Configuration
        public var quic: QUICConnectionTracker.Configuration
        /// The decoder registry backing the shared session.
        public var decoders: DecoderRegistry
        /// Publish a `.packet` event for every decoded IP packet. On by
        /// default; turn off when no sink inspects packets.
        public var packetEvents: Bool
        /// Publish `.weird` events for per-packet anomalies and reassembly
        /// gaps. Off by default so pipelines that don't consume them pay
        /// nothing (checksum validation costs per packet).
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

        public init(
            reassembler: TCPReassembler.Configuration = .init(),
            flowTable: FlowTable.Configuration = .init(),
            dns: DNSTransactionTracker.Configuration = .init(),
            quic: QUICConnectionTracker.Configuration = .init(),
            decoders: DecoderRegistry = .standard,
            packetEvents: Bool = true,
            weirdDetection: Bool = false,
            activeFlowInterval: Duration? = nil,
            streamEvents: Bool = false
        ) {
            self.reassembler = reassembler
            self.flowTable = flowTable
            self.dns = dns
            self.quic = quic
            self.decoders = decoders
            self.packetEvents = packetEvents
            self.weirdDetection = weirdDetection
            self.activeFlowInterval = activeFlowInterval
            self.streamEvents = streamEvents
        }
    }

    /// End-of-run totals.
    public struct Summary: Sendable {
        public var packets = 0
        public var flows = 0
        public var transactions = 0
        public var files = 0
        public var weirds = 0
        public var duration: Duration = .zero
    }

    private let analyzers: AnalyzerRegistry
    private let configuration: Configuration

    public init(analyzers: AnalyzerRegistry, configuration: Configuration = Configuration()) {
        self.analyzers = analyzers
        self.configuration = configuration
    }

    /// Runs one pass over `source`, publishing every observation to `bus`.
    /// Cancellation is graceful: in-flight state is flushed before the
    /// summary returns.
    public func run<Source: AsyncSequence>(
        _ source: Source,
        bus: FlowEventBus
    ) async throws -> Summary where Source.Element == CapturedPacket {
        var session = DecodedSession(registry: configuration.decoders)
        var clock = CaptureClock()
        var flows = FlowTable(configuration: configuration.flowTable)
        var reassembler = TCPReassembler(configuration: configuration.reassembler)
        var dnsTracker = DNSTransactionTracker(configuration: configuration.dns)
        var quicTracker = QUICConnectionTracker(configuration: configuration.quic)
        var analyzers = self.analyzers
        var summary = Summary()

        func publishTransaction(
            _ transaction: Transaction,
            at time: CaptureTime,
            pendingClosedFlows: inout [Flow]
        ) {
            let stamped = stampAndNote(
                transaction, in: &flows, pendingClosedFlows: &pendingClosedFlows)
            summary.transactions += 1
            bus.publish(.transaction(stamped, time))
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

        do {
            for try await captured in source {
                summary.packets += 1
                let time = clock.note(captured.info.timestamp)
                session.decode(captured)  // the ONE decode per packet

                // Flow accounting first, so the UID exists before any
                // transaction or weird on this packet is stamped. Closed flows
                // are held until after this packet's analyzers run so any
                // transaction completing on the closing packet can still note
                // its service back onto the flow record.
                var closedFlows: [Flow] = []
                let packetFlowKey: FlowKey?
                if let sample = session.flowPacket {
                    packetFlowKey = sample.key
                    closedFlows = flows.observe(sample)
                } else {
                    packetFlowKey = nil
                }

                if configuration.packetEvents,
                    let packetSummary = session.packetSummary(at: time)
                {
                    bus.publish(.packet(packetSummary))
                }

                if configuration.weirdDetection {
                    let packetUID = packetFlowKey.flatMap { flows.uid(for: $0) }
                    for var weird in session.weirds {
                        if weird.uid == nil { weird.uid = packetUID }
                        summary.weirds += 1
                        bus.publish(.weird(weird))
                    }
                }

                // Paired DNS: query↔response correlated by transaction ID so
                // events carry rcode/answers, not just the query name.
                if let sample = session.dnsSample {
                    for transaction in dnsTracker.observe(sample, at: time.offset) {
                        publishTransaction(
                            transaction, at: time, pendingClosedFlows: &closedFlows)
                    }
                }

                // QUIC v1/v2 Initial handshakes (decrypted by SwiftPacket):
                // deduplicated per UDP 5-tuple, emitting SNI/ALPN/q13d JA4.
                if let sample = session.quicSample {
                    for transaction in quicTracker.observe(sample, at: time.offset) {
                        publishTransaction(
                            transaction, at: time, pendingClosedFlows: &closedFlows)
                    }
                }

                if let segment = session.tcpSegment {
                    for streamEvent in reassembler.observe(segment, at: time.wallClock) {
                        if configuration.streamEvents {
                            bus.publish(.stream(streamEvent, time))
                        }
                        if configuration.weirdDetection,
                            case let .gap(id, _, length) = streamEvent
                        {
                            let gapKey = FlowKey(
                                transport: .tcp, between: id.client, and: id.server)
                            summary.weirds += 1
                            bus.publish(
                                .weird(gapWeird(id, length, uid: flows.uid(for: gapKey), at: time)))
                        }
                        for transaction in analyzers.observe(streamEvent, at: time.offset) {
                            publishTransaction(
                                transaction, at: time, pendingClosedFlows: &closedFlows)
                        }
                    }
                }

                for flow in closedFlows {
                    bus.publish(.flow(flow))
                }
                if let interval = configuration.activeFlowInterval,
                    let actives = flows.snapshotIfDue(at: time.wallClock, every: interval)
                {
                    bus.publish(.activeFlows(actives, time))
                }

                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Graceful shutdown: fall through to the flush.
        }

        // End of capture: close out everything still in flight.
        let end = clock.end
        var noPendingClosed: [Flow] = []
        for streamEvent in reassembler.flush(at: end.wallClock) {
            if configuration.streamEvents {
                bus.publish(.stream(streamEvent, end))
            }
            for transaction in analyzers.observe(streamEvent, at: end.offset) {
                publishTransaction(
                    transaction, at: end, pendingClosedFlows: &noPendingClosed)
            }
        }
        for transaction in dnsTracker.flush(at: end.offset) {
            publishTransaction(transaction, at: end, pendingClosedFlows: &noPendingClosed)
        }
        quicTracker.flush()
        for flow in flows.flush() {
            bus.publish(.flow(flow))
        }

        summary.flows = flows.flowsCreated
        summary.duration = clock.duration
        return summary
    }

    /// Stamps a transaction with its flow UID and Community ID (the same
    /// seed as the flow table's, so transaction and flow records always
    /// correlate) and reports its service back to the flow table, so the
    /// flow record reflects the real protocol rather than the port
    /// heuristic.
    private func stampAndNote(
        _ transaction: Transaction,
        in flows: inout FlowTable,
        pendingClosedFlows: inout [Flow]
    ) -> Transaction {
        let key = FlowKey(
            transport: transaction.transport,
            between: transaction.client, and: transaction.server)
        var stamped = transaction
        stamped.uid = flows.uid(for: key)
        stamped.communityID = CommunityID.compute(
            transport: transaction.transport,
            source: transaction.client,
            destination: transaction.server,
            seed: configuration.flowTable.communityIDSeed)
        let service = Self.serviceName(for: transaction.type)
        flows.noteService(service, for: key)
        if let uid = stamped.uid,
            let index = pendingClosedFlows.firstIndex(where: { $0.uid == uid })
        {
            pendingClosedFlows[index] = pendingClosedFlows[index].withService(service)
        }
        return stamped
    }

    /// The `conn.log`-style service label for an analyzer type.
    static func serviceName(for type: String) -> String {
        type == "tls" ? "ssl" : type
    }

    /// A `content_gap` weird for a reassembly gap the reassembler gave up
    /// on (capture loss), attributed to the connection's endpoints.
    private func gapWeird(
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
