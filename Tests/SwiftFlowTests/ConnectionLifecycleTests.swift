import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Where one connection ends and the next begins on the same 4-tuple, and
/// what happens to state still in flight when it does. The reassembler, the
/// flow table, and the engine must agree.
@Suite("Connection lifecycle")
struct ConnectionLifecycleTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152)
    private let server = FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)

    private func t(_ seconds: Double) -> Date { Date(timeIntervalSince1970: 1_700_000_000 + seconds) }

    private func segment(
        fromClient: Bool, seq: UInt32, syn: Bool = false, ack: Bool = false,
        fin: Bool = false, rst: Bool = false, payload: String = ""
    ) -> TCPSegmentView {
        TCPSegmentView(
            key: FlowKey(transport: .tcp, between: client, and: server),
            source: fromClient ? client : server,
            destination: fromClient ? server : client,
            sequence: seq, syn: syn, ack: ack, fin: fin, rst: rst,
            payload: Data(payload.utf8))
    }

    /// A compact rendering of an event stream, for whole-sequence checks.
    private func trace(_ events: [TCPStreamEvent]) -> [String] {
        events.map {
            switch $0 {
            case .opened: "opened"
            case .data(_, let direction, let data):
                (direction == .clientToServer ? ">" : "<") + String(decoding: data, as: UTF8.self)
            case .gap(_, _, let length): "gap \(length)"
            case .closed(_, let reason): "closed \(reason)"
            }
        }
    }

    private struct Step {
        let time: Double
        let fromClient: Bool
        let seq: UInt32
        let flags: PcapFixture.TCPFlags
        var payload = ""
    }

    /// Runs wire frames through the whole engine.
    private func run(
        _ steps: [Step], configuration: FlowEngine.Configuration = .init()
    ) async throws -> FlowEngineTests.Sink {
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = FlowEngineTests.Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let packets = steps.map { step in
            PcapFixture.captured(
                PcapFixture.tcpFrame(
                    fromClient: step.fromClient, seq: step.seq, flags: step.flags,
                    payload: Array(step.payload.utf8)),
                at: t(step.time))
        }
        let source = AsyncStream<CapturedPacket> { continuation in
            for packet in packets { continuation.yield(packet) }
            continuation.finish()
        }
        _ = try await FlowEngine(analyzers: analyzers, configuration: configuration)
            .run(source, bus: bus)
        return sink
    }

    // MARK: Reassembler

    @Test("A SYN with a new sequence number replaces the open connection")
    func portReuseOnOpenConnection() {
        var reassembler = SwiftFlow.TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0))
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "old"), at: t(1))
        events += reassembler.observe(segment(fromClient: true, seq: 900_000, syn: true), at: t(2))
        events += reassembler.observe(segment(fromClient: true, seq: 900_001, payload: "new"), at: t(3))
        #expect(trace(events) == ["opened", ">old", "closed timedOut", "opened", ">new"])
        #expect(reassembler.activeConnectionCount == 1)
        #expect(reassembler.connectionsOpened == 2)
    }

    @Test("Retransmitted SYNs and SYN-ACKs, and a late SYN, stay on their connection")
    func repeatedHandshakeIsNotReuse() {
        var reassembler = SwiftFlow.TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0))
        events += reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(1))
        events += reassembler.observe(
            segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(1.1))
        // A SYN cookie server may answer the second SYN with a new number.
        events += reassembler.observe(
            segment(fromClient: false, seq: 7000, syn: true, ack: true), at: t(1.2))
        #expect(trace(events) == ["opened"])

        var midStream = SwiftFlow.TCPReassembler()
        events = midStream.observe(segment(fromClient: true, seq: 1001, payload: "a"), at: t(0))
        events += midStream.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0.1))
        events += midStream.observe(segment(fromClient: true, seq: 1002, payload: "b"), at: t(0.2))
        #expect(trace(events) == ["opened", ">a", ">b"])
    }

    @Test("Retransmissions after a close do not open a ghost connection")
    func stragglersAfterClose() {
        var reassembler = SwiftFlow.TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0))
        events += reassembler.observe(
            segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(0.1))
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hi"), at: t(0.2))
        events += reassembler.observe(segment(fromClient: true, seq: 1003, fin: true), at: t(0.3))
        events += reassembler.observe(segment(fromClient: false, seq: 5001, fin: true), at: t(0.4))
        #expect(trace(events) == ["opened", ">hi", "closed finished"])

        #expect(reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hi"), at: t(1)).isEmpty)
        #expect(
            reassembler.observe(segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(1.1))
                .isEmpty)
        #expect(reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(1.2)).isEmpty)
        #expect(reassembler.connectionsOpened == 1)
    }

    @Test("Data past a reset's final sequence is still delivered")
    func dataAfterForgedReset() {
        var reassembler = SwiftFlow.TCPReassembler()
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0))
        _ = reassembler.observe(segment(fromClient: true, seq: 1001, payload: "one"), at: t(0.1))
        _ = reassembler.observe(segment(fromClient: false, seq: 1, rst: true), at: t(0.2))
        let events = reassembler.observe(
            segment(fromClient: true, seq: 1004, payload: "two"), at: t(0.3))
        #expect(trace(events) == ["opened", ">two"])
    }

    @Test(
        "Bytes held behind a gap are delivered when the connection ends",
        arguments: ["reset", "timedOut", "captureEnded", "evicted", "replaced"])
    func heldBytesSurviveClose(ending: String) {
        var reassembler = SwiftFlow.TCPReassembler(configuration: .init(maxActiveConnections: 1))
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t(0))
        _ = reassembler.observe(segment(fromClient: true, seq: 1006, payload: "late"), at: t(1))
        let events: [TCPStreamEvent]
        switch ending {
        case "reset":
            events = reassembler.observe(segment(fromClient: false, seq: 1, rst: true), at: t(2))
        case "timedOut":
            events = reassembler.expireIdle(at: t(500))
        case "captureEnded":
            events = reassembler.flush(at: t(2))
        case "replaced":
            events = reassembler.observe(segment(fromClient: true, seq: 80_000, syn: true), at: t(2))
        default:
            let other = FlowEndpoint(address: IPAddress("10.9.9.9")!, port: 1)
            events = reassembler.observe(
                TCPSegmentView(
                    key: FlowKey(transport: .tcp, between: other, and: server),
                    source: other, destination: server, sequence: 1, syn: true),
                at: t(2))
        }
        let reason = ["evicted", "replaced"].contains(ending) ? "timedOut" : ending
        #expect(trace(events).prefix(3) == ["gap 5", ">late", "closed \(reason)"])
    }

    @Test("A packet stamped far in the future does not disable expiry")
    func futureTimestamp() {
        var reassembler = SwiftFlow.TCPReassembler(configuration: .init(idleTimeout: .seconds(30)))
        var table = FlowTable(configuration: .init(inactivityTimeout: .seconds(30)))
        func send(port: UInt16, at time: Double) {
            let source = FlowEndpoint(address: IPAddress("10.0.0.7")!, port: port)
            let key = FlowKey(transport: .tcp, between: source, and: server)
            _ = reassembler.observe(
                TCPSegmentView(key: key, source: source, destination: server, sequence: 1, syn: true),
                at: t(time))
            _ = table.observe(
                FlowPacket(
                    key: key, source: source, destination: server, transport: .tcp,
                    ipBytes: 60, payloadBytes: 0, syn: true, timestamp: t(time)))
        }
        send(port: 1, at: 1_000_000)  // the bogus one
        for index in 0..<200 { send(port: UInt16(100 + index), at: Double(index)) }
        // Only the flows of the last 30 seconds remain, bogus one included.
        #expect(reassembler.activeConnectionCount <= 32)
        #expect(table.activeFlowCount <= 32)
    }

    @Test("Overlap handling matches a byte-by-byte model", arguments: [TCPOverlapPolicy.firstWins, .lastWins])
    func overlapModel(policy: TCPOverlapPolicy) {
        var rng = SeededRNG(seed: 99)
        for _ in 0..<300 {
            var reassembler = SwiftFlow.TCPReassembler(configuration: .init(overlapPolicy: policy))
            _ = reassembler.observe(segment(fromClient: true, seq: 0xFFFF_FFF0, syn: true), at: t(0))
            // Position 0 stays missing until the end, so everything is held.
            var model: [Int: UInt8] = [:]
            for arrival in 0..<12 {
                let start = Int.random(in: 1..<40, using: &rng)
                let count = Int.random(in: 1..<12, using: &rng)
                let byte = UInt8(97 + arrival)
                for position in start..<(start + count)
                where policy == .lastWins || model[position] == nil {
                    model[position] = byte
                }
                _ = reassembler.observe(
                    segment(
                        fromClient: true, seq: 0xFFFF_FFF1 &+ UInt32(start),
                        payload: String(repeating: Character(UnicodeScalar(byte)), count: count)),
                    at: t(0))
            }
            var expected: [UInt8] = []
            var gaps = 0
            var missing = false
            for position in 0...model.keys.max()! {
                if let byte = model[position] {
                    expected.append(byte)
                    missing = false
                } else {
                    if !missing { gaps += 1 }
                    missing = true
                }
            }
            var delivered: [UInt8] = []
            var deliveredGaps = 0
            for event in reassembler.flush(at: t(1)) {
                if case .data(_, _, let data) = event { delivered += data }
                if case .gap = event { deliveredGaps += 1 }
            }
            #expect(delivered == expected)
            #expect(deliveredGaps == gaps)
        }
    }

    // MARK: Flow table

    @Test("Flow records split at port reuse and ignore stragglers")
    func flowTableReuseAndStragglers() async throws {
        let sink = try await run([
            Step(time: 0, fromClient: true, seq: 1000, flags: .init(syn: true)),
            Step(time: 0.1, fromClient: false, seq: 5000, flags: .init(syn: true, ack: true)),
            Step(time: 0.2, fromClient: true, seq: 1001, flags: .init(ack: true), payload: "x"),
            // Reuse while still open…
            Step(time: 1, fromClient: true, seq: 700_000, flags: .init(syn: true)),
            Step(time: 1.1, fromClient: false, seq: 900_000, flags: .init(syn: true, ack: true)),
            Step(time: 1.2, fromClient: true, seq: 700_001, flags: .init(ack: true), payload: "yy"),
            Step(time: 1.3, fromClient: true, seq: 700_003, flags: .init(ack: true, fin: true)),
            Step(time: 1.4, fromClient: false, seq: 900_001, flags: .init(ack: true, fin: true)),
            // …and a retransmission after the close.
            Step(time: 1.5, fromClient: true, seq: 700_001, flags: .init(ack: true), payload: "yy"),
        ])
        #expect(sink.flows.count == 2)
        // The repeated bytes came before the last acknowledgment.
        #expect(sink.flows.map(\.originatorStreamBytes) == [1, 2])
        #expect(sink.flows.map(\.state) == [.established, .finished])
        #expect(Set(sink.flows.map(\.uid)).count == 2)
    }

    // MARK: Engine

    private let get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n"

    @Test("A transaction ended by a timeout carries its own flow's UID")
    func timedOutTransactionUID() async throws {
        let sink = try await run([
            Step(time: 0, fromClient: true, seq: 1000, flags: .init(syn: true)),
            Step(time: 0.1, fromClient: true, seq: 1001, flags: .init(ack: true), payload: get),
            // The same 4-tuple again, long after the first went quiet.
            Step(time: 300, fromClient: true, seq: 700_000, flags: .init(syn: true)),
        ])
        let transaction = try #require(sink.transactions.first?.0)
        #expect(transaction.status == .unanswered)
        #expect(sink.flows.count == 2)
        #expect(transaction.uid == sink.flows[0].uid)
        #expect(sink.flows[0].uid != sink.flows[1].uid)
    }

    @Test("A source that throws still has its in-flight state published")
    func flushOnSourceError() async throws {
        struct Truncated: Error {}
        let frames = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true), payload: Array(get.utf8)),
        ]
        let source = AsyncThrowingStream<CapturedPacket, any Error> { continuation in
            for frame in frames { continuation.yield(PcapFixture.captured(frame)) }
            continuation.finish(throwing: Truncated())
        }
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = FlowEngineTests.Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        await #expect(throws: Truncated.self) {
            try await FlowEngine(analyzers: analyzers).run(source, bus: bus)
        }
        #expect(sink.flows.count == 1)
        #expect(sink.transactions.map(\.0.status) == [.unanswered])
    }

    @Test("A truncated pcap file publishes everything before the damage")
    func truncatedFile() async throws {
        var file = PcapFixture.fileData(frames: [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true), payload: Array(get.utf8)),
            PcapFixture.dnsQueryFrame(),
        ])
        file.removeLast(5)
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftflow-truncated-\(UUID().uuidString).pcap")
        try file.write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }

        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let engine = FlowEngine(analyzers: analyzers)
        for borrowed in [false, true] {
            let sink = FlowEngineTests.Sink()
            var bus = FlowEventBus()
            bus.subscribe { sink.events.append($0) }
            let source = try openFileSource(path: url.path)
            await #expect(throws: (any Error).self) {
                if borrowed {
                    _ = try await engine.run(source: source.underlyingSource, bus: bus)
                } else {
                    _ = try await engine.run(source.packets(), bus: bus)
                }
            }
            #expect(sink.packets.count == 2)
            #expect(sink.flows.count == 1)
            #expect(sink.transactions.count == 1)
        }
    }

    @Test("A gap drained at the end of the capture is reported as a weird")
    func gapWeirdAtFlush() async throws {
        let sink = try await run(
            [
                Step(time: 0, fromClient: true, seq: 1000, flags: .init(syn: true)),
                Step(time: 1, fromClient: true, seq: 1011, flags: .init(ack: true), payload: "z"),
            ], configuration: .init(weirdDetection: true))
        let gap = try #require(sink.weirds.first { $0.name == Weird.Name.contentGap })
        #expect(gap.detail == "10 bytes missing")
        #expect(gap.uid == sink.flows.first?.uid)
    }

    @Test("Byte counts use the on-wire length of snaplen-truncated packets")
    func truncatedPacketByteCount() {
        let frame = PcapFixture.tcpFrame(
            fromClient: true, seq: 1, flags: .init(ack: true), payload: Array("0123456789".utf8))
        let packet = CapturedPacket(
            data: Data(frame.prefix(60)),
            info: CaptureInfo(timestamp: t(0), captureLength: 60, originalLength: 1500),
            linkType: .ethernet)
        let session = DecodedSession(decoding: packet)
        #expect(session.byteCount == 1500)
        #expect(session.flowPacket?.ipBytes == 1500)
        #expect(packet.byteCount == 1500)
    }
}
