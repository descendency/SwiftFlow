import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// F7: the one-pass engine and the neutral event facade.
@Suite("Flow engine")
struct FlowEngineTests {
    /// Collects bus events across the engine's concurrency boundary.
    final class Sink: @unchecked Sendable {
        var events: [FlowEvent] = []
        var flows: [SwiftFlow.Flow] {
            events.compactMap { if case .flow(let flow) = $0 { flow } else { nil } }
        }
        var transactions: [(Transaction, CaptureTime)] {
            events.compactMap { if case .transaction(let t, let at) = $0 { (t, at) } else { nil } }
        }
        var files: [FileEvent] {
            events.compactMap { if case .file(let f) = $0 { f } else { nil } }
        }
        var weirds: [Weird] {
            events.compactMap { if case .weird(let w) = $0 { w } else { nil } }
        }
        var packets: [PacketSummary] {
            events.compactMap { if case .packet(let p) = $0 { p } else { nil } }
        }
    }

    /// A capture exercising every event type in one pass: an HTTP exchange
    /// carrying a PDF (transaction + file + tcp flow), a fragmented DNS
    /// query and its response (defrag + dns transaction + udp flow), and a
    /// corrupted-checksum frame (weird).
    private func mixedFrames() -> [[UInt8]] {
        let body = "%PDF-1.4 tiny"
        let request = Array("GET /doc.pdf HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let response = Array(
            "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8)

        var frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true), payload: request),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: response),
            PcapFixture.tcpFrame(
                fromClient: true, seq: UInt32(1001 + request.count),
                flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: UInt32(5001 + response.count),
                ack: UInt32(1002 + request.count), flags: .init(ack: true, fin: true)),
        ]
        frames.append(contentsOf: PcapFixture.fragmented(PcapFixture.dnsQueryFrame()))
        // The corrupted frame duplicates the DNS query, so it lands between
        // query and response: a retransmission to the tracker, a weird to
        // the checksum validator.
        frames.append(PcapFixture.badIPChecksumFrame())
        frames.append(PcapFixture.dnsResponseFrame())
        return frames
    }

    private func run(
        _ frames: [[UInt8]],
        configuration: FlowEngine.Configuration = .init(weirdDetection: true)
    ) async throws -> (Sink, FlowEngine.Summary) {
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        analyzers.register(TLSConnectionAnalyzer.self)
        analyzers.register(SSHConnectionAnalyzer.self)

        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }

        let engine = FlowEngine(analyzers: analyzers, configuration: configuration)
        let summary = try await engine.run(replay(frames).defragmented(), bus: bus)
        return (sink, summary)
    }

    @Test("One pass emits packet, flow, transaction, file, and weird events")
    func onePassEmitsEverything() async throws {
        let (sink, summary) = try await run(mixedFrames())

        // Packets: every frame the defragmenter delivered (3 DNS fragments
        // fold into 1), each with both clocks.
        #expect(sink.packets.count == 10)
        #expect(sink.packets.first?.time.offset == .zero)
        #expect(sink.packets.prefix(3).map(\.isFromInitiator) == [true, false, true])

        // Flows: the TCP conversation (emitted at the final FIN) and the
        // flushed UDP exchange.
        #expect(summary.flows == 2)
        let tcpFlow = try #require(sink.flows.first { $0.transport == .tcp })
        #expect(tcpFlow.state == .finished)
        #expect(tcpFlow.service == "http")  // analyzer-derived, noted back
        let udpFlow = try #require(sink.flows.first { $0.transport == .udp })
        #expect(udpFlow.state == .finished)
        #expect(udpFlow.service == "dns")

        // Transactions: one http, one dns — each stamped with its flow UID.
        #expect(summary.transactions == 2)
        let http = try #require(sink.transactions.first { $0.0.type == "http" })
        #expect(http.0.status == .ok)
        #expect(http.0.uid == tcpFlow.uid)
        let dns = try #require(sink.transactions.first { $0.0.type == "dns" })
        #expect(dns.0.status == .ok)
        #expect(dns.0.uid == udpFlow.uid)

        // Files: the PDF response body, linked to the HTTP flow.
        #expect(summary.files == 1)
        let file = try #require(sink.files.first)
        #expect(file.file.mimeType == "application/pdf")
        #expect(file.uid == tcpFlow.uid)
        #expect(file.time.wallClock == http.1.wallClock)

        // Weirds: the corrupted IPv4 checksum, stamped with its flow UID.
        let badChecksum = try #require(
            sink.weirds.first { $0.name == Weird.Name.badIPChecksum })
        #expect(badChecksum.uid == udpFlow.uid)

        // The engine consumed the post-defrag stream: 7 TCP + 1 reassembled
        // query + 1 retransmission + 1 response.
        #expect(summary.packets == 10)
    }

    @Test("Weird detection is off by default (no cost when unconsumed)")
    func weirdsOffByDefault() async throws {
        let (sink, _) = try await run(mixedFrames(), configuration: .init())
        #expect(sink.weirds.isEmpty)
    }

    @Test("Packet events can be disabled")
    func packetEventsOff() async throws {
        let (sink, _) = try await run(
            mixedFrames(), configuration: .init(packetEvents: false))
        #expect(sink.packets.isEmpty)
        #expect(!sink.flows.isEmpty)  // everything else still flows
    }

    @Test("Reassembly gaps surface as content_gap weirds")
    func gapWeird() async throws {
        // A SYN, then a segment far past a gap larger than the buffer cap.
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 2000, flags: .init(ack: true, psh: true),
                payload: Array(repeating: 0x41, count: 64)),
        ]
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let engine = FlowEngine(
            analyzers: analyzers,
            configuration: .init(
                reassembler: .init(maxBufferedBytesPerStream: 16),
                weirdDetection: true))
        _ = try await engine.run(replay(frames), bus: bus)
        let gap = try #require(sink.weirds.first { $0.name == Weird.Name.contentGap })
        #expect(gap.detail?.contains("bytes missing") == true)
        #expect(gap.source?.port == 49152)
        #expect(gap.uid != nil)
        #expect(gap.uid == sink.flows.first?.uid)
    }

    @Test("An unanswered request flushes as a transaction at capture end")
    func flushEmitsUnanswered() async throws {
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true),
                payload: Array("GET /hung HTTP/1.1\r\nHost: h\r\n\r\n".utf8)),
        ]
        let (sink, summary) = try await run(frames)
        let http = try #require(sink.transactions.first { $0.0.type == "http" })
        #expect(http.0.status == .unanswered)
        #expect(http.0.query == "GET /hung")
        #expect(summary.transactions == 1)
        // The flushed flow still exists and shares the UID.
        #expect(sink.flows.count == 1)
        #expect(http.0.uid == sink.flows[0].uid)
    }

    @Test("A transaction completing on the closing FIN packet still notes service onto the flow")
    func terminalPacketTransactionNotesService() async throws {
        // An until-close HTTP response on port 80 (or any port) only finishes
        // when the second FIN closes the TCP stream.
        let request = Array("GET /stream HTTP/1.1\r\nHost: h\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\n\r\nuntil-close body".utf8)
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true), payload: request),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: response),
            PcapFixture.tcpFrame(
                fromClient: true, seq: UInt32(1001 + request.count),
                flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: UInt32(5001 + response.count),
                flags: .init(ack: true, fin: true)),
        ]
        let (sink, _) = try await run(frames)
        let txIndex = try #require(sink.events.firstIndex {
            if case .transaction = $0 { return true }; return false
        })
        let flowIndex = try #require(sink.events.firstIndex {
            if case .flow = $0 { return true }; return false
        })
        #expect(txIndex < flowIndex)
        #expect(sink.flows.first?.service == "http")
    }
}

@Suite("Flow event bus")
struct FlowEventBusTests {
    @Test("Handlers run in subscription order")
    func subscriptionOrder() {
        final class Order: @unchecked Sendable { var calls: [Int] = [] }
        let order = Order()
        var bus = FlowEventBus()
        bus.subscribe { _ in order.calls.append(1) }
        bus.subscribe { _ in order.calls.append(2) }
        #expect(bus.subscriberCount == 2)

        let weird = Weird(timestamp: Date(timeIntervalSince1970: 0), name: "test")
        bus.publish(.weird(weird))
        #expect(order.calls == [1, 2])
    }

    @Test("A configured bus copy is independent")
    func valueSemantics() {
        final class Count: @unchecked Sendable { var value = 0 }
        let count = Count()
        var bus = FlowEventBus()
        bus.subscribe { _ in count.value += 1 }
        var copy = bus
        copy.subscribe { _ in count.value += 10 }

        bus.publish(.weird(Weird(timestamp: Date(), name: "x")))
        #expect(count.value == 1)  // the copy's second handler didn't run
        copy.publish(.weird(Weird(timestamp: Date(), name: "x")))
        #expect(count.value == 12)
    }
}

extension FlowEngineTests {
    @Test("Parallel replay preserves clocks, packet order, pairing and file identity across batches")
    func parallelReplay() async throws {
        let frames = mixedFrames()
        let (serial, baseline) = try await run(frames)
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        let engine = FlowEngine(analyzers: registry, configuration: .init(weirdDetection: true))
        for size in [1, 3, 64] {
            let sink = Sink()
            var bus = FlowEventBus()
            bus.subscribe { sink.events.append($0) }
            let summary = try await engine.runParallel(
                replay(frames).defragmented(), bus: bus, workers: 3, batchSize: size)
            #expect(summary.packets == baseline.packets)
            #expect(summary.duration == baseline.duration)
            #expect(summary.flows == baseline.flows)
            #expect(summary.transactions == baseline.transactions)
            #expect(summary.files == baseline.files)
            #expect(summary.weirds == baseline.weirds)
            #expect(sink.packets.map(\.time) == serial.packets.map(\.time))
            #expect(sink.transactions.map { $0.0.type } == serial.transactions.map { $0.0.type })
            for (transaction, _) in sink.transactions {
                #expect(sink.flows.contains { $0.uid == transaction.uid })
            }
            #expect(sink.files.first?.uid == sink.flows.first { $0.transport == .tcp }?.uid)
        }
    }

    @Test("Parallel capture drains a partial batch and publishes in capture order")
    func parallelCapture() async throws {
        let frames = (1...50).map { i in
            var frame = PcapFixture.dnsQueryFrame()
            frame[29] = UInt8(i)
            return frame
        }
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }
        let reader = try CaptureFileReader(contentsOf: url)
        defer { reader.close() }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let engine = FlowEngine(analyzers: .init())
        let summary = try await engine.runParallel(source: reader, bus: bus, batchSize: 17)
        #expect(summary.flows == frames.count)
        #expect(sink.packets.map { $0.source.address.bytes[3] } == (1...50).map { UInt8($0) })
    }

    @Test("Parallel errors flush accepted packets and reject unsupported configurations")
    func parallelErrors() async throws {
        enum Failure: Error { case input }
        let source = AsyncThrowingStream<CapturedPacket, Error> { continuation in
            continuation.yield(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
            continuation.finish(throwing: Failure.input)
        }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let engine = FlowEngine(analyzers: .init())
        do {
            _ = try await engine.runParallel(source, bus: bus)
            Issue.record("Expected input error")
        } catch Failure.input {}
        #expect(sink.flows.count == 1)
        await #expect(throws: FlowEngine.ParallelError.invalidConfiguration) {
            try await engine.runParallel(replay([]), bus: .init(), workers: 0)
        }
        let snapshots = FlowEngine(analyzers: .init(), configuration: .init(activeFlowInterval: .seconds(1)))
        await #expect(throws: FlowEngine.ParallelError.activeSnapshotsUnsupported) {
            try await snapshots.runParallel(replay([]), bus: .init())
        }
    }
}

extension FlowEngineTests {
    @Test("Untagged queries and VLAN replies share one worker, including through cancellation")
    func parallelRouting() async throws {
        var response = PcapFixture.dnsResponseFrame()
        response.insert(contentsOf: [0x81, 0x00, 0x00, 0x01], at: 12)
        let input = AsyncThrowingStream<CapturedPacket, Error> { continuation in
            continuation.yield(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
            continuation.yield(PcapFixture.captured(response))
            continuation.finish(throwing: CancellationError())
        }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let engine = FlowEngine(analyzers: .init())
        let result = try await engine.runParallel(input, bus: bus, workers: 8)
        #expect(result.packets == 2)
        #expect(result.flows == 1)
        #expect(result.transactions == 1)
        #expect(sink.transactions.first?.0.uid == sink.flows.first?.uid)
    }
}
