import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowEVE
@testable import SwiftFlowZeek

/// The bus-level exposure of the migration primitives: `.activeFlows`
/// snapshots on a configured cadence, and `.stream` delivery events feeding
/// raw reassembled bytes to any subscriber.
@Suite("Engine bus exposure")
struct EngineExposureTests {
    final class Sink: @unchecked Sendable {
        var events: [FlowEvent] = []
        var activeReports: [([SwiftFlow.Flow], CaptureTime)] {
            events.compactMap {
                if case .activeFlows(let flows, let at) = $0 { (flows, at) } else { nil }
            }
        }
        var streamEvents: [TCPStreamEvent] {
            events.compactMap { if case .stream(let event, _) = $0 { event } else { nil } }
        }
        var finalFlows: [SwiftFlow.Flow] {
            events.compactMap { if case .flow(let flow) = $0 { flow } else { nil } }
        }
    }

    /// An HTTP exchange whose frames replay one second apart (11 frames →
    /// a 10-second capture).
    private func httpFrames() -> (frames: [[UInt8]], request: [UInt8], response: [UInt8]) {
        let request = Array("GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi".utf8)
        var frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true), payload: request),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: response),
        ]
        // Keep-alive chatter so the capture spans several more seconds
        // before the close.
        for index in 0..<4 {
            frames.append(
                PcapFixture.tcpFrame(
                    fromClient: true, seq: UInt32(1001 + request.count + index),
                    flags: .init(ack: true)))
        }
        frames.append(
            PcapFixture.tcpFrame(
                fromClient: true, seq: UInt32(1001 + request.count),
                flags: .init(ack: true, fin: true)))
        frames.append(
            PcapFixture.tcpFrame(
                fromClient: false, seq: UInt32(5001 + response.count),
                flags: .init(ack: true, fin: true)))
        return (frames, request, response)
    }

    private func run(
        _ frames: [[UInt8]],
        configuration: FlowEngine.Configuration
    ) async throws -> (Sink, FlowEngine.Summary) {
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let engine = FlowEngine(analyzers: analyzers, configuration: configuration)
        let summary = try await engine.run(replay(frames), bus: bus)
        return (sink, summary)
    }

    @Test("The engine emits activeFlows every N seconds of capture time")
    func activeFlowCadence() async throws {
        let (frames, _, _) = httpFrames()  // one frame per second
        let (sink, _) = try await run(
            frames, configuration: .init(activeFlowInterval: .seconds(4)))

        // 11 packets at 1 s spacing with a 4 s interval: the first packet
        // anchors, snapshots fire at +4 s and +8 s.
        #expect(sink.activeReports.count == 2)

        let first = try #require(sink.activeReports.first)
        #expect(first.0.count == 1)  // the one live connection
        #expect(first.1.offset == .seconds(4))
        let firstSnapshot = try #require(first.0.first)
        #expect(firstSnapshot.state == .established)  // mid-connection view
        #expect(firstSnapshot.service == "http")

        // Counts are cumulative between reports.
        let second = try #require(sink.activeReports.last)
        #expect(second.1.offset == .seconds(8))
        #expect(
            second.0[0].originatorPackets > firstSnapshot.originatorPackets)

        // The live snapshots and the final record share one identity.
        let final = try #require(sink.finalFlows.first)
        #expect(final.uid == firstSnapshot.uid)
        #expect(final.state == .finished)
    }

    @Test("No interval, no activeFlows events")
    func activeFlowsOffByDefault() async throws {
        let (frames, _, _) = httpFrames()
        let (sink, _) = try await run(frames, configuration: .init())
        #expect(sink.activeReports.isEmpty)
    }

    @Test("Stream events deliver raw bytes a bus-side tap can preview")
    func streamEventsFeedTap() async throws {
        let (frames, request, response) = httpFrames()
        let (sink, _) = try await run(
            frames, configuration: .init(streamEvents: true))

        // The engine republished the reassembler's full event model.
        #expect(!sink.streamEvents.isEmpty)

        // A tap fed purely from the bus reconstructs both previews — no
        // private reassembler loop required.
        var tap = TCPStreamTap(previewBytes: 64)
        var closed: [TCPConnectionStream] = []
        for event in sink.streamEvents {
            if let stream = tap.observe(event) { closed.append(stream) }
        }
        #expect(closed.count == 1)
        let stream = closed[0]
        #expect(stream.closeReason == .finished)
        #expect(stream.clientToServer.preview == Data(request.prefix(64)))
        #expect(stream.serverToClient.preview == Data(response.prefix(64)))
        #expect(stream.clientToServer.byteCount == request.count)
        #expect(stream.clientToServer.previewText.hasPrefix("GET /index.html HTTP/1.1"))
    }

    @Test("Stream events are off by default")
    func streamEventsOffByDefault() async throws {
        let (frames, _, _) = httpFrames()
        let (sink, _) = try await run(frames, configuration: .init())
        #expect(sink.streamEvents.isEmpty)
    }

    @Test("A flushed connection's stream events still reach the bus")
    func flushDeliversStreamEvents() async throws {
        // No FIN/RST: the connection is still open at capture end, so its
        // captureEnded closure comes from the engine's flush.
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true),
                payload: Array("half a conversation".utf8)),
        ]
        let (sink, _) = try await run(frames, configuration: .init(streamEvents: true))
        let closedEnded = sink.streamEvents.contains {
            if case .closed(_, .captureEnded) = $0 { return true }
            return false
        }
        #expect(closedEnded)
    }

    @Test("Renderers ignore the new event cases")
    func renderersIgnoreNewCases() throws {
        let flow = SwiftFlow.Flow(
            start: Date(timeIntervalSince1970: 0), uid: "Cx",
            originator: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            responder: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2),
            transport: .tcp, service: nil, duration: 0,
            originatorBytes: 0, responderBytes: 0,
            originatorPackets: 1, responderPackets: 0,
            originatorIPBytes: 0, responderIPBytes: 0,
            state: .attempted, history: "S", communityID: nil)
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero)
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2))
        let events: [FlowEvent] = [
            .activeFlows([flow], time),
            .stream(.data(id, .clientToServer, Data("x".utf8)), time),
        ]
        let zeek = ZeekEventRenderer()
        let eve = EveEventRenderer()
        for event in events {
            #expect(zeek.lines(for: event).isEmpty)
            #expect(try eve.jsonLines(for: event).isEmpty)
        }
    }
}
