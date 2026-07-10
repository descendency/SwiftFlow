import Foundation
import Testing

@testable import SwiftFlow

/// The raw reassembled-stream tap — the primitive behind per-connection
/// byte previews ("eyeball the stream" tooling).
@Suite("TCP stream tap")
struct TCPStreamTapTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152)
    private let server = FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)

    private var key: FlowKey {
        FlowKey(transport: .tcp, between: client, and: server)
    }

    private var id: TCPConnectionID {
        TCPConnectionID(client: client, server: server)
    }

    private func segment(
        fromClient: Bool,
        seq: UInt32,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        payload: String = ""
    ) -> TCPSegmentView {
        TCPSegmentView(
            key: key,
            source: fromClient ? client : server,
            destination: fromClient ? server : client,
            sequence: seq,
            syn: syn, ack: ack, fin: fin, rst: rst,
            payload: Data(payload.utf8)
        )
    }

    private func t(_ seconds: Double) -> Date {
        Date(timeIntervalSince1970: seconds)
    }

    /// Feeds segments through a real reassembler into the tap, returning
    /// closed streams.
    private func run(
        _ tap: inout TCPStreamTap,
        _ reassembler: inout SwiftFlow.TCPReassembler,
        _ segments: [(TCPSegmentView, Double)]
    ) -> [TCPConnectionStream] {
        var closed: [TCPConnectionStream] = []
        for (segment, time) in segments {
            for event in reassembler.observe(segment, at: t(time)) {
                if let stream = tap.observe(event) {
                    closed.append(stream)
                }
            }
        }
        return closed
    }

    @Test("Both directions preview their reassembled bytes")
    func previewsBothDirections() {
        var tap = TCPStreamTap(previewBytes: 64)
        var reassembler = SwiftFlow.TCPReassembler()
        let request = "GET / HTTP/1.1\r\n\r\n"
        let response = "HTTP/1.1 200 OK\r\n\r\nhello"
        let closed = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                (segment(fromClient: false, seq: 5000, syn: true, ack: true), 0.1),
                (segment(fromClient: true, seq: 1001, payload: request), 0.2),
                (segment(fromClient: false, seq: 5001, payload: response), 0.3),
                (segment(fromClient: true, seq: 1001 + UInt32(request.utf8.count), fin: true), 0.4),
                (segment(fromClient: false, seq: 5001 + UInt32(response.utf8.count), fin: true), 0.5),
            ])

        #expect(closed.count == 1)
        let stream = closed[0]
        #expect(stream.id.client == client)
        #expect(stream.closeReason == .finished)
        #expect(stream.clientToServer.preview == Data(request.utf8))
        #expect(stream.serverToClient.preview == Data(response.utf8))
        #expect(stream.clientToServer.byteCount == request.utf8.count)
        #expect(stream.serverToClient.byteCount == response.utf8.count)
        #expect(stream.clientToServer.previewText == "GET / HTTP/1.1....")
        #expect(tap.activeStreamCount == 0)
    }

    @Test("The preview caps while byte accounting keeps counting")
    func previewCaps() {
        var tap = TCPStreamTap(previewBytes: 8)
        var reassembler = SwiftFlow.TCPReassembler()
        let body = String(repeating: "A", count: 100)
        _ = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                (segment(fromClient: true, seq: 1001, payload: body), 0.1),
            ])
        let stream = tap.stream(for: id)
        #expect(stream?.clientToServer.preview.count == 8)
        #expect(stream?.clientToServer.byteCount == 100)
    }

    @Test("Out-of-order segments preview in stream order")
    func outOfOrderPreview() {
        var tap = TCPStreamTap(previewBytes: 64)
        var reassembler = SwiftFlow.TCPReassembler()
        _ = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                (segment(fromClient: true, seq: 1006, payload: "world"), 0.1),
                (segment(fromClient: true, seq: 1001, payload: "hello"), 0.2),
            ])
        #expect(tap.stream(for: id)?.clientToServer.preview == Data("helloworld".utf8))
    }

    @Test("Abandoned gaps are counted per direction")
    func gapsCounted() {
        var tap = TCPStreamTap(previewBytes: 16)
        var reassembler = SwiftFlow.TCPReassembler(
            configuration: .init(maxBufferedBytesPerStream: 4))
        _ = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                // A segment past a 9-byte gap, larger than the buffer cap:
                // the gap is abandoned and reported.
                (segment(fromClient: true, seq: 1010, payload: "abcde"), 0.1),
            ])
        let direction = tap.stream(for: id)?.clientToServer
        #expect(direction?.gapCount == 1)
        #expect(direction?.gapBytes == 9)
        #expect(direction?.preview == Data("abcde".utf8))  // post-gap bytes
        #expect(direction?.byteCount == 5)
    }

    @Test("A RST close hands back the stream with its reason")
    func resetClose() {
        var tap = TCPStreamTap()
        var reassembler = SwiftFlow.TCPReassembler()
        let closed = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                (segment(fromClient: true, seq: 1001, payload: "hi"), 0.1),
                (segment(fromClient: false, seq: 5000, rst: true), 0.2),
            ])
        #expect(closed.count == 1)
        #expect(closed[0].closeReason == .reset)
        #expect(closed[0].clientToServer.byteCount == 2)
    }

    @Test("Reassembler flush closes tapped streams as captureEnded")
    func reassemblerFlush() {
        var tap = TCPStreamTap()
        var reassembler = SwiftFlow.TCPReassembler()
        _ = run(
            &tap, &reassembler,
            [
                (segment(fromClient: true, seq: 1000, syn: true), 0),
                (segment(fromClient: true, seq: 1001, payload: "pending"), 0.1),
            ])
        #expect(tap.activeStreamCount == 1)
        var closed: [TCPConnectionStream] = []
        for event in reassembler.flush(at: t(1)) {
            if let stream = tap.observe(event) { closed.append(stream) }
        }
        #expect(closed.count == 1)
        #expect(closed[0].closeReason == .captureEnded)
        #expect(tap.activeStreamCount == 0)
    }

    @Test("Tap flush returns still-open streams in open order, no reason")
    func tapFlush() {
        var tap = TCPStreamTap()
        let other = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 51000),
            server: FlowEndpoint(address: IPAddress("1.1.1.1")!, port: 443))
        tap.observe(.opened(id))
        tap.observe(.opened(other))
        tap.observe(.data(id, .clientToServer, Data("x".utf8)))

        let remaining = tap.flush()
        #expect(remaining.map(\.id) == [id, other])
        #expect(remaining[0].closeReason == nil)
        #expect(tap.activeStreamCount == 0)
    }

    @Test("Zero preview bytes disables previews but not accounting")
    func previewDisabled() {
        var tap = TCPStreamTap(previewBytes: 0)
        tap.observe(.opened(id))
        tap.observe(.data(id, .serverToClient, Data("payload".utf8)))
        let stream = tap.stream(for: id)
        #expect(stream?.serverToClient.preview.isEmpty == true)
        #expect(stream?.serverToClient.byteCount == 7)
    }

    @Test("A mid-stream attach (data before opened) still tracks")
    func midStreamAttach() {
        var tap = TCPStreamTap()
        tap.observe(.data(id, .clientToServer, Data("late".utf8)))
        #expect(tap.stream(for: id)?.clientToServer.byteCount == 4)
        let closed = tap.observe(.closed(id, .timedOut))
        #expect(closed?.closeReason == .timedOut)
    }

    @Test("Active streams list in the order connections opened")
    func openOrder() {
        var tap = TCPStreamTap()
        var reassembler = SwiftFlow.TCPReassembler()
        let otherClient = FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 51000)
        let otherServer = FlowEndpoint(address: IPAddress("1.1.1.1")!, port: 443)
        let otherSegment = TCPSegmentView(
            key: FlowKey(transport: .tcp, between: otherClient, and: otherServer),
            source: otherClient, destination: otherServer,
            sequence: 7000, syn: true)

        _ = run(&tap, &reassembler, [(segment(fromClient: true, seq: 1000, syn: true), 0)])
        for event in reassembler.observe(otherSegment, at: t(0.1)) {
            _ = tap.observe(event)
        }
        #expect(tap.activeStreams.map(\.id.client) == [client, otherClient])
    }
}
