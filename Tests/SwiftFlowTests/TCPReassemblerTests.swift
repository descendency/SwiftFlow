import Foundation
import Testing

@testable import SwiftFlow

/// F2: the stream layer's event model — ported from SwiftBeat's suite, plus
/// a sequence-wraparound case.
@Suite("TCP reassembler")
struct TCPReassemblerTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152)
    private let server = FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)

    private var key: FlowKey {
        FlowKey(transport: .tcp, between: client, and: server)
    }

    private func segment(
        fromClient: Bool,
        seq: UInt32,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        payload: String = "",
        acknowledging: UInt32? = nil
    ) -> TCPSegmentView {
        TCPSegmentView(
            key: key,
            source: fromClient ? client : server,
            destination: fromClient ? server : client,
            sequence: seq,
            syn: syn,
            ack: ack || acknowledging != nil,
            fin: fin,
            rst: rst,
            payload: Data(payload.utf8),
            acknowledgment: acknowledging
        )
    }

    private let t0 = Date(timeIntervalSince1970: 0)
    private func t(_ seconds: Double) -> Date {
        Date(timeIntervalSince1970: seconds)
    }

    /// Collects all `.data` payloads for a direction into a string.
    private func text(
        _ events: [TCPStreamEvent],
        _ direction: StreamDirection
    ) -> String {
        let data = events.reduce(into: Data()) { acc, event in
            if case let .data(_, eventDirection, bytes) = event, eventDirection == direction {
                acc.append(bytes)
            }
        }
        return String(decoding: data, as: UTF8.self)
    }

    @Test("In-order segments deliver in order")
    func inOrder() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "GET "), at: t(1))
        events += reassembler.observe(segment(fromClient: true, seq: 1005, payload: "/ HTTP"), at: t(2))
        #expect(text(events, .clientToServer) == "GET / HTTP")
    }

    @Test("Out-of-order segments are buffered then delivered in order")
    func outOfOrder() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        // Second half arrives first: "hello" occupies 1001..1005, so the
        // contiguous continuation starts at 1006.
        events += reassembler.observe(segment(fromClient: true, seq: 1006, payload: "world"), at: t(1))
        #expect(text(events, .clientToServer) == "")  // gap: nothing yet
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hello"), at: t(2))
        #expect(text(events, .clientToServer) == "helloworld")
    }

    @Test("What the receiver has, but the capture missed, holds nothing back")
    func acknowledgedGap() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 1006, payload: "world"), at: t(1))
        events += reassembler.observe(segment(fromClient: false, seq: 1, payload: "a", acknowledging: 1001), at: t(2))
        #expect(text(events, .clientToServer) == "")  // may still come
        let last = reassembler.observe(segment(fromClient: false, seq: 2, payload: "b", acknowledging: 1011), at: t(3))
        #expect(text(last, .clientToServer) == "world")
        // The gap and what followed it come before the answer.
        guard last.count == 3, case .gap(_, .clientToServer, 5) = last[0], case .data(_, .serverToClient, _) = last[2]
        else {
            Issue.record("\(last)")
            return
        }
    }

    @Test("Pure retransmissions are not delivered twice")
    func retransmission() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "data"), at: t(1))
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "data"), at: t(2))
        #expect(text(events, .clientToServer) == "data")
    }

    @Test("Overlapping segments deliver only the new bytes")
    func overlap() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "abcde"), at: t(1))
        // Overlaps the last two bytes of the previous segment.
        events += reassembler.observe(segment(fromClient: true, seq: 1004, payload: "defgh"), at: t(2))
        #expect(text(events, .clientToServer) == "abcdefgh")
    }

    @Test("A stream crossing the 2³² sequence wrap reassembles seamlessly")
    func sequenceWraparound() {
        var reassembler = TCPReassembler()
        let nearMax: UInt32 = 0xFFFF_FFFB  // 5 before the wrap
        var events = reassembler.observe(
            segment(fromClient: true, seq: nearMax, payload: "abcde"), at: t0)
        // 0xFFFFFFFB + 5 wraps to 0x00000000.
        events += reassembler.observe(
            segment(fromClient: true, seq: 0, payload: "fghij"), at: t(1))
        #expect(text(events, .clientToServer) == "abcdefghij")
    }

    @Test("Exceeding the buffer cap abandons the gap and reports it")
    func gapFlush() {
        var reassembler = TCPReassembler(configuration: .init(maxBufferedBytesPerStream: 4))
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        // A segment past a gap, larger than the 4-byte cap: the gap
        // (seq 1001..1010) is abandoned and this data delivered.
        events += reassembler.observe(segment(fromClient: true, seq: 1010, payload: "abcde"), at: t(1))

        let gap = events.contains {
            if case let .gap(_, direction, length) = $0 {
                return direction == .clientToServer && length == 9
            }
            return false
        }
        #expect(gap)
        #expect(text(events, .clientToServer) == "abcde")
    }

    @Test("Bytes lost just before a FIN are a gap", arguments: [false, true])
    func gapBeforeFIN(reset: Bool) {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hello"), at: t(1))
        // 1006..1009 never arrive.
        events += reassembler.observe(segment(fromClient: true, seq: 1010, fin: true), at: t(2))
        func gaps() -> [Int] {
            events.compactMap { if case let .gap(_, .clientToServer, length) = $0 { length } else { nil } }
        }
        #expect(gaps().isEmpty)  // a retransmission may still fill it
        events += reset
            ? reassembler.observe(segment(fromClient: false, seq: 5000, rst: true), at: t(3))
            : reassembler.flush(at: t(3))
        #expect(gaps() == [4])
        #expect(text(events, .clientToServer) == "hello")
    }

    @Test("Clean FIN in both directions closes the connection")
    func cleanClose() {
        var reassembler = TCPReassembler()
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        _ = reassembler.observe(segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(1))
        _ = reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hi"), at: t(2))
        _ = reassembler.observe(segment(fromClient: true, seq: 1003, fin: true), at: t(3))
        let events = reassembler.observe(segment(fromClient: false, seq: 5001, fin: true), at: t(4))

        let closed = events.contains {
            if case .closed(_, .finished) = $0 { return true }
            return false
        }
        #expect(closed)
        #expect(reassembler.activeConnectionCount == 0)
    }

    @Test("RST closes the connection immediately")
    func resetClose() {
        var reassembler = TCPReassembler()
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        let events = reassembler.observe(segment(fromClient: false, seq: 5000, rst: true), at: t(1))
        let reset = events.contains {
            if case .closed(_, .reset) = $0 { return true }
            return false
        }
        #expect(reset)
        #expect(reassembler.activeConnectionCount == 0)
    }

    @Test("An idle connection times out when later traffic arrives")
    func idleTimeout() {
        var reassembler = TCPReassembler(configuration: .init(idleTimeout: .seconds(30)))
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)

        // A different connection's SYN, 31 s later, sweeps the idle one.
        let otherClient = FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 51000)
        let otherServer = FlowEndpoint(address: IPAddress("1.1.1.1")!, port: 443)
        let other = TCPSegmentView(
            key: FlowKey(transport: .tcp, between: otherClient, and: otherServer),
            source: otherClient,
            destination: otherServer,
            sequence: 7000,
            syn: true
        )
        let events = reassembler.observe(other, at: t(31))

        let timedOut = events.contains {
            if case .closed(_, .timedOut) = $0 { return true }
            return false
        }
        #expect(timedOut)
        #expect(reassembler.activeConnectionCount == 1)  // only the new one remains
    }

    @Test("Flush closes what remains as captureEnded")
    func flush() {
        var reassembler = TCPReassembler()
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        let events = reassembler.flush(at: t(1))
        let ended = events.contains {
            if case .closed(_, .captureEnded) = $0 { return true }
            return false
        }
        #expect(ended)
        #expect(reassembler.activeConnectionCount == 0)
    }

    @Test("Client is the SYN sender, not the SYN-ACK sender")
    func clientIdentification() {
        var reassembler = TCPReassembler()
        let events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        guard case let .opened(id) = events.first else {
            Issue.record("expected an opened event")
            return
        }
        #expect(id.client == client)
        #expect(id.server == server)
    }

    @Test("A SYN-ACK seen first still assigns the SYN sender as client")
    func synAckFirst() {
        var reassembler = TCPReassembler()
        let events = reassembler.observe(
            segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t0)
        guard case let .opened(id) = events.first else {
            Issue.record("expected an opened event")
            return
        }
        #expect(id.client == client)  // the SYN-ACK's *destination*
        #expect(id.server == server)
    }

    @Test("Mid-stream capture (no SYN) still reassembles from a baseline")
    func midStreamNoSYN() {
        var reassembler = TCPReassembler()
        var events = reassembler.observe(segment(fromClient: true, seq: 3000, payload: "mid"), at: t0)
        events += reassembler.observe(segment(fromClient: true, seq: 3003, payload: "stream"), at: t(1))
        #expect(text(events, .clientToServer) == "midstream")
    }

    @Test("Segments extracted by DecodedSession reassemble a full exchange")
    func fromDecodedSession() {
        // A handshake and one request, as wire frames.
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true, psh: true), payload: Array("GET / HTTP/1.1\r\n\r\n".utf8)),
        ]
        var session = DecodedSession()
        var reassembler = TCPReassembler()
        var events: [TCPStreamEvent] = []
        for (index, frame) in frames.enumerated() {
            session.decode(PcapFixture.captured(frame))
            if let segment = session.tcpSegment {
                events += reassembler.observe(segment, at: t(Double(index)))
            }
        }
        #expect(text(events, .clientToServer) == "GET / HTTP/1.1\r\n\r\n")
        #expect(reassembler.connectionsOpened == 1)
    }

    @Test("A trailing final ACK after both FINs does not open a ghost connection")
    func trailingAckAbsorbed() {
        var reassembler = TCPReassembler()
        _ = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        _ = reassembler.observe(segment(fromClient: false, seq: 5000, syn: true, ack: true), at: t(1))
        _ = reassembler.observe(segment(fromClient: true, seq: 1001, fin: true), at: t(2))
        _ = reassembler.observe(segment(fromClient: false, seq: 5001, fin: true), at: t(3))
        #expect(reassembler.activeConnectionCount == 0)

        // The 4-way handshake's final ACK arrives shortly after.
        let trailing = reassembler.observe(segment(fromClient: true, seq: 1002, ack: true), at: t(3.1))
        #expect(trailing.isEmpty)
        #expect(reassembler.activeConnectionCount == 0)
        #expect(reassembler.connectionsOpened == 1)

        // A fresh SYN reusing the same 4-tuple immediately starts a new connection.
        let reused = reassembler.observe(segment(fromClient: true, seq: 2000, syn: true), at: t(3.2))
        #expect(reused.contains { if case .opened = $0 { return true }; return false })
        #expect(reassembler.activeConnectionCount == 1)
        #expect(reassembler.connectionsOpened == 2)
    }

    @Test("Duplicate out-of-order segments do not trigger spurious gap abandonment")
    func duplicateOOODoesNotInflateBuffer() {
        var reassembler = TCPReassembler(configuration: .init(maxBufferedBytesPerStream: 10))
        var events = reassembler.observe(segment(fromClient: true, seq: 1000, syn: true), at: t0)
        // Retransmit the same 5-byte OOO segment 4 times (would be 20 > 10 if counted repeatedly).
        for i in 1...4 {
            events += reassembler.observe(
                segment(fromClient: true, seq: 1006, payload: "world"), at: t(Double(i)))
        }
        let hadGap = events.contains { if case .gap = $0 { return true }; return false }
        #expect(!hadGap)
        events += reassembler.observe(segment(fromClient: true, seq: 1001, payload: "hello"), at: t(5))
        #expect(text(events, .clientToServer) == "helloworld")
    }

    @Test("Capacity bound evicts the oldest active connection")
    func maxActiveConnectionsEviction() {
        var reassembler = TCPReassembler(configuration: .init(maxActiveConnections: 2))
        let s = server
        let c1 = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40001)
        let c2 = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 40002)
        let c3 = FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 40003)

        func syn(_ c: FlowEndpoint) -> TCPSegmentView {
            TCPSegmentView(
                key: FlowKey(transport: .tcp, between: c, and: s),
                source: c, destination: s, sequence: 100, syn: true)
        }
        _ = reassembler.observe(syn(c1), at: t(0))
        _ = reassembler.observe(syn(c2), at: t(1))
        let events = reassembler.observe(syn(c3), at: t(2))
        #expect(reassembler.activeConnectionCount == 2)
        #expect(events.contains { if case .closed(let id, .timedOut) = $0 { return id.client == c1 }; return false })
    }
}
