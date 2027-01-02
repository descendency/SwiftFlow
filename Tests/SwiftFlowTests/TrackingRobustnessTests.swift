import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Packets that used to mislead connection tracking: out-of-window FINs,
/// repeated handshakes, snapshot-truncated segments, fragments, and requests
/// that outlive their flow. All run as wire frames through the public API.
@Suite("Tracking robustness")
struct TrackingRobustnessTests {
    private static let base = 1_700_000_000.0

    /// One frame at a time, optionally cut to a snapshot length.
    private struct Frame {
        let time: Double
        let bytes: [UInt8]
        var snaplen = Int.max

        init(_ time: Double, _ bytes: [UInt8], snaplen: Int = .max) {
            self.time = time
            self.bytes = bytes
            self.snaplen = snaplen
        }

        static func tcp(
            _ time: Double, _ fromClient: Bool, _ seq: UInt32, _ flags: PcapFixture.TCPFlags,
            _ payload: String = "", snaplen: Int = .max
        ) -> Frame {
            Frame(
                time,
                PcapFixture.tcpFrame(
                    fromClient: fromClient, seq: seq, flags: flags, payload: Array(payload.utf8)),
                snaplen: snaplen)
        }

        var packet: CapturedPacket {
            let data = Data(bytes.prefix(snaplen))
            return CapturedPacket(
                data: data,
                info: CaptureInfo(
                    timestamp: Date(timeIntervalSince1970: TrackingRobustnessTests.base + time),
                    captureLength: data.count, originalLength: bytes.count),
                linkType: .ethernet)
        }
    }

    private func run(
        _ frames: [Frame], configuration: FlowEngine.Configuration = .init(streamEvents: true)
    ) async throws -> FlowEngineTests.Sink {
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = FlowEngineTests.Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        let source = AsyncStream<CapturedPacket> { continuation in
            for frame in frames { continuation.yield(frame.packet) }
            continuation.finish()
        }
        _ = try await FlowEngine(analyzers: analyzers, configuration: configuration)
            .run(source, bus: bus)
        return sink
    }

    /// `>` client bytes, `<` server bytes, and gaps, in delivery order.
    private func stream(_ sink: FlowEngineTests.Sink) -> [String] {
        sink.events.compactMap {
            guard case .stream(let event, _) = $0 else { return nil }
            switch event {
            case .data(_, .clientToServer, let data): return ">" + String(decoding: data, as: UTF8.self)
            case .data(_, .serverToClient, let data): return "<" + String(decoding: data, as: UTF8.self)
            case .gap(_, let direction, let length):
                return (direction == .clientToServer ? ">" : "<") + "gap \(length)"
            case .opened, .closed: return nil
            }
        }
    }

    private let syn = PcapFixture.TCPFlags(syn: true)
    private let synAck = PcapFixture.TCPFlags(syn: true, ack: true)
    private let ack = PcapFixture.TCPFlags(ack: true)
    private let fin = PcapFixture.TCPFlags(ack: true, fin: true)
    private let rst = PcapFixture.TCPFlags(rst: true)

    // MARK: Teardown

    @Test("A FIN before data already sent does not end the stream")
    func staleFIN() async throws {
        let sink = try await run([
            .tcp(0, true, 1000, syn), .tcp(0.1, false, 5000, synAck),
            .tcp(0.2, true, 1001, ack, "0123456789"),
            .tcp(0.3, true, 500, fin),
            .tcp(0.4, true, 1011, ack, "more"),
            .tcp(0.5, false, 5001, fin),
            .tcp(0.6, false, 5002, ack),
        ])
        #expect(stream(sink) == [">0123456789", ">more"])
        #expect(sink.flows.count == 1)
        #expect(sink.flows.first?.originatorBytes == 14)
        #expect(sink.flows.first?.state == .closedByResponder)
    }

    @Test("Traffic after a forged RST keeps its originator")
    func rolesAfterReset() async throws {
        let sink = try await run([
            .tcp(0, true, 1000, syn), .tcp(0.1, false, 5000, synAck),
            .tcp(0.2, true, 1001, ack, "ask"),
            .tcp(0.3, false, 9_000_000, rst),
            .tcp(0.4, false, 5001, ack, "answer"),
        ])
        #expect(stream(sink) == [">ask", "<answer"])
        #expect(sink.flows.map(\.responder.port) == [80, 80])
    }

    // MARK: Handshake

    @Test("The last SYN-ACK before data sets the server's sequence", arguments: [7000, 3000])
    func repeatedSYNACK(second: UInt32) async throws {
        let sink = try await run([
            .tcp(0, true, 1000, syn), .tcp(0.1, false, 5000, synAck),
            .tcp(1, true, 1000, syn), .tcp(1.1, false, second, synAck),
            .tcp(1.15, false, second, synAck),
            .tcp(1.2, true, 1001, ack, "ask"),
            .tcp(1.3, false, second + 1, ack, "answer"),
        ])
        #expect(stream(sink) == [">ask", "<answer"])
        #expect(sink.flows.count == 1)
    }

    @Test("A capture that missed half the handshake still reports a clean close")
    func missingHandshakePackets() async throws {
        let withoutSYNACK = try await run([
            .tcp(0, true, 1000, syn), .tcp(0.1, true, 1001, ack, "ask"),
            .tcp(0.2, false, 5001, ack, "answer"),
            .tcp(0.3, true, 1004, fin), .tcp(0.4, false, 5007, fin),
        ])
        #expect(withoutSYNACK.flows.map(\.state) == [.finished])
        let withoutSYN = try await run([
            .tcp(0, false, 5000, synAck), .tcp(0.1, true, 1001, ack, "ask"),
            .tcp(0.3, true, 1004, fin), .tcp(0.4, false, 5001, fin),
        ])
        #expect(withoutSYN.flows.map(\.state) == [.finished])
        let refused = try await run([.tcp(0, true, 1000, syn), .tcp(0.1, false, 0, rst)])
        #expect(refused.flows.map(\.state) == [.rejected])
    }

    // MARK: Snapshot length

    @Test("Bytes cut off by the snapshot length are gaps, not stalls")
    func truncatedSegments() async throws {
        let long = String(repeating: "x", count: 500)
        let cut = String(repeating: "x", count: 42)
        let snaplen = 54 + 42
        func frames(swapped: Bool) -> [Frame] {
            let first = Frame.tcp(0.2, true, 1001, ack, long, snaplen: snaplen)
            let second = Frame.tcp(0.3, true, 1501, ack, long, snaplen: snaplen)
            return [.tcp(0, true, 1000, syn), .tcp(0.1, false, 5000, synAck)]
                + (swapped ? [second, first] : [first, second])
                + [.tcp(0.4, true, 2001, fin), .tcp(0.5, false, 5001, fin)]
        }
        for swapped in [false, true] {
            let sink = try await run(frames(swapped: swapped))
            #expect(stream(sink) == [">" + cut, ">gap 458", ">" + cut, ">gap 458"])
            #expect(sink.flows.map(\.originatorBytes) == [1000])
            #expect(sink.flows.map(\.state) == [.finished])
        }
        // Headers only: every payload byte is missing.
        let headers = try await run([
            .tcp(0, true, 1000, syn),
            .tcp(0.2, true, 1501, ack, long, snaplen: 54), .tcp(0.3, true, 1001, ack, long, snaplen: 54),
        ])
        #expect(stream(headers) == [">gap 500", ">gap 500"])
        #expect(headers.flows.map(\.originatorBytes) == [1000])
    }

    @Test("A header length beyond the frame adds nothing to a complete packet")
    func overstatedLength() throws {
        var frame = PcapFixture.tcpFrame(
            fromClient: true, seq: 1, flags: .init(ack: true), payload: Array("hello".utf8))
        frame[16] = 0x20  // total length 8,000-odd
        let session = DecodedSession(decoding: PcapFixture.captured(frame))
        #expect(session.flowPacket?.payloadBytes == 5)
        #expect(session.tcpSegment?.payload.count == 5)
    }

    @Test("Truncated packets and fragments are not reported as bad checksums")
    func checksumsOfPartialPackets() async throws {
        let long = String(repeating: "x", count: 500)
        let truncated = Frame.tcp(0, true, 1, ack, long, snaplen: 96)
        #expect(DecodedSession(decoding: truncated.packet).weirds.isEmpty)
        let fragment = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())[0]
        let names = DecodedSession(decoding: PcapFixture.captured(fragment)).weirds.map(\.name)
        #expect(!names.contains(Weird.Name.badUDPChecksum))
    }

    // MARK: Transactions that outlive their flow

    @Test("An unanswered DNS query keeps its own flow's UID")
    func timedOutQueryUID() async throws {
        let late = try await run([
            Frame(0, PcapFixture.dnsQueryFrame()),
            .tcp(100, true, 1000, syn), .tcp(200, true, 1001, ack, "x"),
        ])
        let query = try #require(late.flows.first { $0.transport == .udp })
        #expect(late.transactions.map(\.0.uid) == [query.uid])

        // The same ports again, after the first flow expired.
        var second = PcapFixture.dnsQueryFrame()
        second[42] ^= 0xFF  // another transaction ID
        second[40] = 0  // no checksum
        second[41] = 0
        let reused = try await run([Frame(0, PcapFixture.dnsQueryFrame()), Frame(100, second)])
        #expect(reused.flows.count == 2)
        #expect(reused.transactions.map(\.0.uid) == reused.flows.map(\.uid))
    }

    @Test("Requests timing out together all reach their own flow")
    func expiryBurst() async throws {
        var frames: [Frame] = []
        let request = Array("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        for index in 0..<2000 {
            var syn = PcapFixture.tcpFrame(fromClient: true, seq: 1, flags: .init(syn: true))
            var get = PcapFixture.tcpFrame(
                fromClient: true, seq: 2, flags: .init(ack: true), payload: request)
            for offset in 0..<2 {  // the client address
                let byte = UInt8(index >> (8 * offset) & 0xFF)
                syn[28 + offset] = byte
                get[28 + offset] = byte
            }
            frames += [Frame(0, syn), Frame(0, get)]
        }
        frames.append(Frame(300, PcapFixture.dnsQueryFrame()))
        let sink = try await run(frames, configuration: .init(packetEvents: false))
        #expect(sink.transactions.count == 2001)
        #expect(sink.flows.filter { $0.service == "http" }.count == 2000)
    }

    @Test("One far-future timestamp does not set the end of the capture")
    func farFutureTimestamp() {
        var clock = CaptureClock()
        let base: Int64 = 1_700_000_000_000_000_000
        _ = clock.note(nanoseconds: base)
        _ = clock.note(nanoseconds: base * 2)
        for second in 1...100 { _ = clock.note(nanoseconds: base + Int64(second) * 1_000_000_000) }
        #expect(clock.duration == .seconds(100))
        #expect(clock.end.offset == .seconds(100))
    }

    // MARK: Other stages

    @Test("A filter with no meaning for a link type skips those packets")
    func filterAcrossLinkTypes() async throws {
        let ethernet = PcapFixture.captured(PcapFixture.dnsQueryFrame())
        let raw = CapturedPacket(
            data: Data(PcapFixture.dnsQueryFrame().dropFirst(14)), info: ethernet.info, linkType: .raw)
        let source = AsyncStream<CapturedPacket> { continuation in
            for packet in [ethernet, raw, raw, ethernet] { continuation.yield(packet) }
            continuation.finish()
        }
        var count = 0
        let mac = ethernet.data[6..<12].map { String(format: "%02x", $0) }.joined(separator: ":")
        for try await _ in try source.filtered("ether src \(mac)") { count += 1 }
        #expect(count == 2)
    }

    @Test(
        "Oversized Kerberos and LDAP versions are rejected, not fatal",
        arguments: [[UInt8]([0xA0, 0x0A]), [0x80, 0x0A], [0x9F, 0x00, 0x0A]])
    func oversizedVersion(tag: [UInt8]) {
        let integer: [UInt8] = [0x02, 0x08] + [UInt8](repeating: 0xFF, count: 8)
        func element(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag, UInt8(body.count)] + body }
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000),
            server: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 88))
        let kerberos = element(0x7E, element(0x30, tag + integer))
        var tcp = KerberosConnectionAnalyzer(connection: id)
        #expect(
            tcp.handle(.data(.serverToClient, Data([0, 0, 0, UInt8(kerberos.count)] + kerberos)), at: .zero)
                .isEmpty)
        var ldap = LDAPConnectionAnalyzer(connection: id)
        let bind = element(0x30, [2, 1, 1] + element(0x60, integer + [4, 0, 0x80, 0]))
        #expect(ldap.handle(.data(.clientToServer, Data(bind)), at: .zero).isEmpty)
    }

    @Test("A negative SMTP chunk size does not overflow")
    func negativeChunkSize() {
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000),
            server: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 25))
        var smtp = SMTPConnectionAnalyzer(connection: id)
        _ = smtp.handle(.data(.clientToServer, Data("BDAT \(Int.min)\r\n".utf8)), at: .zero)
        _ = smtp.handle(.gap(.clientToServer, 1), at: .zero)
        _ = smtp.handle(.data(.clientToServer, Data("NOOP\r\n".utf8)), at: .zero)
        #expect(smtp.handle(.data(.serverToClient, Data("250 a\r\n250 b\r\n".utf8)), at: .zero).count == 2)
    }
}
