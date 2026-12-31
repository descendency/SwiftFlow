import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Community ID stamping on transactions, the file accessors, and the
/// engine-level TCP/UDP checksum weirds.
@Suite("Transaction stamping")
struct TransactionStampingTests {
    final class Sink: @unchecked Sendable {
        var events: [FlowEvent] = []
        var transactions: [Transaction] {
            events.compactMap { if case .transaction(let t, _) = $0 { t } else { nil } }
        }
        var flows: [SwiftFlow.Flow] {
            events.compactMap { if case .flow(let f) = $0 { f } else { nil } }
        }
        var weirds: [Weird] {
            events.compactMap { if case .weird(let w) = $0 { w } else { nil } }
        }
    }

    private func run(
        _ frames: [[UInt8]],
        configuration: FlowEngine.Configuration = .init()
    ) async throws -> Sink {
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        _ = try await FlowEngine(analyzers: analyzers, configuration: configuration)
            .run(replay(frames), bus: bus)
        return sink
    }

    @Test("The engine stamps communityID onto transactions, matching the flow's")
    func communityIDMatchesFlow() async throws {
        let request = Array("GET / HTTP/1.1\r\nHost: h\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)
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
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ]
        let sink = try await run(frames)

        let http = try #require(sink.transactions.first { $0.type == "http" })
        let tcpFlow = try #require(sink.flows.first { $0.transport == .tcp })
        #expect(http.communityID != nil)
        #expect(http.communityID == tcpFlow.communityID)

        // The DNS transaction's stamp matches the F3 golden vector (and its
        // flow).
        let dns = try #require(sink.transactions.first { $0.type == "dns" })
        #expect(dns.communityID == "1:N57djTfSBnsMHb6PN5Wdd38OkaI=")
        let udpFlow = try #require(sink.flows.first { $0.transport == .udp })
        #expect(dns.communityID == udpFlow.communityID)
    }

    @Test("An unanswered lookup on another port names the service of its flow")
    func unansweredLookupNamesService() async throws {
        // Bytes 36 and 37 hold the destination port. Without a checksum,
        // only the port says LLMNR.
        var query = PcapFixture.dnsQueryFrame()
        query.replaceSubrange(36..<38, with: [UInt8(5355 >> 8), UInt8(5355 & 255)])
        query.replaceSubrange(40..<42, with: [0, 0])
        // Two minutes later, another flow makes the first one time out.
        let later = PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true))
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let packets = AsyncStream<CapturedPacket> { stream in
            stream.yield(PcapFixture.captured(query, at: start))
            stream.yield(PcapFixture.captured(later, at: start.addingTimeInterval(120)))
            stream.finish()
        }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        _ = try await FlowEngine(analyzers: AnalyzerRegistry()).run(packets, bus: bus)
        let flow = try #require(sink.flows.first { $0.transport == .udp })
        #expect(flow.service == "dns")
        #expect(sink.transactions.map(\.status) == [.unanswered])
    }

    /// Runs one packet, and two minutes later another flow, which makes the first time out.
    private func runAlone(_ frame: [UInt8]) async throws -> Sink {
        let later = PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true))
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let packets = AsyncStream<CapturedPacket> { stream in
            stream.yield(PcapFixture.captured(frame, at: start))
            stream.yield(PcapFixture.captured(later, at: start.addingTimeInterval(120)))
            stream.finish()
        }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }
        _ = try await FlowEngine(analyzers: AnalyzerRegistry()).run(packets, bus: bus)
        return sink
    }

    @Test("A QUIC handshake without an answer names the service of its flow")
    func unansweredQUICNamesService() async throws {
        let sink = try await runAlone(
            SwiftPacket03IntegrationTests.quicV1InitialFrame(serverName: "quic.example.com", alpn: "h3"))
        let flow = try #require(sink.flows.first { $0.transport == .udp })
        #expect(flow.service == "quic")
        #expect(sink.transactions.map(\.status) == [.unanswered])
        #expect(sink.transactions.first?.uid == flow.uid)
    }

    /// An AS-REQ (10) or a KRB-ERROR (30) without optional fields, over UDP.
    private func kerberosFrame(_ type: UInt8) -> [UInt8] {
        func ber(_ tag: UInt8, _ content: [UInt8]) -> [UInt8] { [tag, UInt8(content.count)] + content }
        let isError = type == 30
        let message = ber(
            isError ? 0x7E : 0x6A,
            ber(
                0x30,
                ber(isError ? 0xA0 : 0xA1, ber(2, [5])) + ber(isError ? 0xA1 : 0xA2, ber(2, [type]))))
        // Addresses and ports of a lookup, with the lookup itself replaced.
        var frame = Array((isError ? PcapFixture.dnsResponseFrame() : PcapFixture.dnsQueryFrame())[..<42]) + message
        let port = isError ? 34 : 36
        frame.replaceSubrange(port..<(port + 2), with: [0, 88])
        frame.replaceSubrange(16..<18, with: [0, UInt8(28 + message.count)])
        frame.replaceSubrange(38..<42, with: [0, UInt8(8 + message.count), 0, 0])
        return frame
    }

    @Test("Kerberos over UDP is reported on its flow")
    func kerberosOverUDP() async throws {
        let sink = try await run([kerberosFrame(10), kerberosFrame(30)])
        let flow = try #require(sink.flows.first)
        #expect(flow.service == "krb5")
        #expect(sink.flows.count == 1)
        #expect(sink.transactions.map(\.type) == ["krb5"])
        #expect(sink.transactions.map(\.status) == [.error])
        #expect(sink.transactions.map(\.uid) == [flow.uid])

        let alone = try await runAlone(kerberosFrame(10))
        let quiet = try #require(alone.flows.first { $0.transport == .udp })
        #expect(quiet.service == "krb5")
        #expect(alone.transactions.map(\.status) == [.unanswered])
        #expect(alone.transactions.map(\.uid) == [quiet.uid])
    }

    @Test("A custom seed flows through to both flow and transaction stamps")
    func seedConsistency() async throws {
        let frames: [[UInt8]] = [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ]
        let sink = try await run(
            frames, configuration: .init(flowTable: .init(communityIDSeed: 7)))
        let dns = try #require(sink.transactions.first)
        let flow = try #require(sink.flows.first)
        #expect(dns.communityID == flow.communityID)
        #expect(dns.communityID != "1:N57djTfSBnsMHb6PN5Wdd38OkaI=")  // seed 0's value
    }

    @Test("communityID round-trips through the transaction's JSON")
    func codable() throws {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2),
            start: .zero, latency: nil, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0)
        transaction.communityID = "1:stamped="
        let data = try JSONEncoder().encode(transaction)
        #expect(String(decoding: data, as: UTF8.self).contains(#""community_id":"1:stamped=""#))
        let decoded = try JSONDecoder().decode(Transaction.self, from: data)
        #expect(decoded.communityID == "1:stamped=")
    }

    @Test("requestFile/responseFile pick files by direction")
    func fileAccessors() {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1),
            server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 2),
            start: .zero, latency: nil, status: .ok,
            query: nil, response: nil, bytesOut: 0, bytesIn: 0)
        #expect(transaction.requestFile == nil)
        #expect(transaction.responseFile == nil)

        let upload = FileObject(
            fuid: "Fup", source: "HTTP", fromClient: true, mimeType: "application/zip",
            totalBytes: 10, md5: "a", sha256: "b")
        let download = FileObject(
            fuid: "Fdown", source: "HTTP", fromClient: false, mimeType: "application/pdf",
            totalBytes: 20, md5: "c", sha256: "d")
        transaction.files = [upload, download]
        #expect(transaction.requestFile == upload)
        #expect(transaction.responseFile == download)
    }

    @Test("Analyzer-carved files surface through the accessors")
    func fileAccessorsFromAnalyzer() throws {
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80))
        var analyzer = HTTPConnectionAnalyzer(connection: id)
        let uploadBody = "PK\u{03}\u{04}zip"
        let downloadBody = "%PDF-1.4 out"
        _ = analyzer.handle(
            .data(
                .clientToServer,
                Data(
                    "POST /c HTTP/1.1\r\nHost: h\r\nContent-Length: \(uploadBody.utf8.count)\r\n\r\n\(uploadBody)"
                        .utf8)),
            at: .zero)
        let events = analyzer.handle(
            .data(
                .serverToClient,
                Data(
                    "HTTP/1.1 200 OK\r\nContent-Length: \(downloadBody.utf8.count)\r\n\r\n\(downloadBody)"
                        .utf8)),
            at: .milliseconds(10))
        let transaction = try #require(events.first)
        #expect(transaction.requestFile?.mimeType == "application/zip")
        #expect(transaction.responseFile?.mimeType == "application/pdf")
    }

    @Test("TCP and UDP checksum weirds reach the engine bus")
    func transportChecksumWeirdsOnBus() async throws {
        let frames: [[UInt8]] = [
            PcapFixture.badTCPChecksumFrame(),
            PcapFixture.badUDPChecksumFrame(),
            PcapFixture.dnsQueryFrame(),  // clean control
        ]
        let sink = try await run(frames, configuration: .init(weirdDetection: true))
        #expect(sink.weirds.contains { $0.name == Weird.Name.badTCPChecksum })
        #expect(sink.weirds.contains { $0.name == Weird.Name.badUDPChecksum })
        #expect(sink.weirds.count == 2)  // the clean frame added nothing
    }

    @Test("A custom communityID seed flows through to FileEvent as well as Flow and Transaction")
    func fileEventReceivesSeededCommunityID() async throws {
        let body = "%PDF-1.4 seeded"
        let request = Array("GET /f.pdf HTTP/1.1\r\nHost: h\r\n\r\n".utf8)
        let response = Array(
            "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8)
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
        let sink = try await run(
            frames, configuration: .init(flowTable: .init(communityIDSeed: 9)))
        let flow = try #require(sink.flows.first)
        let fileEvent = try #require(sink.events.compactMap {
            if case .file(let f) = $0 { f } else { nil }
        }.first)
        #expect(fileEvent.communityID == flow.communityID)
    }
}
