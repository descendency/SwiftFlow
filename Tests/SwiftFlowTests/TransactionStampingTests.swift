import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowEVE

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

    @Test("EVE prefers the stamped communityID over recomputing")
    func evePrefersStamp() throws {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80),
            start: .zero, latency: nil, status: .ok,
            query: "GET /", response: "200 OK", bytesOut: 0, bytesIn: 0)
        let time = CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero)

        // Unstamped: EVE falls back to computing from the 5-tuple.
        let computed = try #require(EveRecord(transaction: transaction, time: time))
        #expect(computed.communityID?.hasPrefix("1:") == true)

        // Stamped (e.g. with a non-default seed): EVE uses it verbatim.
        transaction.communityID = "1:seeded-stamp="
        let stamped = try #require(EveRecord(transaction: transaction, time: time))
        #expect(stamped.communityID == "1:seeded-stamp=")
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
        #expect(EveRecord(file: fileEvent).communityID == flow.communityID)
    }
}
