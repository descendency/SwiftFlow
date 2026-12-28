import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowZeek

/// F9: the Zeek TSV renderer companion. Feeds a mixed capture through the
/// engine and checks each log's lines, plus per-record mapping details.
@Suite("Zeek renderer")
struct ZeekRendererTests {
    private func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    private let time = CaptureTime(
        wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .seconds(1))

    private func httpTransaction() -> Transaction {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            start: .zero, latency: .milliseconds(50), status: .ok,
            query: "GET /index.html", response: "200 OK",
            bytesOut: 100, bytesIn: 200, uid: "Chttp1")
        transaction.buffers = [
            .httpMethod: Array("GET".utf8),
            .httpUri: Array("/index.html".utf8),
            .httpHost: Array("example.com".utf8),
            .httpUserAgent: Array("curl/8.0".utf8),
            .httpStatus: Array("200".utf8),
        ]
        return transaction
    }

    @Test("conn.log maps a flow record, ICMP folding included")
    func connRecord() {
        let flow = SwiftFlow.Flow(
            start: Date(timeIntervalSince1970: 1_700_000_000),
            uid: "Cconn1",
            originator: endpoint("10.0.0.2", 0),
            responder: endpoint("192.0.2.1", 0),
            transport: .icmp,
            service: nil,
            duration: 0.01,
            originatorBytes: 8, responderBytes: 8,
            originatorPackets: 1, responderPackets: 1,
            originatorIPBytes: 50, responderIPBytes: 50,
            state: .finished, history: "",
            communityID: "1:T6rtkN+E4x5s/OaoWd1XvhANNDA=",
            icmpType: 8, icmpCode: 0)
        let record = ConnLogRecord(flow: flow)
        #expect(record.proto == "icmp")
        #expect(record.originatorPort == 8)  // ICMP type in the port column
        #expect(record.responderPort == 0)  // code in the responder's
        #expect(record.communityID == "1:T6rtkN+E4x5s/OaoWd1XvhANNDA=")

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = ConnLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
        #expect(columns.count == 18)
    }

    @Test("http.log maps the transaction buffers")
    func httpRecord() throws {
        let record = try #require(HTTPLogRecord(transaction: httpTransaction(), time: time))
        #expect(record.uid == "Chttp1")
        #expect(record.method == "GET")
        #expect(record.host == "example.com")
        #expect(record.uri == "/index.html")
        #expect(record.userAgent == "curl/8.0")
        #expect(record.statusCode == 200)
        #expect(record.duration == 0.05)
        #expect(record.ts == 1_699_999_999)  // when the request came

        let columns = record.logLine.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == HTTPLogRecord.logHeader.split(separator: "\t").count)
        // The wrong type maps to nil.
        #expect(DNSLogRecord(transaction: httpTransaction(), time: time) == nil)
    }

    @Test("dns.log carries query type, rcode, and answer vectors")
    func dnsRecord() throws {
        var transaction = Transaction(
            type: "dns", transport: .udp,
            client: endpoint("10.0.0.2", 54321),
            server: endpoint("8.8.8.8", 53),
            start: .zero, latency: .milliseconds(40), status: .ok,
            query: "A example.com", response: "NOERROR, 1 answer(s)",
            bytesOut: 71, bytesIn: 87, uid: "Cdns1",
            buffers: [.dnsQuery: Array("example.com".utf8)])
        transaction.dnsAnswers = [
            DNSAnswer(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)
        ]
        let record = try #require(DNSLogRecord(transaction: transaction, time: time))
        #expect(record.query == "example.com")
        #expect(record.queryType == "A")
        #expect(record.responseCode == "NOERROR")
        #expect(record.answers == ["93.184.216.34"])
        #expect(record.ttls == [60])
        #expect(record.logLine.contains("93.184.216.34"))
    }

    @Test("weird.log and files.log map their events")
    func weirdAndFiles() {
        let weird = Weird(
            timestamp: Date(timeIntervalSince1970: 1000),
            name: "content_gap", detail: "512 bytes missing",
            source: endpoint("10.0.0.2", 50000),
            destination: endpoint("1.2.3.4", 80))
        let weirdRecord = WeirdLogRecord(weird: weird)
        #expect(weirdRecord.name == "content_gap")
        #expect(weirdRecord.originatorPort == 50000)
        let weirdColumns = weirdRecord.logLine.split(
            separator: "\t", omittingEmptySubsequences: false)
        #expect(weirdColumns.count == WeirdLogRecord.logHeader.split(separator: "\t").count)

        let file = FileEvent(
            file: FileObject(
                fuid: "Fabc", source: "HTTP", fromClient: false,
                mimeType: "application/pdf", totalBytes: 1234,
                md5: "deadbeef", sha256: "cafe1234"),
            uid: "Cfile1", time: time,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            transport: .tcp)
        let filesRecord = FilesLogRecord(event: file)
        #expect(filesRecord.fuid == "Fabc")
        #expect(filesRecord.uid == "Cfile1")
        #expect(filesRecord.isOrig == false)
        #expect(filesRecord.mimeType == "application/pdf")
        let fileColumns = filesRecord.logLine.split(
            separator: "\t", omittingEmptySubsequences: false)
        #expect(fileColumns.count == FilesLogRecord.logHeader.split(separator: "\t").count)
    }

    @Test("A TLS transaction renders ssl.log plus one x509.log line per certificate")
    func sslAndX509() throws {
        // Drive the real analyzer so the certificate chain is genuine.
        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 51000), server: endpoint("93.184.216.34", 443))
        var analyzer = TLSConnectionAnalyzer(connection: id)
        _ = analyzer.handle(
            .data(.clientToServer, Data(TLSFixture.clientHello(serverName: "test.swiftpacket.example"))),
            at: .zero)
        let serverFlight =
            TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
            + TLSFixture.certificateRecord()
        var transaction = try #require(
            analyzer.handle(.data(.serverToClient, Data(serverFlight)), at: .milliseconds(30)).first)
        transaction.uid = "Ctls1"

        let renderer = ZeekEventRenderer()
        let lines = renderer.lines(for: .transaction(transaction, time))
        #expect(lines.map(\.log) == ["ssl", "x509"])

        let ssl = try #require(SSLLogRecord(transaction: transaction, time: time))
        #expect(ssl.serverName == "test.swiftpacket.example")
        #expect(ssl.version == "TLS 1.2")
        #expect(ssl.subject?.contains("test.swiftpacket.example") == true)

        let x509 = X509LogRecord.records(transaction: transaction, time: time)
        #expect(x509.count == 1)
        #expect(x509.first?.uid == "Ctls1")
        #expect(x509.first?.sanDNS.contains("test.swiftpacket.example") == true)
    }

    @Test("The renderer turns an engine run into a complete Zeek log set")
    func endToEndLogSet() async throws {
        let body = "%PDF-1.4 tiny"
        let request = Array("GET /doc.pdf HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let response = Array(
            "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)".utf8)
        var frames: [[UInt8]] = [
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
        frames.append(PcapFixture.badIPChecksumFrame())

        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)

        final class Sink: @unchecked Sendable { var lines: [ZeekLine] = [] }
        let sink = Sink()
        let renderer = ZeekEventRenderer()
        var bus = FlowEventBus()
        bus.subscribe { event in
            sink.lines.append(contentsOf: renderer.lines(for: event))
        }

        let engine = FlowEngine(
            analyzers: analyzers, configuration: .init(weirdDetection: true))
        _ = try await engine.run(replay(frames), bus: bus)

        let byLog = Dictionary(grouping: sink.lines, by: \.log)
        #expect(byLog["conn"]?.count == 2)  // tcp + udp flows
        #expect(byLog["http"]?.count == 1)
        #expect(byLog["dns"]?.count == 2)  // the paired exchange + the corrupt duplicate
        #expect(byLog["files"]?.count == 1)
        #expect(byLog["weird"]?.count == 1)

        // Every line's column count matches its log's header.
        for (log, lines) in byLog {
            let header = try #require(ZeekEventRenderer.header(for: log))
            let headerColumns = header.split(separator: "\t", omittingEmptySubsequences: false)
            for line in lines {
                let columns = line.line.split(separator: "\t", omittingEmptySubsequences: false)
                #expect(columns.count == headerColumns.count, "log \(log)")
            }
        }

        // The http line carries the same uid as its conn line.
        let httpLine = try #require(byLog["http"]?.first?.line)
        let connLines = byLog["conn"] ?? []
        let httpUID = httpLine.split(separator: "\t")[1]
        #expect(connLines.contains { $0.line.contains(httpUID) })
    }

    @Test("TSV rendering escapes tabs, newlines, and empty strings without corrupting columns")
    func tsvEscapingPreventsInjection() throws {
        var transaction = httpTransaction()
        transaction.buffers[.httpUri] = Array("/evil\tcol\nFORGED".utf8)
        transaction.buffers[.httpUserAgent] = Array("".utf8)
        let record = try #require(HTTPLogRecord(transaction: transaction, time: time))
        let line = record.logLine
        #expect(!line.contains("\n"))
        #expect(line.contains("\\x09"))
        #expect(line.contains("\\x0a"))
        #expect(line.contains("(empty)"))
        let columns = line.split(separator: "\t", omittingEmptySubsequences: false)
        let headers = HTTPLogRecord.logHeader.split(separator: "\t", omittingEmptySubsequences: false)
        #expect(columns.count == headers.count)
    }

    @Test("TLS alert handshake_failure is not placed into ssl.log version column")
    func tlsAlertDoesNotPolluteVersion() throws {
        let transaction = Transaction(
            type: "tls", transport: .tcp,
            client: endpoint("10.0.0.2", 51000),
            server: endpoint("93.184.216.34", 443),
            start: .zero, latency: nil, status: .error,
            query: "example.com", response: "handshake_failure",
            bytesOut: 100, bytesIn: 7, uid: "CtlsErr",
            buffers: [.tlsSni: Array("example.com".utf8)])
        let ssl = try #require(SSLLogRecord(transaction: transaction, time: time))
        #expect(ssl.version == nil)
        #expect(ssl.cipher == nil)
        #expect(ssl.serverName == "example.com")
    }
}
