import Foundation
import Testing

@testable import SwiftFlow

@Suite("HTTP connection analyzer")
struct HTTPConnectionAnalyzerTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)
    )

    private func data(_ string: String) -> Data { Data(string.utf8) }

    /// Feeds per-connection events at increasing timestamps.
    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [Transaction] {
        var analyzer = HTTPConnectionAnalyzer(connection: id)
        var events: [Transaction] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    private func request(
        _ target: String, method: String = "GET", host: String = "example.com"
    ) -> String {
        "\(method) \(target) HTTP/1.1\r\nHost: \(host)\r\n\r\n"
    }

    @Test("A GET and its Content-Length response make one ok transaction")
    func simpleGet() {
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
        let events = run([
            (.data(.clientToServer, data(request("/"))), 0),
            (.data(.serverToClient, data(response)), 0.05),
        ])
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.type == "http")
        #expect(event.status == .ok)
        #expect(event.query == "GET /")
        #expect(event.response == "200 OK")
        #expect(event.latency == .milliseconds(50))
        #expect(event.bytesIn > 0)
        #expect(event.bytesOut > 0)
    }

    @Test("Request buffers are exposed for detection")
    func detectionBuffers() {
        let requestText =
            "GET /admin?x=1 HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, data(requestText)), 0),
            (.data(.serverToClient, data(response)), 0.01),
        ])
        #expect(events.count == 1)
        let buffers = events[0].buffers
        #expect(buffers[.httpMethod] == Array("GET".utf8))
        #expect(buffers[.httpUri] == Array("/admin?x=1".utf8))
        #expect(buffers[.httpHost] == Array("example.com".utf8))
        #expect(buffers[.httpUserAgent] == Array("curl/8.0".utf8))
        #expect(buffers[.httpStatus] == Array("200".utf8))
    }

    @Test("Header block, cookie, and request/response bodies are exposed")
    func extendedBuffers() {
        let requestText =
            "POST /submit HTTP/1.1\r\nHost: example.com\r\n"
            + "Cookie: session=abc123\r\nContent-Length: 11\r\n\r\nname=weevil"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ngranted"
        let events = run([
            (.data(.clientToServer, data(requestText)), 0),
            (.data(.serverToClient, data(response)), 0.01),
        ])
        #expect(events.count == 1)
        let buffers = events[0].buffers

        // .httpHeader is the header lines only (no start line).
        let header = String(decoding: buffers[.httpHeader] ?? [], as: UTF8.self)
        #expect(header.contains("Host: example.com"))
        #expect(header.contains("Cookie: session=abc123"))
        #expect(!header.contains("POST /submit"))

        #expect(buffers[.httpCookie] == Array("session=abc123".utf8))
        #expect(buffers[.httpRequestBody] == Array("name=weevil".utf8))
        #expect(buffers[.httpResponseBody] == Array("granted".utf8))
    }

    @Test("A chunked request body is dechunked into the buffer")
    func chunkedRequestBody() {
        // Two chunks "Wiki" + "pedia" → "Wikipedia".
        let requestText =
            "POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, data(requestText)), 0),
            (.data(.serverToClient, data(response)), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].buffers[.httpRequestBody] == Array("Wikipedia".utf8))
    }

    @Test("A 404 response is classified as an error")
    func errorStatus() {
        let response = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, data(request("/missing"))), 0),
            (.data(.serverToClient, data(response)), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .error)
        #expect(events[0].response == "404 Not Found")
    }

    @Test("A chunked response is reassembled and correlated")
    func chunkedResponse() {
        let response =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, data(request("/"))), 0),
            (.data(.serverToClient, data(response)), 0.02),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].response == "200 OK")
    }

    @Test("Pipelined requests pair with responses in order")
    func pipelining() {
        let responses =
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"
            + "HTTP/1.1 201 Created\r\nContent-Length: 1\r\n\r\nB"
        let events = run([
            (.data(.clientToServer, data(request("/first"))), 0),
            (.data(.clientToServer, data(request("/second"))), 0.01),
            (.data(.serverToClient, data(responses)), 0.05),
        ])
        #expect(events.count == 2)
        #expect(events[0].query == "GET /first")
        #expect(events[0].response == "200 OK")
        #expect(events[1].query == "GET /second")
        #expect(events[1].response == "201 Created")
    }

    @Test("A HEAD response with Content-Length carries no body")
    func headResponseIsBodiless() {
        let head = request("/page", method: "HEAD")
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
        let events = run([
            (.data(.clientToServer, data(head)), 0),
            (.data(.serverToClient, data(response)), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query == "HEAD /page")
    }

    @Test("A response with no matching request is unmatched")
    func unmatchedResponse() {
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
        let events = run([
            (.data(.serverToClient, data(response)), 0.01)
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .unmatched)
        #expect(events[0].query == nil)
    }

    @Test("A request with no response is unanswered at close")
    func unansweredRequest() {
        let events = run([
            (.data(.clientToServer, data(request("/pending"))), 0),
            (.closed(.captureEnded), 1),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .unanswered)
        #expect(events[0].query == "GET /pending")
        #expect(events[0].latency == nil)
    }

    @Test("An until-close response completes when the connection closes")
    func untilCloseResponse() {
        let response = "HTTP/1.1 200 OK\r\n\r\nstreaming body with no length"
        let events = run([
            (.data(.clientToServer, data(request("/stream"))), 0),
            (.data(.serverToClient, data(response)), 0.02),
            (.closed(.finished), 0.1),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query == "GET /stream")
    }

    @Test("A request split across several data events still parses")
    func splitDelivery() {
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
        let events = run([
            (.data(.clientToServer, data("GET /sp")), 0),
            (.data(.clientToServer, data("lit HTTP/1.1\r\nHost: ")), 0),
            (.data(.clientToServer, data("example.com\r\n\r\n")), 0),
            (.data(.serverToClient, data(response)), 0.03),
        ])
        #expect(events.count == 1)
        #expect(events[0].query == "GET /split")
        #expect(events[0].status == .ok)
    }

    @Test("A gap resets the affected direction without emitting garbage")
    func gapResetsParser() {
        let events = run([
            (.data(.clientToServer, data("GET /partial HTT")), 0),
            (.gap(.clientToServer, 500), 0.01),
            (.closed(.captureEnded), 1),
        ])
        #expect(events.isEmpty)
    }

    @Test("100 Continue does not pop the pending request before the final 200 OK")
    func interim100Continue() {
        let post = "POST /upload HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 4\r\n\r\ndata"
        let interim = "HTTP/1.1 100 Continue\r\n\r\n"
        let final = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        let events = run([
            (.data(.clientToServer, data(post)), 0),
            (.data(.serverToClient, data(interim)), 0.01),
            (.data(.serverToClient, data(final)), 0.05),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query == "POST /upload")
        #expect(events[0].response == "200 OK")
        #expect(events[0].bufferText(.httpResponseBody) == "ok")
    }

    @Test("Unmatched HTTP responses still populate status and response body buffers")
    func unmatchedResponseCarriesBuffers() {
        let response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 6\r\n\r\ndenied"
        let events = run([
            (.data(.serverToClient, data(response)), 0.01)
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .unmatched)
        #expect(events[0].bufferText(.httpStatus) == "403")
        #expect(events[0].bufferText(.httpResponseBody) == "denied")
    }

    @Test("Malformed or negative chunk sizes reset cleanly instead of completing prematurely")
    func malformedChunkSizesReset() {
        let negativeChunk =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nhello\r\n0\r\n\r\n"
        let invalidHex =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\nhello\r\n0\r\n\r\n"
        let events1 = run([
            (.data(.clientToServer, data(request("/a"))), 0),
            (.data(.serverToClient, data(negativeChunk)), 0.01),
        ])
        #expect(events1.isEmpty)
        let events2 = run([
            (.data(.clientToServer, data(request("/b"))), 0),
            (.data(.serverToClient, data(invalidHex)), 0.01),
        ])
        #expect(events2.isEmpty)
    }
}

/// End-to-end: pcap frames → defrag → DecodedSession → reassembler →
/// registry — the full F1–F5 pipeline on one pass.
@Suite("HTTP over the full pipeline")
struct HTTPPipelineTests {
    @Test("A full HTTP exchange over wire frames becomes one ok transaction")
    func endToEndHTTP() async throws {
        let requestText = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
        let responseText = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"
        let requestBytes = Array(requestText.utf8)
        let responseBytes = Array(responseText.utf8)

        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, flags: .init(ack: true, psh: true),
                payload: requestBytes),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001, flags: .init(ack: true, psh: true),
                payload: responseBytes),
            PcapFixture.tcpFrame(
                fromClient: true, seq: UInt32(1001 + requestBytes.count),
                flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: UInt32(5001 + responseBytes.count),
                flags: .init(ack: true, fin: true)),
        ]

        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)

        var session = DecodedSession()
        var reassembler = SwiftFlow.TCPReassembler()
        var events: [Transaction] = []
        var origin: Date?

        for try await captured in replay(frames).defragmented() {
            session.decode(captured)
            guard let segment = session.tcpSegment, let timestamp = session.timestamp
            else { continue }
            origin = origin ?? timestamp
            let offset = Duration.seconds(timestamp.timeIntervalSince(origin!))
            for streamEvent in reassembler.observe(segment, at: timestamp) {
                events += analyzers.observe(streamEvent, at: offset)
            }
        }

        #expect(events.count == 1)
        let event = events[0]
        #expect(event.type == "http")
        #expect(event.status == .ok)
        #expect(event.query == "GET /index.html")
        #expect(event.response == "200 OK")
        #expect(event.client == FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152))
        #expect(event.server == FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80))
    }
}
