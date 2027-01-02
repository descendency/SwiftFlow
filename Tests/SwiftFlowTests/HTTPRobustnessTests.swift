import Foundation
import Testing

@testable import SwiftFlow

/// HTTP/1 pairing when bytes are missing, early, or oddly framed: each response
/// must still land on the request it answers.
@Suite("HTTP robustness")
struct HTTPRobustnessTests {
    private enum Step {
        case client(String), server(String), serverGap(Int), clientGap(Int), close
    }

    private func play(_ steps: [Step]) -> [Transaction] {
        var analyzer = HTTPConnectionAnalyzer(
            connection: TCPConnectionID(
                client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000),
                server: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 80)))
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            let event: ConnectionStreamEvent =
                switch step {
                case .client(let text): .data(.clientToServer, Data(text.utf8))
                case .server(let text): .data(.serverToClient, Data(text.utf8))
                case .serverGap(let count): .gap(.serverToClient, count)
                case .clientGap(let count): .gap(.clientToServer, count)
                case .close: .closed(.finished)
                }
            out += analyzer.handle(event, at: .seconds(index))
        }
        return out
    }

    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.query ?? "-") = \($0.response ?? "-")" }
    }

    private func get(_ path: String) -> String { "GET \(path) HTTP/1.1\r\nHost: a\r\n\r\n" }
    private func ok(_ body: String) -> String {
        "HTTP/1.1 200 \(body)\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
    }

    @Test("A gap inside a body keeps the connection aligned")
    func gapInBody() {
        let head = "HTTP/1.1 200 a\r\nContent-Length: 100\r\n\r\n"
        let events = play([
            .client(get("/a")), .server(head + String(repeating: "x", count: 40)),
            .serverGap(15), .server(String(repeating: "y", count: 45)),
            .client(get("/b")), .server(ok("b")), .client(get("/c")), .server(ok("c")), .close,
        ])
        #expect(summary(events) == ["GET /a = 200 a", "GET /b = 200 b", "GET /c = 200 c"])
        // Part is missing, so no hash.
        #expect(events[0].files.map(\.sha256) == [""] && events[0].files[0].md5.isEmpty)
        #expect(events[0].files[0].totalBytes == 100 && events[0].files[0].missingBytes == 15)
        #expect(events[0].bufferText(.httpResponseBody) == String(repeating: "x", count: 40))
        #expect(events[1].files.count == 1)
    }

    @Test("A gap across message boundaries does not shift later pairs")
    func gapAcrossMessages() {
        // The whole first response is missing.
        #expect(
            summary(
                play([
                    .client(get("/a")), .serverGap(500), .client(get("/b")), .server(ok("b")), .close,
                ])) == ["GET /a = -", "GET /b = 200 b"])
        // The gap runs from one body into the middle of the next.
        let long = "HTTP/1.1 200 a\r\nContent-Length: 100\r\n\r\nxxx"
        #expect(
            summary(
                play([
                    .client(get("/a")), .server(long), .serverGap(5000), .server("tail of b"),
                    .client(get("/c")), .server(ok("c")), .close,
                ])) == ["GET /a = 200 a", "GET /c = 200 c"])
        // The client's side.
        let post = "POST /p HTTP/1.1\r\nContent-Length: 10\r\n\r\n123"
        #expect(
            summary(
                play([
                    .client(post), .clientGap(200), .server(ok("p")),
                    .client(get("/b")), .server(ok("b")), .close,
                ])) == ["POST /p = 200 p", "GET /b = 200 b"])
    }

    @Test("A response sent before the request is complete answers that request")
    func earlyResponse() {
        let post = "POST /up HTTP/1.1\r\nContent-Length: 10\r\n\r\n12345"
        #expect(
            summary(
                play([
                    .client(post), .server("HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n"),
                    .client("67890"), .client(get("/b")), .server(ok("b")), .close,
                ])) == ["POST /up = 413 Too Large", "GET /b = 200 b"])
        // Told not to send the body at all.
        let expect = "PUT /up HTTP/1.1\r\nContent-Length: 1000\r\nExpect: 100-continue\r\n\r\n"
        #expect(
            summary(
                play([
                    .client(expect), .server("HTTP/1.1 417 No\r\nContent-Length: 0\r\n\r\n"),
                    .client(get("/b")), .server(ok("b")), .close,
                ])) == ["PUT /up = 417 No", "GET /b = 200 b"])
    }

    @Test("Messages cut off by the end of the connection are still reported")
    func cutOffByClose() {
        let events = play([
            .client(get("/big")), .server("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nxxxxx"),
            .client("POST /up HTTP/1.1\r\nContent-Length: 10\r\n\r\n123"), .close,
        ])
        #expect(summary(events) == ["GET /big = 200 OK", "POST /up = -"])
        #expect(events[0].bytesIn > 5)
        #expect(events[0].files.map(\.sha256) == [""])
        #expect(events[0].files[0].totalBytes == 1000 && events[0].files[0].missingBytes == 995)
        #expect(events[1].files.map(\.missingBytes) == [7])
        #expect(events[1].status == .unanswered)
    }

    @Test("Heads may end in bare line feeds and follow empty lines")
    func lenientFraming() {
        let events = play([
            .client("GET /evil HTTP/1.1\nHost: x\n\n"), .server(ok("e")),
            .client("\r\n" + get("/b")), .server(ok("b")), .close,
        ])
        #expect(summary(events) == ["GET /evil = 200 e", "GET /b = 200 b"])
        #expect(events[0].bufferText(.httpAnomalies)?.contains("bare_lf") == true)
        // Split at every byte.
        for ending in ["\n\n", "\r\n\r\n", "\r\n\n", "\n\r\n"] {
            let request = "GET /s HTTP/1.1\nHost: x" + ending
            let split = request.map { Step.client(String($0)) }
            #expect(summary(play(split + [.server(ok("s")), .close])) == ["GET /s = 200 s"])
        }
    }
}
