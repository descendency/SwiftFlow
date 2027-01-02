import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// SOCKS, and the connections inside SOCKS and HTTP `CONNECT`.
@Suite("Proxies")
struct SOCKSAnalyzerTests {
    private typealias Step = (side: StreamDirection, bytes: [UInt8])
    private func up(_ bytes: [UInt8]) -> Step { (.clientToServer, bytes) }
    private func down(_ bytes: [UInt8]) -> Step { (.serverToClient, bytes) }
    private func up(_ text: String) -> Step { up(Array(text.utf8)) }
    private func down(_ text: String) -> Step { down(Array(text.utf8)) }

    private static func registry() -> AnalyzerRegistry {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)
        registry.register(SMTPConnectionAnalyzer.self)
        registry.register(SSHConnectionAnalyzer.self)
        registry.register(ModbusConnectionAnalyzer.self)
        registry.register(SOCKSConnectionAnalyzer.self)
        return registry
    }

    /// Plays the steps whole and in small pieces, which must not matter.
    private func play(_ steps: [Step], port: UInt16 = 1080, closes: Bool = true) -> [Transaction] {
        func once(_ size: Int) -> [Transaction] {
            var registry = Self.registry()
            let id = TCPConnectionID(
                client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
                server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: port))
            var out = registry.observe(.opened(id), at: .zero)
            for (index, step) in steps.enumerated() {
                for start in stride(from: 0, to: step.bytes.count, by: size) {
                    let piece = Data(step.bytes[start..<min(start + size, step.bytes.count)])
                    out += registry.observe(.data(id, step.side, piece), at: .seconds(index))
                }
            }
            if closes { out += registry.observe(.closed(id, .finished), at: .seconds(steps.count)) }
            return out
        }
        let whole = once(.max)
        for size in [1, 2, 7, 50] { #expect(summary(once(size)) == summary(whole), "pieces of \(size)") }
        return whole
    }
    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.type): \($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" }
    }

    private func name(_ text: String, _ port: UInt8 = 80) -> [UInt8] { joined([3, UInt8(text.utf8.count)], Array(text.utf8), [0, port]) }
    private let here: [UInt8] = [1, 192, 0, 2, 1, 4, 56]
    private let get = "GET /a HTTP/1.1\r\nHost: www.example.test\r\n\r\n"
    private let page = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    @Test("SOCKS 5 with a login, and HTTP inside")
    func version5() throws {
        let login = joined([1, 3], Array("bob".utf8), [6], Array("secret".utf8))
        let all = play([
            up([5, 2, 0, 2]), down([5, 2]), up(login), down([1, 0]), up([5, 1, 0] + name("www.example.test")), down([5, 0, 0] + here),
            up(get), down(page),
        ])
        #expect(summary(all) == ["socks: SOCKS5 CONNECT www.example.test:80 = succeeded ok", "http: GET /a = 200 OK ok"])
        let proxy = try #require(all.first)
        #expect(proxy.bufferText(.socksUser) == "bob" && proxy.bufferText(.socksMethod) == "password")
        #expect(proxy.bufferText(.socksHost) == "www.example.test" && proxy.bufferText(.socksPort) == "80")
        #expect(proxy.bufferText(.socksBoundHost) == "192.0.2.1" && proxy.bufferText(.socksBoundPort) == "1080")
        #expect(proxy.details["offer"] == ["none", "password"] && proxy.details["login"] == ["accepted"])
        #expect(proxy.fact("request.name") == "www.example.test" && proxy.fact("request.host") == nil && proxy.fact("replyCode") == "0")
        #expect(proxy.latency == .seconds(5) && proxy.bytesOut == 39 && proxy.bytesIn == 14)
        #expect(!"\(all)".contains("secret") && !"\(all)".contains("\(Array("secret".utf8))"))
        #expect(all.last?.server.port == 1080)
    }

    @Test("SOCKS 4 and 4a")
    func version4() throws {
        let plain = joined([4, 1, 0, 25, 192, 0, 2, 7], Array("ann".utf8), [0])
        let mail = [down("220 mail ESMTP\r\n"), up("EHLO me\r\n"), down("250 ok\r\n")]
        let all = play([up(plain), down([0, 0x5A, 0, 0, 0, 0, 0, 0])] + mail)
        #expect(all.first?.query == "SOCKS4 CONNECT 192.0.2.7:25" && all.first?.bufferText(.socksUser) == "ann")
        // Zeek has the user of version 5 only.
        #expect(all.first?.fact("user") == nil)
        #expect(all.count > 1 && all.dropFirst().allSatisfy { $0.type == "smtp" })

        let named = joined([4, 1, 0, 80, 0, 0, 0, 9, 0], Array("www.example.test".utf8), [0])
        let refused = play([up(named), down([0, 0x5B, 0, 0, 0, 0, 0, 0]), up(get)], port: 9999)
        #expect(summary(refused) == ["socks: SOCKS4 CONNECT www.example.test:80 = rejected or failed error"])
        #expect(refused.first?.fact("request.host") == "0.0.0.9" && refused.first?.fact("request.name") == "www.example.test")
    }

    @Test("Proxies that refuse, and handshakes that end early")
    func refusals() {
        let login: [UInt8] = [1, 1, 65, 1, 66]
        func run(_ steps: [Step]) -> [String] { summary(play(steps)) }
        #expect(run([up([5, 1, 0]), down([5, 0xFF])]) == ["socks: SOCKS5 = no acceptable method error"])
        #expect(run([up([5, 1, 2]), down([5, 2]), up(login), down([1, 1])]) == ["socks: SOCKS5 = login refused error"])
        #expect(
            run([up([5, 1, 0]), down([5, 0]), up([5, 1, 0] + name("a.test")), down([5, 5, 0] + here)])
                == ["socks: SOCKS5 CONNECT a.test:80 = connection refused error"])
        #expect(
            run([up([5, 1, 0]), down([5, 0]), up([5, 1, 0] + name("a.test"))]) == ["socks: SOCKS5 CONNECT a.test:80 = - unanswered"])
        #expect(run([up([5, 1, 1]), down([5, 1]), up([1, 1, 0, 2, 7, 7]), down([1, 0xFF])]) == ["socks: SOCKS5 = login refused error"])
        #expect(
            run([up([5, 1, 1]), down([5, 1]), up([1, 1, 0, 2, 7, 7]), down([1, 1, 0, 1, 7]), up([1, 3, 0, 1, 9])])
                == ["socks: SOCKS5 = hidden ok"])
        // Not SOCKS at all.
        #expect(run([down("220 hello\r\n"), up("QUIT\r\n")]).isEmpty && run([up([5, 0, 11, 3, 16, 0, 0, 0])]).isEmpty)
    }

    @Test("BIND has two answers, and UDP ASSOCIATE no connection inside")
    func otherCommands() {
        let peer: [UInt8] = [1, 198, 51, 100, 9, 0, 20]
        let start = [up([5, 1, 0]), down([5, 0]), up([5, 2, 0, 1, 198, 51, 100, 9, 0, 0])]
        let bind = play(start + [down([5, 0, 0] + here), down([5, 0, 0] + peer), down("220 x ESMTP\r\n"), up("EHLO a\r\n"), down("250 b\r\n")])
        #expect(bind.first?.query == "SOCKS5 BIND 198.51.100.9:0" && bind.first?.details["peer"] == ["198.51.100.9:20"])
        #expect(bind.first?.bufferText(.socksBoundHost) == "192.0.2.1" && bind.count > 1)
        #expect(summary(play(start + [down([5, 0, 0] + here)])) == ["socks: SOCKS5 BIND 198.51.100.9:0 = succeeded ok"])
        #expect(summary(play(start + [down([5, 0, 0] + here), down([5, 6, 0] + here)])) == ["socks: SOCKS5 BIND 198.51.100.9:0 = TTL expired error"])
        #expect(
            summary(play([up([5, 1, 0]), down([5, 0]), up([5, 3, 0, 1, 0, 0, 0, 0, 0, 0]), down([5, 0, 0] + here)]))
                == ["socks: SOCKS5 UDP ASSOCIATE 0.0.0.0:0 = succeeded ok"])
    }

    @Test("A client that does not wait, and proxies inside each other up to a limit")
    func nested() {
        let hop: [Step] = [up([5, 1, 0]), down([5, 0]), up([5, 1, 0] + name("b.test", 99)), down([5, 0, 0] + here)]
        let proxies = "socks: SOCKS5 CONNECT b.test:99 = succeeded ok"
        let inside = "http: GET /a = 200 OK ok"
        let (two, request): ([Step], [Step]) = (hop + hop, [up(get), down(page)])
        #expect(summary(play(two + request)) == [proxies, proxies, inside])
        #expect(summary(play(two + hop + request)) == [proxies, proxies, proxies, inside])
        #expect(summary(play(two + two + request)) == [proxies, proxies, proxies, proxies])
        let eager = joined([5, 1, 0], [5, 1, 0] + name("b.test", 99), Array(get.utf8))
        #expect(summary(play([up(eager), down(joined([5, 0], [5, 0, 0] + here, Array(page.utf8)))])) == [proxies, inside])
    }

    @Test("The connection inside HTTP CONNECT")
    func connect() {
        let open = [up("CONNECT mail.example.test:2525 HTTP/1.1\r\nHost: mail.example.test:2525\r\n\r\n")]
        let accepted = "http: CONNECT mail.example.test:2525 = 200 Connection established ok"
        let mail = play(
            open + [down("HTTP/1.1 200 Connection established\r\n\r\n220 mail ESMTP\r\n"), up("EHLO me\r\n"), down("250 ok\r\n")], port: 8080)
        #expect(summary(mail).first == accepted && mail.count > 1 && mail.dropFirst().allSatisfy { $0.type == "smtp" })
        // The port of the target counts where the content does not tell.
        let modbus = play(
            [
                up("CONNECT [2001:db8::1]:502 HTTP/1.1\r\n\r\n"), down("HTTP/1.0 200 OK\r\n\r\n"),
                up([0, 1, 0, 0, 0, 6, 1, 3, 0, 0, 0, 1]), down([0, 1, 0, 0, 0, 5, 1, 3, 2, 0, 7]),
            ], port: 8080)
        #expect(modbus.map(\.type) == ["http", "modbus"])
        let refused = play(open + [down("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"), up(get), down(page)], port: 8080)
        #expect(refused.map(\.type) == ["http", "http"] && refused.last?.query == "GET /a")
        // The client does not wait for the answer.
        let web = [up("CONNECT a.test:80 HTTP/1.1\r\n\r\n"), up(get)]
        let early = play(web + [down("HTTP/1.1 200 OK\r\n\r\n"), down(page)], port: 8080)
        #expect(early.map(\.query) == ["CONNECT a.test:80", "GET /a"] && early.last?.status == .ok)
        let late = play(web + [down("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 2\r\n\r\nno"), down(page)], port: 8080)
        #expect(late.map(\.query) == ["CONNECT a.test:80", "GET /a"] && late.last?.status == .ok)
        // HTTP once more inside, and then a proxy of the other kind.
        let hop: [Step] = [up([5, 1, 0]), down([5, 0]), up([5, 1, 0] + name("b.test", 99)), down([5, 0, 0] + here)]
        let both = play(open + [down("HTTP/1.1 200 Connection established\r\n\r\n")] + hop + [up(get), down(page)], port: 8080)
        #expect(both.map(\.type) == ["http", "socks", "http"])
    }
}
