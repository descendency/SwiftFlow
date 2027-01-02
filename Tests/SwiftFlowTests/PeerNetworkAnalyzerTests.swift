import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

@Suite("Ident, Finger, BitTorrent and Gnutella")
struct PeerNetworkAnalyzerTests {
    @Test("Who has a connection")
    func ident() {
        let all = play(
            { IdentConnectionAnalyzer(connection: connection(port: 113)) },
            [
                client("6191, 23\r\n"), server("6191, 23 : USERID : UNIX : alice\r\n"), client("6192,25\r\n"),
                server("6192 , 25 : ERROR : HIDDEN-USER\r\n"), client("6193, 25\r\n"),
            ])
        #expect(lines(all) == ["USER 6191, 23 = UNIX alice ok", "USER 6192, 25 = HIDDEN-USER error", "USER 6193, 25 = - unanswered"])
        #expect(field(all[0], .identUser) == "alice")
        #expect(field(all[0], .identSystem) == "UNIX")
    }

    @Test("What Finger is asked for")
    func finger() {
        func finger(_ steps: StreamStep...) -> [Transaction] { play({ FingerConnectionAnalyzer(connection: connection(port: 79)) }, steps) }
        let all = finger(client("/W alice@inner@outer\r\n"), server("Login: alice\r\nName: Alice\r\n"), server("No Plan."))
        #expect(lines(all) == ["FINGER /W alice@inner@outer = 3 lines ok"])
        #expect(field(all[0], .fingerUser) == "alice")
        #expect(field(all[0], .fingerHost) == "inner@outer")
        #expect(all[0].details["option"] == ["verbose"])
        #expect(lines(finger(client("\r\n"), server("Login\n"))) == ["FINGER = 1 lines ok"])
        #expect(lines(finger(client("bob\n"), server("finger: bob: no such user.\n"))) == ["FINGER bob = no such user error"])
        #expect(lines(finger(client("bob\n"))) == ["FINGER bob = - unanswered"])
        #expect(finger().isEmpty)
    }

    // MARK: BitTorrent

    private let hash = (1...20).map { UInt8($0) }
    private let hashText = "0102030405060708090a0b0c0d0e0f1011121314"
    private func hello(_ id: String, _ hash: [UInt8]? = nil) -> [UInt8] {
        joined([19], Array("BitTorrent protocol".utf8), [0, 0, 0, 0, 0, 16, 0, 1], (hash ?? self.hash), Array(id.utf8))
    }
    private func message(_ type: UInt8, _ content: [UInt8] = []) -> [UInt8] {
        let count = content.count + 1
        return [0, UInt8(count >> 16), UInt8(count >> 8 & 0xFF), UInt8(count & 0xFF), type] + content
    }

    @Test("Peers say hello, and the flow has the rest")
    func peers() {
        #expect(BitTorrentConnectionAnalyzer.matchesContent(Data(hello("-TR4050-abcdefghijkl"))))
        let extended = message(20, [0] + Array("d1:md6:ut_pexi1ee1:v16:qBittorrent/4.6.e".utf8))
        let steps: [StreamStep] = [
            (.clientToServer, hello("-TR4050-abcdefghijkl")), (.serverToClient, hello("-qB4650-abcdefghijkl") + extended + message(5, [0xFF])),
            (.clientToServer, message(2) + [0, 0, 0, 0] + message(6, [UInt8](repeating: 0, count: 12))),
            (.serverToClient, message(1) + message(7, [UInt8](repeating: 0, count: 8 + 16_384)) + message(0)),
        ]
        let all = play({ BitTorrentConnectionAnalyzer(connection: connection(port: 6881)) }, steps)
        #expect(lines(all) == ["HANDSHAKE \(hashText) = qBittorrent 4650 ok"])
        #expect(field(all[0], .bitTorrentClient) == "Transmission 4050")
        #expect(field(all[0], .bitTorrentHash) == hashText)
        #expect(all[0].details["clientExtension"] == ["extension-protocol", "dht"])
        var analyzer = BitTorrentConnectionAnalyzer(connection: connection(port: 6881))
        for step in steps { _ = analyzer.handle(.data(step.side, Data(step.bytes)), at: .zero) }
        let details = analyzer.connectionDetails
        #expect(
            details["bittorrent.message"] == ["extended", "bitfield", "interested", "keep-alive", "request", "unchoke", "piece", "choke"])
        #expect(details["bittorrent.client"] == ["qBittorrent/4.6."])
        #expect(details["bittorrent.extension"] == ["ut_pex"])
        #expect(details["bittorrent.receivedBytes"] == ["16384"])
    }

    @Test("Peers without an answer, or about another torrent")
    func refusals() {
        func peers(_ steps: StreamStep...) -> [String] { lines(play({ BitTorrentConnectionAnalyzer(connection: connection(port: 6881)) }, steps)) }
        #expect(peers((.clientToServer, hello("-TR4050-abcdefghijkl"))) == ["HANDSHAKE \(hashText) = - unanswered"])
        let other = [UInt8](repeating: 9, count: 20)
        #expect(
            peers((.clientToServer, hello("-TR4050-abcdefghijkl")), (.serverToClient, hello("M7-9-2--abcdefghijkl", other)))
                == ["HANDSHAKE \(hashText) = other torrent \(String(repeating: "09", count: 20)) error"])
        #expect(peers((.clientToServer, [UInt8](repeating: 65, count: 100))).isEmpty)
    }

    @Test("A tracker is asked over HTTP")
    func tracker() {
        let escaped = hash.map { "%" + ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
        func http(_ target: String, _ type: String, _ body: String, length: Bool = true) -> [Transaction] {
            play(
                { HTTPConnectionAnalyzer(connection: connection(port: 6969)) },
                [
                    client("GET \(target) HTTP/1.1\r\nHost: tracker.test\r\n\r\n"),
                    server("HTTP/1.1 200 OK\r\nContent-Type: \(type)\r\n\(length ? "Content-Length: \(body.utf8.count)\r\n" : "")\r\n\(body)"),
                ])
        }
        let announce = "/SECRETKEY/announce?info_hash=\(escaped)&peer_id=-TR4050-abcdefghijkl&port=51413&uploaded=0&downloaded=0&left=7&event=started"
        for length in [true, false] {
            let all = http(announce, "text/plain", "d8:completei5e10:incompletei2e8:intervali1800e5:peers6:abcdefe", length: length)
            #expect(all.map(\.type) == ["http", "bittorrent-tracker"])
            #expect(all.last?.query == "ANNOUNCE \(hashText)")
            #expect(all.last?.response == "1 peers")
            #expect(all.last?.details["event"] == ["started"])
            #expect(all.last?.details["complete"] == ["5"])
            #expect(!"\(all.last!)".contains("SECRETKEY"))
        }
        let refused = http(announce, "text/plain", "d14:failure reason9:not knowne").last
        #expect(refused?.response == "failure: not known" && refused?.status == .error)
        #expect(http("/scrape?info_hash=\(escaped)", "text/plain", "d5:filesd1:a0:ee").last?.response == "1 torrents")
        #expect(http(announce, "text/html", "<html></html>").count == 1)
        #expect(http("/index.html?a=b", "text/html", "de").count == 1)
        let silent = play({ HTTPConnectionAnalyzer(connection: connection(port: 80)) }, [client("GET \(announce) HTTP/1.1\r\n\r\n")])
        #expect(silent.map(\.type) == ["http", "bittorrent-tracker"])
        #expect(silent.allSatisfy { $0.status == .unanswered })
    }

    @Test("The hash table on any port")
    func hashTable() async throws {
        let find = Array("d1:ad2:id20:abcdefghij01234567899:info_hash20:mnopqrstuvwxyz123456e1:q9:get_peers1:t2:aa1:y1:qe".utf8)
        let found = Array("d1:rd2:id20:0123456789abcdefghij5:token8:aoeusnth6:valuesl6:axje.u6:idhtnmee1:t2:aa1:y1:re".utf8)
        let ping = Array("d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:ab1:y1:qe".utf8)
        let error = Array("d1:eli201e5:Errore1:t2:ab1:y1:ee".utf8)
        let (transactions, services) = try await datagramRun([
            (2, 6881, 9, 40_000, find), (9, 40_000, 2, 6881, found), (2, 6881, 9, 40_000, ping), (9, 40_000, 2, 6881, error),
            (2, 6881, 8, 40_000, ping), (2, 50_000, 8, 50_001, Array("d1:ad2:id is not all of it e".utf8)),
        ])
        #expect(
            lines(transactions) == [
                "DHT get_peers 6d6e6f707172737475767778797a313233343536 = 2 peers ok", "DHT ping = 201 Error error", "DHT ping = - unanswered",
            ])
        #expect(Set(services) == ["bittorrent", nil])
    }

    // MARK: Gnutella

    private func descriptor(_ type: UInt8, _ id: UInt8, _ payload: [UInt8]) -> [UInt8] {
        [UInt8](repeating: id, count: 16) + [type, 4, 1, UInt8(payload.count), 0, 0, 0] + payload
    }

    @Test("Programs connect, and searches pass")
    func gnutella() {
        #expect(GnutellaConnectionAnalyzer.claims(Data("GNUTELLA CONNECT/0.6\r\n".utf8)))
        let hit: [UInt8] = [1, 0xCA, 0x18, 10, 0, 0, 7, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 1, 0] + Array("song.ogg\0\0".utf8) + [UInt8](repeating: 3, count: 16)
        let steps: [StreamStep] = [
            client("GNUTELLA CONNECT/0.6\r\nUser-Agent: LimeWire/4.9\r\nX-Ultrapeer: False\r\n\r\n"),
            server("GNUTELLA/0.6 200 OK\r\nUser-Agent: gtk-gnutella/1.1\r\n\r\n"), client("GNUTELLA/0.6 200 OK\r\n\r\n"),
            (.clientToServer, descriptor(0, 1, []) + descriptor(0x80, 2, [0, 0] + Array("free music\0".utf8))),
            (.serverToClient, descriptor(0x81, 2, hit)), (.serverToClient, descriptor(0x81, 2, hit)),
            (.serverToClient, descriptor(0x80, 5, [0, 0] + Array("other\0".utf8)) + descriptor(2, 6, [200, 0] + Array("Closing\0".utf8))),
        ]
        let all = play({ GnutellaConnectionAnalyzer(connection: connection(port: 6346)) }, steps)
        #expect(lines(all) == ["CONNECT 0.6 = 200 OK ok", "QUERY free music = 1 files ok", "QUERY other = - unanswered"])
        #expect(all[1].details["file"] == ["song.ogg"])
        #expect(all[1].details["host"] == ["10.0.0.7:6346"])
        #expect(all[2].client.port == 6346)
        #expect(field(all[0], .gnutellaAgent) == "LimeWire/4.9")
        var analyzer = GnutellaConnectionAnalyzer(connection: connection(port: 6346))
        for step in steps { _ = analyzer.handle(.data(step.side, Data(step.bytes)), at: .zero) }
        #expect(analyzer.connectionDetails["gnutella.message"] == ["ping", "query", "query-hit", "bye"])
        #expect(analyzer.connectionDetails["gnutella.bye"] == ["200 Closing"])
    }

    @Test("The old version, a refusal, and compression")
    func gnutellaOthers() {
        func gnutella(_ steps: StreamStep...) -> [String] { lines(play({ GnutellaConnectionAnalyzer(connection: connection(port: 6346)) }, steps)) }
        let old = gnutella(
            client("GNUTELLA CONNECT/0.4\n\n"), server("GNUTELLA OK\n\n"), (.clientToServer, descriptor(0x80, 2, [0, 0] + Array("old\0".utf8))))
        #expect(old == ["CONNECT 0.4 = OK ok", "QUERY old = - unanswered"])
        #expect(gnutella(client("GNUTELLA CONNECT/0.6\r\n\r\n"), server("GNUTELLA/0.6 503 Busy\r\n\r\n")) == ["CONNECT 0.6 = 503 Busy error"])
        let packed = gnutella(
            client("GNUTELLA CONNECT/0.6\r\n\r\n"), server("GNUTELLA/0.6 200 OK\r\nContent-Encoding: deflate\r\n\r\n"),
            (.serverToClient, [0x78, 0x9C] + [UInt8](repeating: 1, count: 60)))
        #expect(packed == ["CONNECT 0.6 = 200 OK ok"])
    }

    @Test("Random bytes")
    func random() {
        var state: UInt64 = 5
        func next() -> UInt8 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(truncatingIfNeeded: state >> 40)
        }
        let starts: [(any ProtocolAnalyzer.Type, [UInt8])] = [
            (BitTorrentConnectionAnalyzer.self, hello("-TR4050-abcdefghijkl") + message(20, [0, 0x64])),
            (GnutellaConnectionAnalyzer.self, Array("GNUTELLA CONNECT/0.4\n\n".utf8) + descriptor(0x81, 1, [1])),
            (NCPConnectionAnalyzer.self, Array("DmdT".utf8) + [0, 0, 0, 40, 0, 0, 0, 1, 0, 0, 0, 0, 0x22, 0x22, 1, 1, 1, 1, 23]),
            (NetBIOSSessionAnalyzer.self, [0x81, 0, 0, 68, 32]), (IdentConnectionAnalyzer.self, Array("1,2\r\n".utf8)),
            (FingerConnectionAnalyzer.self, Array("a@b\r\n".utf8)),
        ]
        for round in 0..<1200 {
            let (type, start) = starts[round % starts.count]
            var analyzer = type.init(connection: connection(port: 1))
            for side in [StreamDirection.clientToServer, .serverToClient, .clientToServer] {
                var bytes = start + (0..<Int(next())).map { _ in next() }
                if round % 5 > 0 { bytes[Int(next()) % bytes.count] = next() }
                _ = analyzer.handle(.data(side, Data(bytes)), at: .zero)
                _ = analyzer.handle(.gap(side, Int(next())), at: .zero)
            }
            _ = analyzer.handle(.closed(.finished), at: .zero)
            _ = analyzer.connectionDetails
        }
    }
}
