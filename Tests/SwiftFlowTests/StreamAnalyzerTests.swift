import Foundation
import Testing

@testable import SwiftFlow

/// Correlation and framing behavior of the per-connection TCP analyzers on
/// realistic dialogues.
@Suite("Stream analyzers")
struct StreamAnalyzerTests {
    private static let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 25))

    /// Plays a dialogue, `>` client and `<` server, one delivery per step and
    /// one second apart, without closing the connection.
    private func play<A: ProtocolAnalyzer>(
        _ type: A.Type, _ steps: [(StreamDirection, Data)]
    ) -> [Transaction] {
        var analyzer = A(connection: Self.id)
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            out += analyzer.handle(.data(step.0, step.1), at: .seconds(index))
        }
        return out
    }

    private func play<A: ProtocolAnalyzer>(_ type: A.Type, _ lines: [String]) -> [Transaction] {
        play(
            type,
            lines.map { line in
                (
                    line.hasPrefix(">") ? .clientToServer : .serverToClient,
                    Data((line.dropFirst(2) + "\r\n").utf8)
                )
            })
    }

    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.query ?? "-") = \($0.response ?? "-")" }
    }

    // MARK: Mail

    @Test("SMTP keeps working after AUTH LOGIN and never logs the credentials")
    func smtpAuthLogin() {
        let transactions = play(
            SMTPConnectionAnalyzer.self,
            [
                "< 220 mx", "> EHLO me", "< 250 ok",
                "> AUTH LOGIN", "< 334 VXNlcm5hbWU6", "> dXNlcg==", "< 334 UGFzc3dvcmQ6",
                // All letters: would pass for a command.
                "> c2VjcmV", "< 235 welcome",
                "> MAIL FROM:<a@b>", "< 250 sender ok",
            ])
        #expect(
            summary(transactions) == [
                "EHLO me = 250 ok", "AUTH LOGIN = 235 welcome",
                "MAIL FROM:<a@b> = 250 sender ok",
            ])
        let plain = play(
            SMTPConnectionAnalyzer.self,
            ["< 220 mx", "> AUTH PLAIN AHVzZXIAcGFzcw==", "< 535 no"])
        #expect(summary(plain) == ["AUTH PLAIN *** = 535 no"])
        #expect(plain[0].status == .error)
    }

    @Test("SMTP skips BDAT message content")
    func smtpChunking() {
        let content = "QUIT now\r\nRSET\r\n"
        let transactions = play(
            SMTPConnectionAnalyzer.self,
            [
                (.serverToClient, Data("220 mx\r\n".utf8)),
                (.clientToServer, Data("BDAT \(content.utf8.count) LAST\r\n\(content)NOOP\r\n".utf8)),
                (.serverToClient, Data("250 stored\r\n250 noop\r\n".utf8)),
            ])
        #expect(
            summary(transactions) == [
                "BDAT \(content.utf8.count) LAST = 250 stored", "NOOP = 250 noop",
            ])
    }

    @Test("IMAP literals are contents, not commands or replies")
    func imapLiterals() {
        let mail = "A3 OK not a reply\r\n\r\n)\r\n"
        let transactions = play(
            IMAPConnectionAnalyzer.self,
            [
                (.serverToClient, Data("* OK hi\r\n".utf8)),
                (.clientToServer, Data("A1 LOGIN bob {6}\r\n".utf8)),
                (.serverToClient, Data("+ go\r\n".utf8)),
                (.clientToServer, Data("s3cret\r\n".utf8)),
                (.serverToClient, Data("A1 OK in\r\n".utf8)),
                (.clientToServer, Data("A2 FETCH 1 BODY[]\r\nA3 NOOP\r\n".utf8)),
                (.serverToClient, Data("* 1 FETCH (BODY[] {\(mail.utf8.count)}\r\n\(mail.prefix(9))".utf8)),
                (.serverToClient, Data("\(mail.dropFirst(9)))\r\nA2 OK done\r\nA3 OK noop\r\n".utf8)),
                (.clientToServer, Data("A4 LOGIN \"b ob\" \"p w\"\r\n".utf8)),
                (.serverToClient, Data("A4 NO again\r\n".utf8)),
            ])
        #expect(
            summary(transactions) == [
                "LOGIN bob *** = OK in", "FETCH 1 BODY[] = OK done", "NOOP = OK noop",
                "LOGIN \"b ob\" *** = NO again",
            ])
    }

    @Test("POP3 handles CAPA, one-line UIDL, AUTH, and redacts PASS")
    func pop3Dialogue() {
        let transactions = play(
            POP3ConnectionAnalyzer.self,
            [
                "< +OK hi", "> CAPA", "< +OK list", "< TOP", "< SASL PLAIN", "< .",
                "> AUTH PLAIN", "< + ", "> AHVzZXI=", "< -ERR no",
                "> USER bob", "< +OK", "> PASS hunter2", "< +OK in",
                "> UIDL 1", "< +OK 1 abc", "> STAT", "< +OK 1 100",
            ])
        #expect(
            summary(transactions) == [
                "CAPA = +OK list", "AUTH PLAIN = -ERR no", "USER bob = +OK",
                "PASS *** = +OK in", "UIDL 1 = +OK 1 abc", "STAT = +OK 1 100",
            ])
    }

    // MARK: FTP

    @Test("FTP multi-line replies and transfer completions stay paired")
    func ftpDialogue() {
        let transactions = play(
            FTPConnectionAnalyzer.self,
            [
                "< 220 hi", "> USER bob", "< 331 pw", "> PASS hunter2", "< 230 in",
                "> FEAT", "< 211-Features:", "<  MDTM", "< 200 misleading", "< 211 End",
                "> RETR a.txt", "< 150 opening", "> PWD", "< 226 complete", "< 257 \"/\"",
            ])
        #expect(
            summary(transactions) == [
                "USER bob = 331 pw", "PASS *** = 230 in", "FEAT = 211 End",
                "RETR a.txt = 150 opening", "PWD = 257 \"/\"",
            ])
    }

    // MARK: Databases

    @Test("Pipelined PostgreSQL extended queries pair Parse with ParseComplete")
    func postgresPipelining() {
        func message(_ type: Character, _ body: [UInt8]) -> Data {
            let length = body.count + 4
            return Data([type.asciiValue!, 0, 0, UInt8(length >> 8), UInt8(length & 0xFF)] + body)
        }
        func parse(_ sql: String) -> Data { message("P", [0] + Array(sql.utf8) + [0, 0, 0]) }
        let startup: [UInt8] = [0, 0, 0, 9, 0, 3, 0, 0, 0]
        let transactions = play(
            PostgreSQLConnectionAnalyzer.self,
            [
                (.clientToServer, Data(startup)),
                (.clientToServer, parse("SELECT 1") + parse("SELECT 2")),
                (
                    .serverToClient,
                    message("1", []) + message("C", Array("SELECT 1\0".utf8)) + message("1", [])
                        + message("C", Array("SELECT 1\0".utf8))
                ),
                (.clientToServer, message("Q", Array("DELETE\0".utf8))),
                (.serverToClient, message("C", Array("DELETE 3\0".utf8))),
            ])
        #expect(
            summary(transactions) == [
                "SELECT 1 = ParseComplete", "SELECT 2 = ParseComplete", "DELETE = DELETE 3",
            ])
    }

    // MARK: Enterprise

    private func smb(
        command: UInt16, status: UInt32 = 0, response: Bool, messageID: UInt8
    ) -> Data {
        var message: [UInt8] = [0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0]
        message += (0..<4).map { UInt8(truncatingIfNeeded: status >> (8 * $0)) }
        message += [UInt8(command), 0, 1, 0, response ? 1 : 0, 0, 0, 0, 0, 0, 0, 0]
        message += [messageID, 0, 0, 0, 0, 0, 0, 0]
        message += [UInt8](repeating: 0, count: 64 - message.count + 4)
        return Data([0, 0, 0, UInt8(message.count)] + message)
    }

    @Test("SMB waits out STATUS_PENDING and skips keepalives and CANCEL")
    func smbInterimResponse() {
        let transactions = play(
            SMB2ConnectionAnalyzer.self,
            [
                (.clientToServer, smb(command: 15, response: false, messageID: 7)),
                (.serverToClient, smb(command: 15, status: 0x103, response: true, messageID: 7)),
                (.serverToClient, Data([0x85, 0, 0, 0])),
                (.clientToServer, smb(command: 12, response: false, messageID: 7)),
                (.serverToClient, smb(command: 15, response: true, messageID: 7)),
            ])
        #expect(transactions.count == 1)
        #expect(transactions.first?.status == .ok)
        #expect(transactions.first?.latency == .seconds(4))
        #expect(transactions.first?.bufferText(.smbCommand) != "CANCEL")
    }

    @Test("LDAP referrals and unparseable elements do not end or block a search")
    func ldapReferral() {
        func element(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag, UInt8(body.count)] + body }
        func message(_ op: [UInt8]) -> Data { Data(element(0x30, element(0x02, [1]) + op)) }
        let search = element(
            0x63,
            element(0x04, Array("dc=x".utf8)) + element(0x0A, [2]) + element(0x0A, [0])
                + element(0x02, [0]) + element(0x02, [0]) + element(0x01, [0])
                + element(0x87, Array("cn".utf8)) + element(0x30, []))
        let transactions = play(
            LDAPConnectionAnalyzer.self,
            [
                (.clientToServer, message(search)),
                (.serverToClient, message(element(0x73, element(0x04, Array("ldap://y".utf8))))),
                (.serverToClient, Data(element(0x30, [0x05, 0x00]))),
                (
                    .serverToClient,
                    message(element(0x65, element(0x0A, [32]) + element(0x04, []) + element(0x04, [])))
                ),
            ])
        #expect(summary(transactions) == ["SEARCH dc=x = error(32)"])
        #expect(transactions.first?.latency == .seconds(3))
    }

    // MARK: HTTP

    @Test("Chunked bodies parse the same however they are split")
    func chunkedSplits() {
        let body = String(repeating: "0123456789", count: 40)
        let response = Data(
            ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
                + "12C;ext=1\r\n\(body.prefix(300))\r\n64 \r\n\(body.suffix(100))\r\n"
                + "0\r\nTrailer: x\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n").utf8)
        let request = Data("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        for size in [1, 2, 3, 7, 64, 301, response.count] {
            var steps: [(StreamDirection, Data)] = [(.clientToServer, request + request)]
            var offset = 0
            while offset < response.count {
                let end = min(offset + size, response.count)
                steps.append((.serverToClient, response[offset..<end]))
                offset = end
            }
            let transactions = play(HTTPConnectionAnalyzer.self, steps)
            #expect(transactions.map(\.response) == ["200 OK", "204 No Content"], "split \(size)")
            #expect(transactions.first?.files.first?.totalBytes == 400)
            #expect(transactions.first?.bufferText(.httpResponseBody) == body)
            #expect(
                transactions.first?.bytesIn
                    == response.count - "HTTP/1.1 204 No Content\r\n\r\n".utf8.count)
        }
    }

    @Test(
        "Malformed chunk framing is rejected",
        arguments: ["5\nhello\r\n0\r\n\r\n", "zz\r\n", "5x\r\nhello\r\n0\r\n\r\n", "5\r\nhelloXX0\r\n\r\n", "\r\n0\r\n\r\n"])
    func malformedChunks(body: String) {
        let transactions = play(
            HTTPConnectionAnalyzer.self,
            [
                (.clientToServer, Data("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)),
                (.serverToClient, Data("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\(body)".utf8)),
            ])
        #expect(transactions.isEmpty)
    }

    @Test("Bytes after a protocol switch are not parsed as HTTP", arguments: [true, false])
    func tunnels(connect: Bool) {
        let request =
            connect
            ? "CONNECT a:443 HTTP/1.1\r\nHost: a\r\n\r\n"
            : "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n"
        let response =
            connect
            ? "HTTP/1.1 200 Connection established\r\n\r\n"
            : "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
        let inner = "GET /inner HTTP/1.1\r\nHost: b\r\n\r\n"
        var analyzer = HTTPConnectionAnalyzer(connection: Self.id)
        var out = analyzer.handle(.data(.clientToServer, Data(request.utf8)), at: .zero)
        out += analyzer.handle(.data(.serverToClient, Data(response.utf8)), at: .seconds(1))
        #expect(out.count == 1)  // reported at once, not when the tunnel closes
        out += analyzer.handle(.data(.clientToServer, Data(inner.utf8)), at: .seconds(2))
        out += analyzer.handle(.closed(.finished), at: .seconds(3))
        #expect(out.count == 1)
        #expect(out.first?.files.isEmpty == true)
    }

    // MARK: HTTP/2

    private func frame(_ type: UInt8, flags: UInt8 = 0, stream: UInt8 = 0, _ payload: [UInt8]) -> Data {
        Data([0, 0, UInt8(payload.count), type, flags, 0, 0, 0, stream] + payload)
    }

    @Test("HTTP/2 applies SETTINGS to what the peer sends")
    func http2SettingsDirection() {
        let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        let transactions = play(
            HTTP2ConnectionAnalyzer.self,
            [
                (.clientToServer, preface + frame(4, [])),
                // The server allows an 8192-byte table, so the client may
                // resize its encoder's table to that.
                (.serverToClient, frame(4, [0, 1, 0, 0, 0x20, 0])),
                (
                    .clientToServer,
                    frame(1, flags: 5, stream: 1, [0x3F, 0xE1, 0x3F, 0x82, 0x84, 0x86])
                ),
                (.serverToClient, frame(1, flags: 5, stream: 1, [0x88])),
            ])
        #expect(transactions.count == 1)
        #expect(transactions.first?.query == "GET /")
        #expect(transactions.first?.status == .ok)
    }

    @Test("HTTP/2 stops guessing at headers once compression state is lost")
    func http2AfterGap() {
        let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        var analyzer = HTTP2ConnectionAnalyzer(connection: Self.id)
        // Adds ":path /secret" to the dynamic table.
        let literal: [UInt8] = [0x82, 0x86, 0x44, 7] + Array("/secret".utf8)
        _ = analyzer.handle(
            .data(.clientToServer, preface + frame(1, flags: 5, stream: 1, literal)), at: .zero)
        _ = analyzer.handle(.gap(.clientToServer, 100), at: .seconds(1))
        // Index 62 now may be anything the lost bytes inserted.
        _ = analyzer.handle(
            .data(.clientToServer, frame(1, flags: 5, stream: 3, [0x82, 0x86, 0xBE])), at: .seconds(2))
        let transactions = analyzer.handle(.closed(.finished), at: .seconds(3))
        #expect(transactions.map(\.query) == ["GET /secret"])
    }

    // MARK: DNS over TCP

    @Test("DNS over TCP reads messages split and joined across segments")
    func dnsOverTCPFraming() {
        func message(id: UInt8, response: Bool) -> [UInt8] {
            let name: [UInt8] = [1, 97, 0]
            let body: [UInt8] =
                [0, id, response ? 0x81 : 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0] + name + [0, 1, 0, 1]
            return [0, UInt8(body.count)] + body
        }
        let queries = Data(message(id: 1, response: false) + message(id: 2, response: false))
        let replies = Data(message(id: 2, response: true) + message(id: 1, response: true))
        var analyzer = DNSTCPConnectionAnalyzer(connection: Self.id)
        var transactions = analyzer.handle(.data(.clientToServer, queries.prefix(10)), at: .zero)
        transactions += analyzer.handle(.data(.clientToServer, queries.dropFirst(10)), at: .zero)
        for byte in replies {
            transactions += analyzer.handle(
                .data(.serverToClient, Data([byte])), at: .milliseconds(5))
        }
        #expect(transactions.map(\.status) == [.ok, .ok])
        #expect(transactions.map(\.query) == ["A a", "A a"])
    }

    // MARK: Hostile input

    /// Corrupted, cut, reordered, and gapped input must never trap. Reaching
    /// the end is the assertion.
    @Test("Analyzers survive corrupted streams")
    func corruptedStreams() {
        let types: [any ProtocolAnalyzer.Type] = [
            HTTPConnectionAnalyzer.self, HTTP2ConnectionAnalyzer.self, TLSConnectionAnalyzer.self,
            SSHConnectionAnalyzer.self, DNSTCPConnectionAnalyzer.self, SMTPConnectionAnalyzer.self,
            IMAPConnectionAnalyzer.self, POP3ConnectionAnalyzer.self, FTPConnectionAnalyzer.self,
            PostgreSQLConnectionAnalyzer.self, MySQLConnectionAnalyzer.self,
            RESPConnectionAnalyzer.self, SMB2ConnectionAnalyzer.self,
            KerberosConnectionAnalyzer.self, LDAPConnectionAnalyzer.self,
        ]
        let text = [
            "GET / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nFFFFFFFFFFFFFFFF\r\nabc\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", "SSH-2.0-x\r\n",
            "220 a\r\nBDAT 9223372036854775807\r\nBDAT -5\r\nDATA\r\n354 go\r\n.\r\n",
            "A LOGIN \"a\\\r\nA X {9223372036854775807}\r\nA OK {3}\r\nabc\r\n",
            "+OK\r\nRETR 1\r\nUSER\r\n-ERR\r\n", "227 x (1,2,3,4,255,255)\r\nPORT 1,2\r\n",
            "*2\r\n$4\r\nAUTH\r\n$99\r\nx\r\n",
        ].map { Data($0.utf8) }
        let seeds =
            text + [
                frame(4, [0, 1, 0xFF, 0xFF, 0xFF, 0xFF]), frame(1, flags: 5, stream: 1, [0x82, 0xBE]),
                Data(TLSFixture.clientHello(serverName: "a")), Data(TLSFixture.serverHello()),
                smb(command: 5, response: false, messageID: 1),
                smb(command: 9, response: true, messageID: 1),
                Data([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]), Data([0x30, 5, 2, 1, 1, 0x42, 0]),
                Data([0, 0, 0, 9, 0, 3, 0, 0, 0]), Data([0x51, 0, 0, 0, 6, 0x61, 0]),
                Data([0xFF, 0xFF, 0xFF, 0xFF]),
            ]
        var rng = SeededRNG(seed: 0xBAD)
        for type in types {
            for _ in 0..<400 {
                var analyzer: any ProtocolAnalyzer = type.init(connection: Self.id)
                for step in 0..<12 {
                    let direction: StreamDirection = Bool.random(using: &rng) ? .clientToServer : .serverToClient
                    if Int.random(in: 0..<10, using: &rng) == 0 {
                        _ = analyzer.handle(.gap(direction, .random(in: 1..<5000, using: &rng)), at: .seconds(step))
                        continue
                    }
                    var bytes = [UInt8](seeds.randomElement(using: &rng)!)
                    for _ in 0..<Int.random(in: 0..<3, using: &rng) {
                        bytes[Int.random(in: 0..<bytes.count, using: &rng)] = .random(in: 0...255, using: &rng)
                    }
                    if Bool.random(using: &rng) { bytes.removeLast(.random(in: 0..<bytes.count, using: &rng)) }
                    _ = analyzer.handle(.data(direction, Data(bytes)), at: .seconds(step))
                }
                _ = analyzer.handle(.closed(.finished), at: .seconds(20))
            }
        }
    }
}
