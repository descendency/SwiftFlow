import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// Mail, FTP, database, and enterprise analyzers on lost packets, refused
/// commands, encrypted logins, and other legal but less common dialogues.
@Suite("Analyzer robustness")
struct AnalyzerRobustnessTests {
    private static let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 25))

    private enum Step {
        case client(Data), server(Data), clientGap(Int), serverGap(Int), close

        static func c(_ lines: String...) -> Step {
            .client(Data(lines.map { $0 + "\r\n" }.joined().utf8))
        }
        static func s(_ lines: String...) -> Step {
            .server(Data(lines.map { $0 + "\r\n" }.joined().utf8))
        }
    }

    private func play(_ analyzer: some ProtocolAnalyzer, _ steps: [Step]) -> [Transaction] {
        var analyzer = analyzer
        return steps.enumerated().flatMap { index, step in
            let event: ConnectionStreamEvent =
                switch step {
                case .client(let data): .data(.clientToServer, data)
                case .server(let data): .data(.serverToClient, data)
                case .clientGap(let count): .gap(.clientToServer, count)
                case .serverGap(let count): .gap(.serverToClient, count)
                case .close: .closed(.finished)
                }
            return analyzer.handle(event, at: .seconds(index))
        }
    }

    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.query ?? "-") = \($0.response ?? "-")" }
    }

    // MARK: Mail

    @Test("A lost SMTP reply does not shift the ones after it")
    func smtpServerGap() {
        let transactions = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"), .c("EHLO me"), .serverGap(40), .c("MAIL FROM:<a@b>"), .s("250 sender"),
                .c("RCPT TO:<c@d>"), .s("550 no such user"),
            ])
        #expect(
            summary(transactions) == [
                "EHLO me = -", "MAIL FROM:<a@b> = 250 sender", "RCPT TO:<c@d> = 550 no such user",
            ])
    }

    @Test("SMTP content is not read as commands when the go-ahead was lost")
    func smtpLostGoAhead() {
        let message = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"), .c("DATA"), .serverGap(10), .c("Subject: x", "", "HELP me", "."),
                .s("250 stored"), .c("QUIT"), .s("221 bye"),
            ])
        #expect(summary(message) == ["DATA = -", "DATA_END = 250 stored", "QUIT = 221 bye"])
        let login = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [.s("220 mx"), .c("AUTH LOGIN"), .serverGap(10), .c("c2VjcmV"), .c("NOOP"), .s("250 ok"), .close])
        #expect(summary(login) == ["AUTH LOGIN = -", "NOOP = 250 ok"])
    }

    @Test("An SMTP message whose end was lost ends with its reply")
    func smtpLostEnd() {
        let transactions = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"), .c("DATA"), .s("354 go"), .c("text"), .clientGap(100), .s("250 stored"),
                .c("QUIT"), .s("221 bye"),
            ])
        #expect(summary(transactions) == ["DATA = 354 go", "QUIT = 221 bye"])
    }

    @Test("A pipelined SMTP message keeps its own envelope")
    func smtpPipelinedEnvelope() {
        let transactions = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"),
                .c("MAIL FROM:<a@x>", "RCPT TO:<b@x>", "RSET", "MAIL FROM:<c@x>", "RCPT TO:<d@x>"),
                .s("250 1", "250 2", "250 3", "250 4", "250 5"),
            ])
        #expect(transactions.map { $0.bufferText(.mailFrom) } == ["a@x", "a@x", nil, "c@x", "c@x"])
        #expect(transactions.map { $0.bufferText(.mailTo) } == [nil, "b@x", nil, nil, "d@x"])
    }

    @Test("More pipelined commands than are tracked do not shift the replies")
    func pipelineOverflow() {
        let commands = (0..<300).map { "VRFY \($0)" } + ["EXPN last"]
        let transactions = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"), .c(commands[0..<300].joined(separator: "\r\n")),
                .s((0..<200).map { "250 \($0)" }.joined(separator: "\r\n")), .c("NOOP"),
                .s((200..<300).map { "250 \($0)" }.joined(separator: "\r\n"), "250 noop"),
                .c("QUIT"), .s("221 bye"),
            ])
        for transaction in transactions.dropLast() {
            #expect(transaction.query?.dropFirst(5) == transaction.response?.dropFirst(4))
        }
        #expect(summary(transactions).last == "QUIT = 221 bye")
    }

    @Test("An IMAP literal the server refuses does not swallow what follows")
    func imapRefusedLiteral() {
        let transactions = play(
            IMAPConnectionAnalyzer(connection: Self.id),
            [
                .s("* OK hi"), .c("A1 APPEND x {500}"), .s("A1 NO too large"), .c("A2 NOOP"),
                .s("A2 OK done"), .c("A3 LOGIN u {3+}", "abc"), .s("A3 OK in"), .c("A4 NOOP"), .s("A4 OK 4"),
            ])
        #expect(
            summary(transactions) == [
                "APPEND x {500} = NO too large", "NOOP = OK done", "LOGIN u *** = OK in", "NOOP = OK 4",
            ])
    }

    @Test("POP3 recovers when the end of a message is lost")
    func pop3LostEnd() {
        let transactions = play(
            POP3ConnectionAnalyzer(connection: Self.id),
            [
                .s("+OK hi"), .c("RETR 1"), .s("+OK 900 octets", "text"), .serverGap(900),
                .c("DELE 1"), .s("+OK deleted"), .c("STAT"), .serverGap(9), .c("QUIT"), .s("+OK bye"),
            ])
        #expect(
            summary(transactions) == [
                "RETR 1 = +OK 900 octets", "DELE 1 = +OK deleted", "STAT = -", "QUIT = +OK bye",
            ])
    }

    // MARK: FTP

    @Test("FTP recovers from a multi-line or completion reply that was lost")
    func ftpServerGap() {
        let transactions = play(
            FTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 hi"), .c("FEAT"), .s("211-Features:"), .serverGap(30), .c("PWD"), .s("257 /"),
                .c("RETR a"), .s("150 opening"), .serverGap(20), .c("CWD b"), .s("250 there"),
            ])
        #expect(
            summary(transactions) == [
                "FEAT = -", "PWD = 257 /", "RETR a = 150 opening", "CWD b = 250 there",
            ])
        // How the transfer ended is not known.
        #expect(transactions[2].status == .unanswered)
    }

    @Test("FTP and SMTP greetings on other ports are told apart")
    func greetings() {
        let ftp = Data("220 ProFTPD Server ready\r\n".utf8)
        let smtp = Data("220 ftp.example.com ESMTP Postfix\r\n".utf8)
        #expect(FTPConnectionAnalyzer.matchesContent(ftp) && !SMTPConnectionAnalyzer.matchesContent(ftp))
        #expect(SMTPConnectionAnalyzer.matchesContent(smtp) && !FTPConnectionAnalyzer.matchesContent(smtp))
    }

    private func control(_ command: String, file: String? = nil) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [
            .ftpCommand: Array(command.utf8), .ftpDataEndpoint: Array("10.0.0.3:5000".utf8),
        ]
        if let file { buffers[.ftpFilename] = Array(file.utf8) }
        return Transaction(
            type: "ftp", transport: .tcp, client: Self.id.client, server: Self.id.server,
            start: .zero, latency: nil, status: .ok, query: nil, response: nil, bytesOut: 0,
            bytesIn: 0, buffers: buffers)
    }

    @Test("A file named after its data connection opened is still named")
    func ftpEarlyDataConnection() {
        let data = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 50000),
            server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 5000))
        var tracker = FTPDataChannelTracker()
        tracker.noteControlTransaction(control("PASV"), at: .seconds(1))
        _ = tracker.observe(.opened(data), at: .seconds(2))
        tracker.noteControlTransaction(control("STOR", file: "up.bin"), at: .seconds(3))
        #expect(tracker.expectedChannelCount == 0)
        _ = tracker.observe(.data(data, .clientToServer, Data("hello".utf8)), at: .seconds(4))
        let transfer = tracker.observe(.closed(data, .finished), at: .seconds(5)).first
        #expect(transfer?.query == "up.bin")
        #expect(transfer?.files.first?.fromClient == true)

        // The transfer is reported after its connection has closed.
        tracker.noteControlTransaction(control("PASV"), at: .seconds(6))
        _ = tracker.observe(.opened(data), at: .seconds(6))
        _ = tracker.observe(.data(data, .serverToClient, Data("down".utf8)), at: .seconds(7))
        #expect(tracker.observe(.closed(data, .finished), at: .seconds(7)).isEmpty)
        let late = tracker.noteControlTransaction(control("RETR", file: "down.bin"), at: .seconds(8))
        #expect(late.map(\.query) == ["down.bin"])
        #expect(late.first?.latency == .seconds(1))
        #expect(late.first?.files.first?.fromClient == false)
        // A listing has no name, and leaves nothing behind.
        tracker.noteControlTransaction(control("PASV"), at: .seconds(8))
        _ = tracker.observe(.opened(data), at: .seconds(8))
        tracker.noteControlTransaction(control("LIST"), at: .seconds(9))
        #expect(tracker.observe(.closed(data, .finished), at: .seconds(9)).count == 1)
        #expect(tracker.expectedChannelCount == 0 && tracker.flush().isEmpty)
        // Its command never came.
        tracker.noteControlTransaction(control("PASV"), at: .seconds(9))
        _ = tracker.observe(.opened(data), at: .seconds(9))
        #expect(tracker.observe(.closed(data, .finished), at: .seconds(9)).isEmpty)
        #expect(tracker.flush().count == 1)

        // Long after the PASV, the port may serve anything.
        tracker.noteControlTransaction(control("PASV"), at: .seconds(10))
        _ = tracker.observe(.opened(data), at: .seconds(100))
        #expect(!tracker.isTracking(data))
    }

    // MARK: PostgreSQL

    private func pg(_ type: Character, _ body: String = "") -> Data {
        let length = body.utf8.count + 4
        return Data(
            [type.asciiValue!] + (0..<4).reversed().map { UInt8(truncatingIfNeeded: length >> (8 * $0)) }
                + Array(body.utf8))
    }
    private func pgStartup(minor: UInt8 = 0) -> Data {
        let body = Array("user\0bob\0database\0shop\0\0".utf8)
        return Data([0, 0, 0, UInt8(body.count + 8), 0, 3, 0, minor] + body)
    }

    @Test("An error skips the rest of a PostgreSQL batch")
    func pgSkippedBatch() {
        let transactions = play(
            PostgreSQLConnectionAnalyzer(connection: Self.id),
            [
                .client(pgStartup()), .server(pg("Z", "I")),
                .client(pg("P", "\0BAD\0\0\0") + pg("P", "\0SECOND\0\0\0") + pg("S")),
                .server(pg("E", "SERROR\0Msyntax\0\0") + pg("Z", "I")),
                .client(pg("P", "\0THIRD\0\0\0") + pg("S")), .server(pg("1") + pg("Z", "I")),
                // The Execute fails, not the next statement.
                .client(pg("P", "\0A\0\0\0") + pg("B") + pg("E") + pg("P", "\0B\0\0\0") + pg("S")),
                .server(pg("1") + pg("2") + pg("E", "SERROR\0Mduplicate\0\0") + pg("Z", "I")),
                .client(pg("Q", "SELECT 1; SELECT 2\0") + pg("Q", "NEXT\0")),
                .server(pg("C", "SELECT 1\0") + pg("C", "SELECT 2\0") + pg("Z", "I") + pg("C", "OK 9\0") + pg("Z", "I")),
            ])
        #expect(
            summary(transactions) == [
                "LOGIN = OK", "BAD = ERROR: syntax", "SECOND = -", "THIRD = ParseComplete", "A = ParseComplete",
                "A = ERROR: duplicate", "B = -", "SELECT 1; SELECT 2 = SELECT 1", "NEXT = OK 9",
            ])
    }

    @Test("A PostgreSQL error belongs to the message that the server had reached")
    func pgErrorPlace() {
        func parse(_ sql: String) -> Data { pg("P", "\0\(sql)\0\0\0") }
        let use = pg("B") + pg("D") + pg("E")
        let used = pg("2") + pg("T") + pg("D") + pg("C", "SELECT 1\0")
        let error = pg("E", "SERROR\0Mbad\0\0"), ready = pg("Z", "I")
        let transactions = play(
            PostgreSQLConnectionAnalyzer(connection: Self.id),
            [
                .client(pgStartup()), .server(ready),
                // The second Parse fails after the first statement ran.
                .client(parse("A") + use + parse("B") + use + pg("S")),
                .server(pg("1") + used + error + ready),
                // A Bind of an earlier statement fails, not the next one.
                .client(use + pg("S") + parse("C") + pg("S")),
                .server(error + ready), .server(pg("1") + ready),
                // The same within one run, and once the use has worked.
                .client(use + parse("D") + pg("S") + use + parse("E") + pg("S")),
                .server(error + ready), .server(used + error + ready),
            ])
        #expect(
            summary(transactions) == [
                "LOGIN = OK", "A = ParseComplete", "A = SELECT 1", "B = ERROR: bad", "B = ERROR: bad", "C = ParseComplete",
                "C = ERROR: bad", "D = -", "D = SELECT 1", "E = ERROR: bad",
            ])
    }

    @Test("PostgreSQL startup accepts GSSAPI requests and later minor versions")
    func pgStartupVariants() {
        let query: [Step] = [.client(pg("Q", "SELECT 1\0")), .server(pg("C", "SELECT 1\0") + pg("Z", "I"))]
        let gss = Data([0, 0, 0, 8, 0x04, 0xD2, 0x16, 0x30])
        let declined = play(
            PostgreSQLConnectionAnalyzer(connection: Self.id),
            [.client(gss), .server(Data("N".utf8)), .client(pgStartup(minor: 2))] + query)
        #expect(summary(declined) == ["LOGIN = OK", "SELECT 1 = SELECT 1"])
        #expect(declined.first?.bufferText(.dbName) == "shop")
        let accepted = play(
            PostgreSQLConnectionAnalyzer(connection: Self.id),
            [.client(gss), .server(Data("G".utf8))] + query)
        #expect(accepted.isEmpty)
        let midstream = play(PostgreSQLConnectionAnalyzer(connection: Self.id), query)
        #expect(summary(midstream) == ["SELECT 1 = SELECT 1"])
    }

    @Test("PostgreSQL survives gaps and messages larger than its buffer")
    func pgFraming() {
        let row = pg("D", String(repeating: "x", count: 3_000_000))
        let rows = stride(from: 0, to: row.count, by: 60_000).map {
            Step.server(row[$0..<min(row.count, $0 + 60_000)])
        }
        let opening: [Step] = [.client(pgStartup()), .client(pg("Q", "BIG\0"))]
        let rest: [Step] = [
            .server(pg("C", "SELECT 1\0") + pg("Z", "I")), .client(pg("Q", "LOST\0")),
            .server(pg("T", "0123456789").prefix(9)), .serverGap(100), .server(Data("tail".utf8)),
            .client(pg("Q", "NEXT\0")), .server(pg("C", "OK 1\0") + pg("Z", "I")),
            .clientGap(50), .client(Data("rest of it".utf8)), .client(pg("Q", "LAST\0")),
            .server(pg("C", "OK 2\0") + pg("Z", "I")),
        ]
        let transactions = play(
            PostgreSQLConnectionAnalyzer(connection: Self.id), opening + rows + rest)
        #expect(summary(transactions) == ["LOGIN = OK", "BIG = SELECT 1", "LOST = -", "NEXT = OK 1", "LAST = OK 2"])
    }

    // MARK: MySQL

    private func my(_ sequence: UInt8, _ payload: [UInt8]) -> Data {
        Data((0..<3).map { UInt8(truncatingIfNeeded: payload.count >> (8 * $0)) } + [sequence] + payload)
    }
    private func myQuery(_ sql: String) -> Data { my(0, [3] + Array(sql.utf8)) }
    private func myLogin(_ capabilities: UInt32, user: String? = "bob") -> Data {
        let flags = (0..<4).map { UInt8(truncatingIfNeeded: capabilities >> (8 * $0)) }
        let fixed = flags + [UInt8](repeating: 0, count: 28)
        return my(1, fixed + (user.map { Array($0.utf8) + [0, 0] } ?? []))
    }
    /// A zlib stream with one stored block.
    private func storedZlib(_ data: Data) -> Data {
        var (a, b): (UInt32, UInt32) = (1, 0)
        for byte in data {
            a = (a + UInt32(byte)) % 65521
            b = (b + a) % 65521
        }
        let size = UInt8(data.count)
        return Data([0x78, 1, 1, size, 0, ~size, 0xFF]) + data
            + Data([UInt8(b >> 8), UInt8(b & 0xFF), UInt8(a >> 8), UInt8(a & 0xFF)])
    }
    private var myGreeting: Data {
        my(
            0,
            joined(
                [10], Array("8.0\0".utf8), [1, 0, 0, 0], [UInt8](repeating: 1, count: 8), [0],
                [0xFF, 0xFF, 33, 2, 0, 0xFF, 0xFF, 21], [UInt8](repeating: 0, count: 10),
                [UInt8](repeating: 1, count: 13)))
    }

    @Test("MySQL reads statements only from commands, without their attributes")
    func mysqlCommands() {
        let named = joined(
            [3, 1, 1, 0, 1, 0xFE, 0, 5], Array("trace".utf8), [2], Array("id".utf8),
            Array("SELECT 2".utf8))
        let transactions = play(
            MySQLConnectionAnalyzer(connection: Self.id),
            [
                .server(myGreeting), .client(myLogin(0x0800_0200)),
                // A password hash that starts like a query.
                .server(my(2, [0xFE])), .client(my(3, [3] + Array("hash".utf8))), .server(my(4, [0])),
                .client(my(0, [3, 0, 1] + Array("SELECT 1".utf8))), .server(my(1, [1]) + my(2, [3])),
                .client(my(0, named)), .server(my(1, [0, 0, 0])),
                .client(myQuery("LOAD DATA LOCAL")), .server(my(1, [0xFB] + Array("f.csv".utf8))),
                .client(my(2, [3, 4, 5]) + my(3, [])), .server(my(4, [0, 1])),
            ])
        #expect(
            summary(transactions) == [
                "LOGIN = OK", "SELECT 1 = RESULTSET", "SELECT 2 = OK", "LOAD DATA LOCAL = OK",
            ])
        #expect(transactions.first?.bufferText(.dbUser) == "bob")
    }

    @Test("MySQL reads compression, stops at encryption, and survives gaps")
    func mysqlFraming() {
        let encrypted = play(
            MySQLConnectionAnalyzer(connection: Self.id),
            [
                .server(myGreeting), .client(myLogin(0x0A00, user: nil)),
                .client(Data(TLSFixture.clientHello(serverName: "db.example"))),
                .server(Data(TLSFixture.serverHello())), .close,
            ])
        #expect(encrypted.first?.type == "tls")
        // Short packets are not worth compressing, and go with a length of zero.
        func wrapped(_ packets: Data) -> Data {
            Data([UInt8(packets.count), 0, 0, 0, 0, 0, 0]) + packets
        }
        let long = myQuery("SELECT '" + String(repeating: "a", count: 40) + "'")
        let zipped = Data([UInt8(storedZlib(long).count), 0, 0, 0, UInt8(long.count), 0, 0]) + storedZlib(long)
        let login: [Step] = [
            .server(myGreeting), .client(myLogin(0x0220)), .server(my(2, [0xFE])), .client(my(3, [1, 2])),
        ]
        let compressed = play(
            MySQLConnectionAnalyzer(connection: Self.id),
            login + [
                .server(my(4, [0, 0, 0])), .client(wrapped(myQuery("x"))), .server(wrapped(my(1, [0]))),
                .client(zipped.prefix(20)), .client(zipped.dropFirst(20)),
                .server(wrapped(my(1, [1]) + my(2, [3]))), .client(wrapped(myQuery("late"))), .serverGap(9),
                .server(wrapped(my(1, [0]))), .client(wrapped(myQuery("unread"))), .close,
            ])
        #expect(
            summary(compressed) == [
                "LOGIN = OK", "x = OK", "SELECT '" + String(repeating: "a", count: 40) + "' = RESULTSET", "late = -",
            ])
        let zstandard = play(
            MySQLConnectionAnalyzer(connection: Self.id),
            login + [
                .server(my(4, [0, 0, 0])), .client(Data([4, 0, 0, 0, 90, 0, 0, 0x28, 0xB5, 0x2F, 0xFD])), .close,
            ])
        #expect(summary(zstandard) == ["LOGIN = OK"])
        let gaps = play(
            MySQLConnectionAnalyzer(connection: Self.id),
            [
                .client(myQuery("LOST")), .serverGap(500), .server(Data(repeating: 0x41, count: 200)),
                .client(myQuery("NEXT")), .server(my(1, [0, 0, 0])), .clientGap(10),
                .client(Data(repeating: 0x41, count: 90)), .client(myQuery("LAST")), .server(my(1, [1])), .close,
            ])
        #expect(summary(gaps) == ["LOST = -", "NEXT = OK", "LAST = RESULTSET"])
    }

    // MARK: Redis

    private func redis(_ arguments: [String]) -> Data {
        Data(
            ("*\(arguments.count)\r\n"
                + arguments.map { "$\($0.utf8.count)\r\n\($0)\r\n" }.joined()).utf8)
    }

    @Test(
        "Redis passwords never reach a transaction",
        arguments: [
            ("AUTH secret", "AUTH ***"), ("auth bob secret", "auth bob ***"),
            ("HELLO 3 AUTH bob secret SETNAME x", "HELLO 3 AUTH bob *** SETNAME x"),
            ("CONFIG SET requirepass secret", "CONFIG SET requirepass ***"),
            ("config set maxmemory 1 masterauth secret", "config set maxmemory 1 masterauth ***"),
            ("ACL SETUSER bob on >secret ~* +@all", "ACL SETUSER bob on >*** ~* +@all"),
            ("MIGRATE h 1 k 0 5 AUTH secret", "MIGRATE h 1 k 0 5 AUTH ***"),
            ("MIGRATE h 1 k 0 5 AUTH2 bob secret", "MIGRATE h 1 k 0 5 AUTH2 bob ***"),
            ("CONFIG GET maxmemory", "CONFIG GET maxmemory"), ("MSET auth 1", "MSET auth 1"),
        ])
    func redisRedaction(command: String, logged: String) {
        let steps: [Step] = [
            .client(redis(command.split(separator: " ").map(String.init))), .c(command),
            .s("+OK", "+OK"),
        ]
        let transactions = play(RESPConnectionAnalyzer(connection: Self.id), steps)
        #expect(transactions.map(\.query) == [logged, logged])
        #expect(transactions.allSatisfy { $0.bufferText(.dbQuery) == logged })
    }

    @Test("Redis RESP3 replies, pushes, and attributes are read")
    func redisRESP3() {
        let transactions = play(
            RESPConnectionAnalyzer(connection: Self.id),
            [
                .client(redis(["HELLO", "3"]) + redis(["A"]) + redis(["B"]) + redis(["C"]) + redis(["D"])),
                .s("%2", "+server", "+redis", "+proto", ":3", ">2", "+invalidate", "*1", "$1", "k"),
                .s("|1", "+ttl", ":9", "=7", "txt:abc", "~2", "#t", "_", "!5", "ERR x", "(123456789012345678901"),
            ])
        #expect(
            summary(transactions) == [
                "HELLO 3 = [2 entries]", "A = txt:abc", "B = [2 items]", "C = ERR x",
                "D = 123456789012345678901",
            ])
        #expect(transactions.map(\.status) == [.ok, .ok, .ok, .error, .ok])
    }

    @Test("Redis pairs replies after losses and values larger than any buffer")
    func redisFraming() {
        let big = Data(("$3000000\r\n" + String(repeating: "z", count: 3_000_000) + "\r\n").utf8)
        let pieces = stride(from: 0, to: big.count, by: 60_000).map {
            Step.server(big[$0..<min(big.count, $0 + 60_000)])
        }
        let transactions = play(
            RESPConnectionAnalyzer(connection: Self.id),
            [.client(redis(["GET", "big"]))] + pieces
                + [
                    .client(redis(["GET", "lost"])), .serverGap(100), .s("end of it"),
                    .client(redis(["GET", "next"])), .s("+1"), .client(redis(["GET", "bad"])), .s("junk"),
                    .client(redis(["GET", "last"])), .s("+2"),
                ])
        #expect(
            summary(transactions) == [
                "GET big = \(String(repeating: "z", count: 128))...", "GET lost = -", "GET next = 1",
                "GET bad = -", "GET last = 2",
            ])
        #expect(transactions.first?.bytesIn == big.count)
    }

    @Test("How a Redis stream is cut into segments does not matter")
    func redisSegmentation() {
        let commands = redis(["SET", "k", "a\r\nb"]) + redis(["LRANGE", "l", "0", "-1"]) + redis(["GET", "x"])
        let replies = Data("+OK\r\n*3\r\n$1\r\na\r\n*1\r\n:7\r\n$-1\r\n-ERR no\r\n".utf8)
        let whole = summary(
            play(RESPConnectionAnalyzer(connection: Self.id), [.client(commands), .server(replies)]))
        #expect(whole == ["SET k a\r\nb = OK", "LRANGE l 0 -1 = [3 items]", "GET x = ERR no"])
        for size in 1..<9 {
            func cut(_ data: Data) -> [Data] {
                stride(from: 0, to: data.count, by: size).map { data[$0..<min(data.count, $0 + size)] }
            }
            let steps = cut(commands).map(Step.client) + cut(replies).map(Step.server)
            #expect(summary(play(RESPConnectionAnalyzer(connection: Self.id), steps)) == whole)
        }
    }

    // MARK: SMB

    private func smb(
        _ command: UInt8, _ messageID: UInt8, status: UInt32 = 0, response: Bool = false,
        session: UInt8 = 0, tree: UInt8 = 0, flags: UInt8 = 0, body: [UInt8] = [0, 0, 0, 0]
    ) -> Data {
        var message: [UInt8] = [0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0]
        message += (0..<4).map { UInt8(truncatingIfNeeded: status >> (8 * $0)) }
        message += [command, 0, 1, 0, (response ? 1 : 0) | flags, 0, 0, 0, 0, 0, 0, 0]
        message += [messageID, 0, 0, 0, 0, 0, 0, 0] + [0, 0, 0, 0, tree, 0, 0, 0]
        message += [session, 0, 0, 0, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 16) + body
        return Data((0..<4).reversed().map { UInt8(truncatingIfNeeded: message.count >> (8 * $0)) } + message)
    }

    private func utf16(_ text: String) -> [UInt8] { text.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] } }

    private func authenticate(_ user: String) -> [UInt8] {
        let name = utf16(user)
        func field(_ count: Int, _ offset: Int) -> [UInt8] {
            [UInt8(count), 0, UInt8(count), 0, UInt8(offset), 0, 0, 0]
        }
        let token = joined(
            Array("NTLMSSP\0".utf8), [3, 0, 0, 0], field(0, 64), field(0, 64), field(0, 64),
            field(name.count, 64), field(0, 64), field(0, 64), [1, 0, 0, 0], name)
        return [25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, UInt8(token.count), 0]
            + [UInt8](repeating: 0, count: 8) + token
    }

    private func treeConnect(_ path: String) -> [UInt8] {
        [9, 0, 0, 0, 72, 0, UInt8(2 * path.count), 0] + utf16(path)
    }

    @Test("SMB users and shares belong to their session")
    func smbSessions() {
        let transactions = play(
            SMB2ConnectionAnalyzer(connection: Self.id),
            [
                .client(smb(1, 1, session: 1, body: authenticate("ann"))),
                .server(smb(1, 1, response: true, session: 1)),
                .client(smb(1, 2, session: 2, body: authenticate("bob"))),
                .server(smb(1, 2, response: true, session: 2)),
                .client(smb(3, 3, session: 1, body: treeConnect("\\\\s\\a"))),
                .server(smb(3, 3, response: true, session: 1, tree: 5)),
                .client(smb(3, 4, session: 2, body: treeConnect("\\\\s\\b"))),
                .server(smb(3, 4, response: true, session: 2, tree: 5)),
                .client(smb(14, 5, session: 1, tree: 5)),
                // Asynchronous: no tree ID, just part of another field.
                .server(smb(14, 5, status: 0x8000_0006, response: true, session: 1, tree: 9, flags: 2)),
            ])
        #expect(transactions.filter { $0.type == "smb" }.map { $0.bufferText(.ntlmUser) } == ["ann", "bob", "ann", "bob", "ann"])
        #expect(transactions.last?.bufferText(.smbShare) == "\\\\s\\a")
        #expect(transactions.last?.status == .ok)  // "no more files" is not an error
    }

    @Test("SMB carves large writes and skips larger ones")
    func smbLargeMessages() {
        func write(_ id: UInt8, _ count: Int) -> Data {
            smb(
                9, id,
                body: [49, 0, 112, 0] + (0..<4).map { UInt8(truncatingIfNeeded: count >> (8 * $0)) }
                    + [UInt8](repeating: 0, count: 40 + count))
        }
        func pieces(_ data: Data) -> [Step] {
            stride(from: 0, to: data.count, by: 1_000_000).map {
                .client(data[$0..<min(data.count, $0 + 1_000_000)])
            }
        }
        let echo: [Step] = [.client(smb(13, 3)), .server(smb(13, 3, response: true)), .close]
        func files(_ steps: [Step]) -> [String] {
            play(SMB2ConnectionAnalyzer(connection: Self.id), steps + echo).map {
                "\($0.query ?? "-") \($0.status.rawValue) \($0.files.first?.totalBytes ?? 0)"
                    + ($0.files.first?.sha256 == "" ? " without hash" : "")
            }
        }
        let first = pieces(write(1, 6_000_000)) + [.server(smb(9, 1, response: true))]
        #expect(files(first) == ["WRITE ok 0", "ECHO ok 0", "FILE  unanswered 6000000"])
        #expect(files(first + pieces(write(2, 12_000_000))) == ["WRITE ok 0", "ECHO ok 0", "FILE  unanswered 6000000 without hash"])
    }

    // MARK: Facts

    @Test("A mail message has its envelope and headers as facts")
    func mailFacts() {
        let transactions = play(
            SMTPConnectionAnalyzer(connection: Self.id),
            [
                .s("220 mx"), .c("MAIL FROM:<a@b>"), .s("250 ok"), .c("RCPT TO:<c@d>"), .s("250 ok"),
                .c("DATA"), .s("354 go"),
                .c("From: Ann <a@b>", "To: c@d, e@f", "Subject: Hi", "Message-ID: <1@b>", "", "text", "."),
                .s("250 queued"), .close,
            ])
        let message = transactions.first { $0.fact("subject") != nil }
        #expect(message?.query == "DATA_END")
        #expect(message?.fact("from") == "Ann <a@b>")
        #expect(message?.facts.first?.all("to").joined(separator: "|").contains("e@f") == true)
        #expect(message?.fact("messageID") == "<1@b>")
    }

    @Test("FTP facts have the password of a guest only")
    func ftpFacts() {
        func passwords(_ user: String) -> [String?] {
            play(
                FTPConnectionAnalyzer(connection: Self.id),
                [.s("220 ftp"), .c("USER \(user)"), .s("331 password"), .c("PASS me@here"), .s("230 in"), .close]
            ).filter { $0.fact("command") == "PASS" }.map { $0.fact("argument") }
        }
        #expect(passwords("anonymous") == ["me@here"])
        #expect(passwords("ann") == [nil])
    }

    @Test("A typed Redis command keeps its quoted words together, and hides a quoted password")
    func redisQuotes() {
        let transactions = play(
            RESPConnectionAnalyzer(connection: Self.id),
            [.c("SET key \"a b\""), .s("+OK"), .c("AUTH 'my secret'"), .s("+OK"), .close])
        #expect(transactions.map(\.query) == ["SET key \"a b\"", "AUTH ***"])
        #expect(transactions.first?.facts.first?.all("argument") == ["SET", "key", "\"a b\""])
        #expect(RESPConnectionAnalyzer.matchesContent(Data("*2\r\n$3\r\nGET".utf8)))
        #expect(!RESPConnectionAnalyzer.matchesContent(Data("* 2 EXISTS\r\n".utf8)))
        #expect(!RESPConnectionAnalyzer.matchesContent(Data("*".utf8)))
    }

    // MARK: LDAP

    private func ber(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag, UInt8(body.count)] + body }
    private func ldap(_ id: UInt8, _ operation: [UInt8]) -> Data { Data(ber(0x30, ber(2, [id]) + operation)) }
    private func result(_ tag: UInt8, _ code: UInt8, _ text: String = "") -> [UInt8] {
        ber(tag, ber(0x0A, [code]) + ber(4, []) + ber(4, Array(text.utf8)))
    }

    @Test("LDAP writes report their entry and result")
    func ldapWrites() {
        let entry = ber(4, Array("cn=x".utf8))
        let all = play(
            LDAPConnectionAnalyzer(connection: Self.id),
            [
                .client(ldap(1, ber(0x66, entry + ber(0x30, [])))), .server(ldap(1, result(0x67, 50, "denied"))),
                .client(ldap(2, ber(0x4A, Array("cn=y".utf8)))), .server(ldap(2, result(0x6B, 0))),
                .client(ldap(3, ber(0x6E, entry + ber(0x30, [])))), .server(ldap(3, result(0x6F, 6))),
                .client(ldap(4, ber(0x68, entry))), .client(ldap(5, [0x50, 1, 4])), .close,
            ])
        // Nothing answers an abandoned operation, so only who asks for it gets it.
        #expect(all.filter(\.isMinor).map(\.query) == ["ABANDON"])
        let transactions = all.filter { !$0.isMinor }
        #expect(
            summary(transactions) == [
                "MODIFY cn=x = error(50: denied)", "DELETE cn=y = success", "COMPARE cn=x = compareTrue",
                "ADD cn=x = -",
            ])
        #expect(transactions.map(\.status) == [.error, .ok, .ok, .unanswered])
    }

    @Test("An LDAP bind counts once it succeeds, and SASL steps are not errors")
    func ldapBind() {
        func bind(_ id: UInt8, _ name: String, sasl: Bool = false) -> Data {
            ldap(id, ber(0x60, ber(2, [3]) + ber(4, Array(name.utf8)) + ber(sasl ? 0xA3 : 0x80, [])))
        }
        let delete = ber(0x4A, Array("cn=y".utf8))
        let transactions = play(
            LDAPConnectionAnalyzer(connection: Self.id),
            [
                .client(bind(1, "cn=ann")), .server(ldap(1, result(0x61, 0))),
                .client(bind(2, "cn=bob")), .server(ldap(2, result(0x61, 49))),
                .client(ldap(3, delete)), .server(ldap(3, result(0x6B, 0))),
                .client(bind(4, "", sasl: true)), .server(ldap(4, result(0x61, 14))),
                .client(bind(5, "")), .server(ldap(5, result(0x61, 0))),
            ])
        #expect(
            transactions.map { $0.bufferText(.ldapBindDN) }.prefix(3) == ["cn=ann", "cn=bob", "cn=ann"])
        #expect(transactions.map(\.status) == [.ok, .error, .ok, .ok, .ok])
        #expect(transactions.suffix(2).map(\.query) == ["BIND SASL", "BIND anonymous"])
    }

    // MARK: Kerberos

    @Test("A retransmitted Kerberos request keeps its start and one answer")
    func kerberosRetransmission() throws {
        func message(_ tag: UInt8, _ type: UInt8) throws -> KerberosMessage {
            let fields = ber(tag == 0x6A ? 0xA1 : 0xA0, ber(2, [5])) + ber(tag == 0x6A ? 0xA2 : 0xA1, ber(2, [type]))
            return try #require(KerberosMessage.parse(Data(ber(tag, ber(0x30, fields)))))
        }
        let client = Self.id.client
        let server = FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 88)
        func sample(_ message: KerberosMessage, fromClient: Bool) -> KerberosUDPSample {
            KerberosUDPSample(
                flowKey: FlowKey(transport: .udp, between: client, and: server),
                sourceEndpoint: fromClient ? client : server,
                destinationEndpoint: fromClient ? server : client, message: message, bytes: 100)
        }
        let request = try sample(message(0x6A, 10), fromClient: true)
        let reply = try sample(message(0x7E, 30), fromClient: false)
        var tracker = KerberosUDPTracker()
        var out = tracker.observe(request, at: .seconds(0))
        out += tracker.observe(request, at: .seconds(1))
        out += tracker.observe(reply, at: .seconds(2))
        out += tracker.observe(reply, at: .seconds(3))
        out += tracker.flush(at: .seconds(4))
        #expect(out.map(\.latency) == [.seconds(2)])
    }
}
