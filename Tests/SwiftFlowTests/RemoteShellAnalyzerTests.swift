import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

typealias StreamStep = (side: StreamDirection, bytes: [UInt8])

func connection(port: UInt16) -> TCPConnectionID {
    TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: port))
}

/// Plays the steps whole, then cut into pieces of several sizes, which must not matter.
func play<A: ProtocolAnalyzer>(_ make: () -> A, _ steps: [StreamStep]) -> [Transaction] {
    func once(_ size: Int) -> [Transaction] {
        var analyzer = make()
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            for start in stride(from: 0, to: step.bytes.count, by: size) {
                let piece = Data(step.bytes[start..<min(start + size, step.bytes.count)])
                out += analyzer.handle(.data(step.side, piece), at: .seconds(index))
            }
        }
        return out + analyzer.handle(.closed(.finished), at: .seconds(steps.count))
    }
    let whole = once(.max)
    for size in [1, 2, 7, 50] { #expect(lines(once(size)) == lines(whole), "pieces of \(size)") }
    return whole
}

/// Query, response and status of each transaction.
func lines(_ transactions: [Transaction]) -> [String] {
    transactions.map { "\($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" }
}

func client(_ text: String) -> StreamStep { (.clientToServer, Array(text.utf8)) }
func server(_ text: String) -> StreamStep { (.serverToClient, Array(text.utf8)) }

@Suite("Telnet, rlogin and rsh")
struct RemoteShellAnalyzerTests {
    private func telnet(_ steps: StreamStep...) -> [Transaction] {
        play({ TelnetConnectionAnalyzer(connection: connection(port: 23)) }, steps)
    }
    /// Nothing of a transaction may have the password.
    private func expectNoSecret(_ transactions: [Transaction], _ secret: String = "s3cret") {
        for transaction in transactions {
            let all = [transaction.query, transaction.response].compactMap { $0 } + transaction.details.values.values.joined()
                + transaction.buffers.values.map { String(decoding: $0, as: UTF8.self) }
            #expect(!all.contains { $0.contains(secret) })
        }
    }

    @Test("A wrong and a right password, with the options of both sides")
    func telnetLogin() {
        let transactions = telnet(
            (.serverToClient, [255, 253, 24, 255, 253, 31, 255, 251, 1, 255, 253, 39]),
            (.clientToServer, [255, 251, 24, 255, 251, 31, 255, 253, 1, 255, 251, 39, 255, 250, 31, 0, 80, 0, 24, 255, 240]),
            (.clientToServer, [255, 250, 24, 0] + Array("XTERM".utf8) + [255, 240]),
            (.clientToServer, joined([255, 250, 39, 0, 0], Array("DISPLAY".utf8), [1], Array("x:0".utf8), [255, 240])),
            server("Ubuntu 22.04\r\nhost login: "), client("alixe\u{7F}\u{7F}ce"), server("alixe\u{8} \u{8}\u{8} \u{8}ce"),
            client("\r\0"), server("\r\nPassword: "), client("s3cret1\r\0"), server("\r\n\r\nLogin incorrect\r\nhost login: "),
            client("bob\r\n"), server("bob\r\nPassword: "), client("s3cret2\r\n"),
            server("\r\n\u{1B}[1mLast login: Mon Jan  1\u{1B}[0m\r\nbob@host:~$ "), client("cat s3cret\r\n"), server("s3cret\r\n$ "))
        #expect(lines(transactions) == ["LOGIN alice = refused error", "LOGIN bob = accepted ok"])
        #expect(transactions[0].details["message"] == ["Login incorrect"])
        #expect(transactions[1].details["clientOption"] == ["terminal type", "window size", "environment"])
        #expect(transactions[1].details["serverOption"] == ["echo"])
        #expect(transactions[1].details["window"] == ["80x24"])
        #expect(transactions[1].details["variable"] == ["DISPLAY"])
        #expect(transactions[1].bufferText(.loginTerminal) == "XTERM")
        #expect(transactions[1].bufferText(.loginUser) == "bob")
        #expect(transactions[1].latency == .seconds(1))
        expectNoSecret(transactions)
    }

    @Test("Passwords typed early, asked again, and of a router without names")
    func telnetVariants() {
        let early = telnet(server("login: "), client("ann\rs3cret\r"), server("\r\nPassword: "), server("\r\nWelcome\r\n"))
        #expect(lines(early) == ["LOGIN ann = accepted ok"])
        let router = telnet(
            server("User Access Verification\r\n\r\nPassword: "), client("s3cret\r\n"), server("\r\nPassword: "),
            client("s3cret\r\n"), server("\r\n% Bad passwords\r\n"))
        #expect(lines(router) == ["LOGIN = refused error", "LOGIN = refused error"])
        let named = telnet(
            server("Username: "), client("admin\r\n"), server("admin\r\nPassword: "), client("s3cret\r\n"),
            server("\r\n% Authentication failed\r\n\r\nPassword: "), client("s3cret\r\n"), server("\r\nsw1>"))
        #expect(lines(named) == ["LOGIN admin = refused error", "LOGIN admin = accepted ok"])
        let silent = telnet(server("login: "), client("ann\r\n"), server("Password: "), client("s3cret\r\n"))
        #expect(lines(silent) == ["LOGIN ann = - unanswered"])
        let slow = telnet(server("login: "), client("ann\r\n"), server("Password: "), server("\r\nLogin timed out after 60 seconds"))
        #expect(lines(slow) == ["LOGIN ann = refused error"])
        let earlier = telnet(
            server("login: "), client("ann\r\n"), server("Password: "), client("s3cret\r\n"),
            server("\r\nLast failed login: Mon\r\nThere were 3 failed login attempts since the last successful login.\r\n$ "))
        #expect(lines(earlier) == ["LOGIN ann = accepted ok"])
        expectNoSecret(early + router + named + silent + slow + earlier)
    }

    @Test("Proofs in an option, encryption, and a connection without a login")
    func telnetOptions() {
        let kerberos = telnet(
            (.clientToServer, [255, 250, 37, 3] + Array("ann".utf8) + [255, 240, 255, 250, 37, 0, 2, 2, 0, 1, 2, 255, 240]),
            (.serverToClient, [255, 250, 37, 2, 2, 2, 2, 255, 240]))
        #expect(lines(kerberos) == ["LOGIN ann = accepted ok"])
        #expect(kerberos.first?.details["authentication"] == ["Kerberos 5"])
        let sealed = telnet(
            (.clientToServer, [255, 251, 38, 255, 250, 38, 3, 0, 255, 240]), server("login: "), client("x\r\n"))
        #expect(lines(sealed) == ["SESSION = - ok"])
        #expect(sealed.first?.details["encryption"] == ["client"])
        #expect(lines(telnet(server("Hello\r\n"), client("quit\r\n"))) == [])
        #expect(TelnetConnectionAnalyzer.claims(Data([255, 251, 24, 255, 251, 31])))
    }

    @Test("An option tells the name, and the server asks only for the password")
    func telnetNamedLogin() {
        let variables: [UInt8] = joined([255, 250, 39, 0, 0], Array("USER".utf8), [1], Array("alice".utf8), [255, 240])
        let transactions = telnet(
            (.clientToServer, variables), server("Password: "), client("s3cret\r\n"), server("\r\nWelcome\r\n$ "))
        #expect(lines(transactions) == ["LOGIN alice = accepted ok"])
        #expect(transactions.first?.bufferText(.loginUser) == "alice")
        expectNoSecret(transactions)
    }

    @Test("TLS after the option for it")
    func telnetTLS() {
        var analyzer = TelnetConnectionAnalyzer(connection: connection(port: 23))
        func send(_ side: StreamDirection, _ bytes: [UInt8]) -> [Transaction] {
            analyzer.handle(.data(side, Data(bytes)), at: .zero)
        }
        #expect(send(.serverToClient, [255, 253, 46]).isEmpty)
        #expect(send(.clientToServer, [255, 251, 46, 255, 250, 46, 1, 255, 240]).isEmpty)
        #expect(analyzer.upgradedTLS == nil)
        #expect(send(.serverToClient, [255, 250, 46, 1, 255, 240]).isEmpty)
        #expect(send(.clientToServer, [0x16, 3, 1, 0, 200, 1]).isEmpty)
        #expect(analyzer.upgradedTLS != nil)
    }

    private func rlogin(_ steps: StreamStep...) -> [Transaction] {
        play({ RloginConnectionAnalyzer(connection: connection(port: 513)) }, steps)
    }

    @Test("rlogin with trust, with a password, and refused")
    func rlogin() {
        let start = client("\0ann\0root\0xterm/38400\0")
        let trusted = rlogin(
            start, server("\0"), (.clientToServer, [255, 255, 0x73, 0x73, 0, 24, 0, 80, 0, 0, 0, 0]),
            server("Last login: Mon Jan  1\r\n# "), client("ls\r"))
        #expect(lines(trusted) == ["LOGIN root = accepted ok"])
        #expect(trusted.first?.bufferText(.loginClientUser) == "ann")
        #expect(trusted.first?.bufferText(.loginTerminal) == "xterm")
        #expect(trusted.first?.details["method"] == [])
        let asked = rlogin(
            start, server("\0Password: "), client("s3cret\r"), server("\r\nLogin incorrect\r\nlogin: "), client("bob\r"),
            server("bob\r\nPassword: "), client("s3cret\r"), server("\r\nWelcome to Linux\r\n"))
        #expect(lines(asked) == ["LOGIN root = refused error", "LOGIN bob = accepted ok"])
        #expect(asked.last?.details["method"] == ["password"])
        expectNoSecret(asked)
        #expect(lines(rlogin(start, server("\u{1}rlogind: Permission denied.\r\n"))) == ["LOGIN root = refused error"])
        #expect(rlogin(client("GET / HTTP/1.0\r\n\r\n"), server("\0$ ")).isEmpty)
    }

    private func rsh(_ steps: StreamStep...) -> [Transaction] {
        play({ RSHConnectionAnalyzer(connection: connection(port: 514)) }, steps)
    }

    @Test("rsh runs a command, or says why not, and syslog has the same port")
    func rsh() {
        let start = client("1022\0ann\0root\0uname -a\0")
        let done = rsh(start, server("\0Linux\n"))
        #expect(lines(done) == ["uname -a = OK ok"])
        #expect(done.first?.bufferText(.loginUser) == "root")
        #expect(done.first?.bufferText(.loginCommand) == "uname -a")
        #expect(lines(rsh(start, server("\u{1}Permission denied.\n"))) == ["uname -a = Permission denied. error"])
        #expect(lines(rsh(start)) == ["uname -a = - unanswered"])
        let syslog = rsh(client("<13>one\n13 <14>a b: two\n"))
        #expect(syslog.map(\.type) == ["syslog", "syslog"])
        #expect(RSHConnectionAnalyzer.matchesContent(Data("0\0ann\0root\0ls\0".utf8)))
        #expect(!RSHConnectionAnalyzer.matchesContent(Data("0\0\0\0\0\0\0\0".utf8)))
    }

    @Test("Random bytes")
    func random() {
        var state: UInt64 = 11
        func next() -> UInt8 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(truncatingIfNeeded: state >> 40)
        }
        let seeds = ["\0ann\0root\0xterm\0", "1022\0ann\0root\0ls\0", "login: \r\nPassword: ", "Login incorrect\r\nlogin: "]
        for round in 0..<2000 {
            var bytes = Array(seeds[round % seeds.count].utf8) + [255, 250, 39, 0, 255, 240]
            for _ in 0..<(round % 9) { bytes[Int(next()) % bytes.count] = next() }
            func feed(_ analyzer: some ProtocolAnalyzer) {
                var analyzer = analyzer
                for side in [StreamDirection.clientToServer, .serverToClient, .clientToServer, .serverToClient] {
                    _ = analyzer.handle(.data(side, Data(bytes)), at: .zero)
                    if round % 5 == 0 { _ = analyzer.handle(.gap(side, 3), at: .zero) }
                }
                _ = analyzer.handle(.closed(.finished), at: .zero)
            }
            feed(TelnetConnectionAnalyzer(connection: connection(port: 23)))
            feed(RloginConnectionAnalyzer(connection: connection(port: 513)))
            feed(RSHConnectionAnalyzer(connection: connection(port: 514)))
        }
    }
}
