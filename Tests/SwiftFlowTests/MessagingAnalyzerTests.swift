import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// MQTT, RFB, IRC and XMPP.
@Suite("Messaging protocols")
struct MessagingAnalyzerTests {
    private static let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 1883))
    private typealias Step = (side: StreamDirection, bytes: [UInt8])
    private func up(_ bytes: [UInt8]) -> Step { (.clientToServer, bytes) }
    private func down(_ bytes: [UInt8]) -> Step { (.serverToClient, bytes) }
    private func up(_ text: String) -> Step { up(Array(text.utf8)) }
    private func down(_ text: String) -> Step { down(Array(text.utf8)) }

    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" }
    }

    /// Plays the steps whole, then cut into pieces of several sizes, which
    /// must not matter.
    private func play<A: ProtocolAnalyzer>(_ make: () -> A, _ steps: [Step], closes: Bool = true) -> [Transaction] {
        func once(_ size: Int) -> [Transaction] {
            var analyzer = make()
            var out: [Transaction] = []
            for (index, step) in steps.enumerated() {
                for start in stride(from: 0, to: step.bytes.count, by: size) {
                    let piece = Data(step.bytes[start..<min(start + size, step.bytes.count)])
                    out += analyzer.handle(.data(step.side, piece), at: .seconds(index))
                }
            }
            return closes ? out + analyzer.handle(.closed(.finished), at: .seconds(steps.count)) : out
        }
        let whole = once(.max)
        for size in [1, 2, 7, 50] { #expect(summary(once(size)) == summary(whole), "pieces of \(size)") }
        return whole
    }

    // MARK: MQTT

    private func text(_ value: String) -> [UInt8] { [0, UInt8(value.utf8.count)] + Array(value.utf8) }
    private func packet(_ first: UInt8, _ body: [UInt8]) -> [UInt8] { [first, UInt8(body.count)] + body }
    private func connect(_ version: UInt8 = 4, _ flags: UInt8 = 2, _ more: [UInt8] = []) -> [UInt8] {
        packet(0x10, joined(text("MQTT"), [version, flags, 0, 60], (version > 4 ? [0] : []), text("me"), more))
    }

    @Test("MQTT reports each message with the whole flow of its quality of service")
    func mqttFlows() {
        let transactions = play(
            { MQTTConnectionAnalyzer(connection: Self.id) },
            [
                up(connect(4, 0xC6, text("last") + text("gone") + text("ann") + text("secret"))), down(packet(0x20, [1, 0])),
                up(packet(0x31, text("t/0") + [1, 2])), up(packet(0x32, text("t/1") + [0, 1, 9])),
                up(packet(0x34, text("t/2") + [0, 2, 9])), down(packet(0x50, [0, 2])), down(packet(0x40, [0, 1])),
                up(packet(0x62, [0, 2])), down(packet(0x70, [0, 2])),
                // The same number from the other side is another message.
                down(packet(0x32, text("t/3") + [0, 1])), up(packet(0x40, [0, 1])),
                up(packet(0x82, joined([0, 3], text("a/#"), [1], text("b"), [0]))), down(packet(0x90, [0, 3, 1, 0x80])),
                up(packet(0xA2, [0, 4] + text("b"))), down(packet(0xB0, [0, 4])), up([0xC0, 0]), down([0xD0, 0]),
                up(packet(0x32, text("t/4") + [0, 9])), up([0xE0, 0]),
            ])
        #expect(
            summary(transactions) == [
                "CONNECT me = Connection Accepted ok", "PUBLISH t/0 = - ok", "PUBLISH t/1 = Success ok",
                "PUBLISH t/2 = Success ok", "PUBLISH t/3 = Success ok", "SUBSCRIBE a/#, b = QoS 1, Failure error",
                "UNSUBSCRIBE b = Success ok", "PINGREQ = PINGRESP ok", "DISCONNECT = - ok",
                "PUBLISH t/4 = - unanswered",
            ])
        let first = transactions[0]
        #expect(first.bufferText(.mqttUser) == "ann" && first.bufferText(.mqttVersion) == "3.1.1")
        #expect(first.details["flag"] == ["clean", "user", "password"] && first.details["session"] == ["present"])
        #expect(first.fact("willTopic") == "last" && first.bufferText(.mqttPayload) == "gone")
        #expect(!"\(transactions)".contains("secret"))
        #expect(transactions[1].fact("retain") == "T" && transactions[1].fact("size") == "2")
        #expect(transactions[3].latency == .seconds(4))
        #expect(transactions[4].details["from"] == ["server"] && transactions[4].client == Self.id.client)
        #expect(transactions[4].facts.first?.isFromClient == false)
        #expect(transactions[8].isMinor && !transactions[9].isMinor)
    }

    @Test("MQTT 5 has reasons, names for topics, and logins with several steps")
    func mqttReasons() {
        let transactions = play(
            { MQTTConnectionAnalyzer(connection: Self.id) },
            [
                up(connect(5)), down(packet(0xF0, [0x18, 0])), up(packet(0xF0, [0x18, 0])), down(packet(0x20, [0, 0, 0])),
                up(packet(0x30, text("long/name") + [3, 0x23, 0, 1, 65])), up(packet(0x30, text("") + [3, 0x23, 0, 1, 66])),
                up(packet(0x32, text("x") + [0, 1, 0, 66])), down(packet(0x40, [0, 1, 0x87, 0])),
                up(packet(0x34, text("x") + [0, 2, 0, 66])), down(packet(0x50, [0, 2, 0x97, 0])),
                up(packet(0xF0, [0x19, 0])), down(packet(0xF0, [0, 0])), down(packet(0xE0, [0x8B, 0])),
            ])
        #expect(
            summary(transactions) == [
                "CONNECT me = Success ok", "PUBLISH long/name = - ok", "PUBLISH long/name = - ok",
                "PUBLISH x = Not authorized error", "PUBLISH x = Quota exceeded error", "AUTH = Success ok",
                "DISCONNECT Server shutting down = - error",
            ])
        #expect(transactions[2].fact("topic") == "" && transactions[1].details["property"] == ["Topic Alias"])
        #expect(!transactions[6].isMinor)
    }

    @Test("A long MQTT message is skipped, and a loss ends at the next whole packet")
    func mqttLimits() {
        let length = 300_000
        let long: [UInt8] = [0x30, UInt8(length & 0x7F | 0x80), UInt8(length >> 7 & 0x7F | 0x80), UInt8(length >> 14)]
            + text("big") + [UInt8](repeating: 7, count: length - 5)
        var analyzer = MQTTConnectionAnalyzer(connection: Self.id)
        func send(_ bytes: [UInt8], _ second: Int = 0) -> [Transaction] {
            analyzer.handle(.data(.clientToServer, Data(bytes)), at: .seconds(second))
        }
        _ = send(connect())
        #expect(send(Array(long.prefix(100_000))).isEmpty)
        let all = send(Array(long.dropFirst(100_000)) + packet(0x30, text("next")), 3)
        #expect(all.map(\.query) == ["PUBLISH big", "PUBLISH next"])
        #expect(all[0].fact("size") == "299995" && all[0].buffers[.mqttPayload]?.count == 4096)
        // A gap within the message loses nothing else.
        _ = send(Array(long.prefix(100_000)))
        _ = analyzer.handle(.gap(.clientToServer, 199_000), at: .zero)
        #expect(send(Array(long.dropFirst(299_000))).count == 1)
        _ = analyzer.handle(.gap(.clientToServer, 3), at: .zero)
        #expect(send([7, 7, 7]).isEmpty && send(packet(0x30, text("again"))).count == 1)
        #expect(MQTTConnectionAnalyzer.matchesContent(Data(connect())))
        #expect(!MQTTConnectionAnalyzer.matchesContent(Data("\u{10}\u{0e}hello".utf8)))
    }

    // MARK: RFB

    private let desktop: [UInt8] =
        [4, 0, 3, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0, 0, 0, 0, 4] + Array("desk".utf8)
    private func rfb(_ steps: [Step], closes: Bool = true) -> [Transaction] {
        play({ RFBConnectionAnalyzer(connection: Self.id) }, steps, closes: closes)
    }

    @Test("An RFB session ends with its desktop, and the pixels are not read")
    func rfbSession() throws {
        let proof = [UInt8](repeating: 5, count: 16)
        let all = rfb(
            [
                down("RFB 003.008\n"), up("RFB 003.008\n"), down([2, 1, 2]), up([2]), down(proof), up(proof),
                down([0, 0, 0, 0]), up([1]), down(desktop + [0, 0, 0, 1]), down([UInt8](repeating: 1, count: 500)),
            ])
        #expect(summary(all) == ["RFB 3.8 VNC Authentication = 1024x768 desk ok"])
        let session = try #require(all.first)
        #expect(session.details["offer"] == ["None", "VNC Authentication"] && session.details["access"] == ["shared"])
        #expect(session.fact("auth") == "T" && session.fact("width") == "1024" && session.latency == .seconds(8))
        #expect(session.bufferText(.rfbServerVersion) == "003.008" && session.bytesOut == 30)
    }

    @Test("Older and refused RFB sessions")
    func rfbRefusals() {
        let proof = [UInt8](repeating: 5, count: 16)
        // 3.3: the server decides, and no reason follows.
        #expect(
            summary(
                rfb([
                    down("RFB 003.008\n"), up("RFB 003.003\n"), down([0, 0, 0, 2] + proof), up(proof), down([0, 0, 0, 1]),
                ])) == ["RFB 3.3 VNC Authentication = authentication failed error"])
        #expect(
            summary(rfb([down("RFB 003.003\n"), up("RFB 003.003\n"), down([0, 0, 0, 1]), up([0]), down(desktop)]))
                == ["RFB 3.3 None = 1024x768 desk ok"])
        // 3.7 says nothing about no authentication, and 3.8 does.
        #expect(
            summary(rfb([down("RFB 003.007\n"), up("RFB 003.007\n"), down([1, 1]), up([1, 1]), down(desktop)]))
                == ["RFB 3.7 None = 1024x768 desk ok"])
        #expect(
            summary(rfb([down("RFB 003.008\n"), up("RFB 003.008\n"), down([0, 0, 0, 0, 4] + Array("busy".utf8))]))
                == ["RFB 3.8 Invalid = refused: busy error"])
        #expect(
            summary(
                rfb([
                    down("RFB 003.008\n"), up("RFB 003.008\n"), down([1, 2]), up([2]), down(proof), up(proof),
                    down([0, 0, 0, 1, 0, 0, 0, 2] + Array("no".utf8)),
                ])) == ["RFB 3.8 VNC Authentication = authentication failed: no error"])
        #expect(
            summary(rfb([down("RFB 003.008\n"), up("RFB 003.008\n"), down([1, 19]), up([19]), down([0, 2])]))
                == ["RFB 3.8 VeNCrypt = hidden ok"])
        #expect(summary(rfb([down("RFB 003.008\n"), up("RFB 003.008\n")])) == ["RFB 3.8 = - unanswered"])
        #expect(rfb([down("HTTP/1.1 400 Bad\r\n")]).isEmpty)
    }

    @Test("Apple's authentication of RFB")
    func rfbApple() {
        let key = [UInt8](repeating: 9, count: 4)
        #expect(
            summary(
                rfb([
                    down("RFB 003.889\n"), up("RFB 003.889\n"), down([2, 30, 33]), up([30]), down([0, 2, 0, 4] + key + key),
                    up([UInt8](repeating: 1, count: 132)), down([0, 0, 0, 0]), up([0]), down(desktop),
                ])) == ["RFB 3.889 Apple Remote Desktop = 1024x768 desk ok"])
    }

    // MARK: IRC

    private func irc(_ steps: [Step], closes: Bool = true) -> [Transaction] {
        play({ IRCConnectionAnalyzer(connection: Self.id) }, steps, closes: closes)
    }

    @Test("IRC commands find their answers, and passwords stay out")
    func ircSession() {
        let all = irc([
            up("CAP LS 302\r\nPASS secret1\r\nNICK ann\r\nUSER ann 0 * :Ann B\r\n"),
            down(":s NOTICE * :*** Looking up\r\n:s CAP * LS * :multi-prefix\r\n:s CAP * LS :sasl=PLAIN\r\n"),
            up("CAP REQ :sasl\r\n"), down(":s CAP * ACK :sasl\r\n"), up("AUTHENTICATE PLAIN\r\n"), down("AUTHENTICATE +\r\n"),
            up("AUTHENTICATE c2VjcmV0Mg==\r\n"), down(":s 900 * ann!a@h ann :In\r\n:s 903 * :SASL successful\r\n"),
            up("CAP END\r\n"), down(":s 433 * ann :In use\r\n"), up("NICK ann2\r\n"),
            down(":s 001 ann2 :Welcome\r\n:s 375 ann2 :-\r\n:s 376 ann2 :End\r\nPING :1\r\n"), up("PONG :1\r\n"),
            up("JOIN #a,#b secret3\r\n"),
            down(
                ":ann2!a@h JOIN #a\r\n:s 353 ann2 = #a :ann2 bob\r\n:s 366 ann2 #a :End\r\n:s 475 ann2 #b :Bad key\r\n"),
            up("PRIVMSG NickServ :IDENTIFY secret4\r\nNICKSERV IDENTIFY secret5\r\nOPER ann secret6\r\nMODE #a +k secret7\r\n"),
            down(":s 464 ann2 :Wrong\r\n:ann2!a@h MODE #a +k secret7\r\n:s 401 ann2 NickServ :No such nick\r\n"),
            down(":bob!b@h PRIVMSG #a :secret8\r\n:bob!b@h JOIN #a\r\n"), up("NICK ann3\r\n"), down(":ann2!a@h NICK ann3\r\n"),
            up("LINKS x\r\n"), down(":s 481 ann3 :Denied\r\n"),
            up("WHOIS bob\r\nPART #a\r\nQUIT :bye\r\n"),
            down(":s 311 ann3 bob b h * :B\r\n:s 318 ann3 bob :End\r\n:ann3!a@h PART #a\r\nERROR :Closing\r\n"),
        ])
        #expect(
            summary(all) == [
                "CAP LS 302 = CAP LS ok", "CAP REQ sasl = CAP ACK ok", "AUTHENTICATE PLAIN = 903 SASL successful ok",
                "CAP END = - ok", "NICK ann = 433 In use error", "PASS *** = 001 Welcome ok",
                "USER ann = 001 Welcome ok", "NICK ann2 = 001 Welcome ok", "JOIN #a *** = JOIN ok",
                "JOIN #b = 475 Bad key error", "PRIVMSG NickServ = - ok", "NICKSERV *** *** = - ok",
                "OPER ann *** = 464 Wrong error", "MODE #a +k *** = MODE ok", "401 NickServ No such nick = - error",
                "PRIVMSG #a = - ok", "NICK ann3 = NICK ok", "LINKS x = 481 Denied error", "WHOIS bob = 318 End ok", "PART #a = PART ok",
                "QUIT bye = ERROR Closing ok",
            ])
        #expect(!"\(all)".contains("secret"))
        #expect(all[0].details["capability"] == ["multi-prefix", "sasl"])
        #expect(all[7].fact("nick") == "ann" && all[7].fact("user") == "ann" && all[8].fact("hasKey") == "T")
        #expect(all[15].details["from"] == ["server"] && all[15].bufferText(.ircNick) == "bob")
    }

    @Test("IRC is found by its first lines, and survives long and lost ones")
    func ircLimits() {
        func matches(_ text: String) -> Bool { IRCConnectionAnalyzer.matchesContent(Data(text.utf8)) }
        #expect(matches("NICK a\r\nUSER a b c :d\r\n") && matches("USER a b c :d\nNICK a\n") && matches("CAP LS 302\r\n"))
        #expect(matches(":srv 001 ann :Welcome\r\n"))
        #expect(!matches("USER ann\r\nPASS x\r\n") && !matches("NICK a\r\n") && !matches("220 ftp\r\n") && !matches("NICK a"))
        var analyzer = IRCConnectionAnalyzer(connection: Self.id)
        func send(_ text: String) -> [String] {
            summary(analyzer.handle(.data(.clientToServer, Data(text.utf8)), at: .zero))
        }
        #expect(send("PRIVMSG #a :" + String(repeating: "x", count: 20_000)).isEmpty)
        #expect(send("yy\r\nPRIVMSG #b :x\r\n") == ["PRIVMSG #b = - ok"])
        _ = analyzer.handle(.gap(.clientToServer, 5), at: .zero)
        #expect(send("SG #c :x\r\nPRIVMSG #d :x\r\n") == ["PRIVMSG #d = - ok"])
        for index in 0..<200 { _ = send("PING \(index)\r\n") }
        #expect(analyzer.handle(.closed(.finished), at: .zero).count == 64)
    }

    // MARK: XMPP

    private func xmpp(_ steps: [Step]) -> [Transaction] {
        play({ XMPPConnectionAnalyzer(connection: Self.id) }, steps)
    }
    private let stream = "<?xml version='1.0'?><stream:stream to='x.test' xmlns='jabber:client' version='1.0'>"
    private let reply = "<stream:stream from='x.test' id='1' xmlns='jabber:client' version='1.0'>"

    @Test("XMPP streams, logins and stanzas")
    func xmppSession() {
        let all = xmpp([
            up(stream),
            down(reply + "<stream:features><mechanisms xmlns='s'><mechanism>PLAIN</mechanism></mechanisms></stream:features>"),
            up("<auth xmlns='s' mechanism='PLAIN'>c2VjcmV0</auth>"), down("<success xmlns='s'/>"), up(stream),
            down(reply + "<stream:features><bind xmlns='b'/></stream:features>"),
            up("<iq type='set' id='1'><bind xmlns='urn:bind'><resource>r</resource></bind></iq>"),
            down("<iq type='result' id='1'><bind xmlns='urn:bind'><jid>ann@x.test/r</jid></bind></iq>"),
            up("<presence/> <message to='bob@x.test' type='chat'><body>secret &lt;b></body></message>"),
            down("<iq type='get' id='1' from='x.test'><ping xmlns='urn:ping'/></iq>"),
            up("<iq type='error' id='1'><ping xmlns='urn:ping'/><error type='cancel'><feature-not-implemented/></error></iq>"),
            down("<message from='bob@x.test' type='error'><error type='cancel'><gone xmlns='z'/></error></message>"),
            up("<iq type='get' id='2'><query xmlns='roster'/></iq>"),
            down("<stream:error><conflict xmlns='e'/></stream:error></stream:stream>"), up("</stream:stream>"),
        ])
        #expect(
            summary(all) == [
                "STREAM x.test = stream ok", "AUTH PLAIN = success ok", "STREAM x.test = stream ok",
                "IQ set bind = result ok", "PRESENCE available = - ok", "MESSAGE bob@x.test = - ok",
                "IQ get ping = feature-not-implemented error", "MESSAGE = - error", "STREAM-ERROR conflict = - error",
                "IQ get query = - unanswered",
            ])
        #expect(all[0].details["feature"] == ["mechanisms"] && all[0].details["mechanism"] == ["PLAIN"])
        #expect(all[3].bufferText(.xmppTo) == "ann@x.test/r" && all[3].details["namespace"] == ["urn:bind"])
        #expect(all[5].details["content"] == ["body"] && all[6].details["from"] == ["server"])
        #expect(all[7].details["error"] == ["gone"])
        #expect(!"\(all)".contains("secret") && !"\(all)".contains("c2Vj"))
    }

    @Test("XMPP refusals, and the dialback of servers")
    func xmppRefusals() {
        let all = xmpp([
            up(stream), down(reply + "<stream:features/>"), up("<starttls xmlns='t'/>"), down("<failure xmlns='t'/>"),
            up("<auth mechanism='SCRAM-SHA-1'>x</auth>"), down("<challenge>y</challenge>"), up("<response>z</response>"),
            down("<failure><not-authorized/></failure>"),
            up("<db:result from='a' to='b'>key</db:result>"), down("<db:result from='b' to='a' type='valid'/>"),
            down("<db:verify from='b' to='a' id='1'>key</db:verify>"), up("<db:verify from='a' to='b' id='1' type='invalid'/>"),
        ])
        #expect(
            summary(all) == [
                "STREAM x.test = stream ok", "STARTTLS = failure error", "AUTH SCRAM-SHA-1 = not-authorized error",
                "DIALBACK result a = valid ok", "DIALBACK verify b = invalid error",
            ])
        #expect(all[2].details["auth"] == ["challenge"])
        #expect(
            summary(xmpp([up(stream), down(reply + "<stream:error><host-unknown/></stream:error>")]))
                == ["STREAM x.test = host-unknown error"])
    }

    @Test("XMPP is found again after a loss, and a tag has a limit")
    func xmppLimits() {
        #expect(XMPPConnectionAnalyzer.matchesContent(Data(stream.utf8)))
        #expect(XMPPConnectionAnalyzer.matchesContent(Data("\n<stream:stream ".utf8)))
        #expect(!XMPPConnectionAnalyzer.matchesContent(Data("<?xml version='1.0'?><rpc>".utf8)))
        var analyzer = XMPPConnectionAnalyzer(connection: Self.id)
        func send(_ text: String) -> Int { analyzer.handle(.data(.clientToServer, Data(text.utf8)), at: .zero).count }
        #expect(send(stream) == 0)
        _ = analyzer.handle(.gap(.clientToServer, 5), at: .zero)
        #expect(send("to='x'/>") == 0 && send("<message to='y'/>") == 1)
        #expect(send("<message to='" + String(repeating: "x", count: 70_000)) == 0 && send("'/>") == 0)
        #expect(send("<presence/>") == 1)
    }

    // MARK: STARTTLS

    @Test("IRC and XMPP hand over to TLS, with what the client sent early")
    func upgrades() {
        let hello = Data([0x16, 3, 1, 0, 1, 1])
        var irc = IRCConnectionAnalyzer(connection: Self.id)
        _ = irc.handle(.data(.clientToServer, Data("STARTTLS\r\n".utf8) + hello), at: .zero)
        #expect(irc.upgradedTLS == nil)
        let first = irc.handle(.data(.serverToClient, Data(":s 670 * :Go\r\n".utf8)), at: .zero)
        #expect(summary(first) == ["STARTTLS = 670 Go ok"] && irc.upgradedTLS != nil)
        var xmpp = XMPPConnectionAnalyzer(connection: Self.id)
        _ = xmpp.handle(.data(.clientToServer, Data((stream + "<starttls xmlns='t'/>").utf8) + hello), at: .zero)
        let second = xmpp.handle(.data(.serverToClient, Data((reply + "<proceed xmlns='t'/>").utf8)), at: .zero)
        #expect(summary(second) == ["STARTTLS = proceed ok"] && xmpp.upgradedTLS != nil)
        #expect(irc.handle(.data(.serverToClient, Data("PRIVMSG".utf8)), at: .zero).isEmpty)
    }

    // MARK: Files between clients

    private struct Peer {
        let address: [UInt8]
        let port: UInt16
    }
    /// A connection in which each side sends some text.
    private func connection(_ client: Peer, _ server: Peer, _ steps: [(isClient: Bool, text: [UInt8])]) -> [[UInt8]] {
        func be(_ value: Int, _ count: Int = 2) -> [UInt8] { (0..<count).map { UInt8(value >> (8 * (count - 1 - $0)) & 0xFF) } }
        var (next, out) = ([true: 1, false: 1], [[UInt8]]())
        func add(_ isClient: Bool, _ flags: UInt8, _ text: [UInt8] = []) {
            let (from, to) = isClient ? (client, server) : (server, client)
            var tcp = be(Int(from.port)) + be(Int(to.port)) + be(next[isClient]!, 4) + be(next[!isClient]!, 4)
            tcp += [0x50, flags, 0xFF, 0xFF, 0, 0, 0, 0] + text
            let sum = PcapFixture.internetChecksum16(joined(from.address, to.address, [0, 6], be(tcp.count), tcp))
            tcp.replaceSubrange(16..<18, with: be(Int(sum)))
            var ip: [UInt8] = joined([0x45, 0], be(tcp.count + 20), [0, 0, 0x40, 0, 64, 6, 0, 0], from.address, to.address)
            ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
            out.append([2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + tcp)
            next[isClient]! += text.count + (flags & 3 != 0 ? 1 : 0)
        }
        add(true, 2)
        add(false, 0x12)
        add(true, 0x10)
        for step in steps { add(step.isClient, 0x18, step.text) }
        add(true, 0x11)
        add(false, 0x11)
        add(true, 0x10)
        return out
    }

    @Test("A file between IRC clients is found by its offer, with any number of workers", arguments: [0, 4])
    func directTransfer(workers: Int) async throws {
        final class Box: @unchecked Sendable {
            var transactions: [Transaction] = []
            var services: [String?] = []
        }
        let (box, server) = (Box(), Peer(address: [10, 0, 0, 9], port: 6667))
        func offer(_ text: String) -> (Bool, [UInt8]) { (false, Array(":bob!b@h PRIVMSG ann :\u{1}DCC \(text)\u{1}\r\n".utf8)) }
        let chat = connection(
            Peer(address: [10, 0, 0, 2], port: 4000), server,
            [
                offer("SEND a.txt 167772165 5000 10"), offer("SEND b.txt 167772166 5001 10"), offer("ACCEPT b.txt 5001 4"),
                offer("SEND c.txt 167772167 5002 10 77"),
            ])
        let ann = Peer(address: [10, 0, 0, 2], port: 4001)
        let text = Array("0123456789".utf8)
        let count: [UInt8] = [0, 0, 0, 10]
        let files =
            connection(ann, Peer(address: [10, 0, 0, 5], port: 5000), [(false, text), (true, count)])
            + connection(ann, Peer(address: [10, 0, 0, 6], port: 5001), [(false, Array(text[4...])), (true, count)])
            + connection(ann, Peer(address: [10, 0, 0, 7], port: 5002), [(true, text), (false, count)])
            // Nobody offered this one.
            + connection(ann, Peer(address: [10, 0, 0, 5], port: 5000), [(false, text)])
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let transaction, _): box.transactions.append(transaction)
            case .flow(let flow): box.services.append(flow.service)
            default: break
            }
        }
        var registry = AnalyzerRegistry()
        registry.register(IRCConnectionAnalyzer.self)
        let engine = FlowEngine(analyzers: registry, configuration: .init(packetEvents: false))
        let source = replay(Array(chat.dropLast(3)) + files + chat.suffix(3), every: 0.01)
        _ = workers == 0
            ? try await engine.run(source, bus: bus) : try await engine.runParallel(source, bus: bus, workers: workers)
        let records = box.transactions.filter { $0.type == "irc-dcc-data" }
        #expect(summary(records) == ["a.txt = 10 bytes ok", "b.txt = 6 bytes ok", "c.txt = 10 bytes ok"])
        let found = records.compactMap(\.files.first)
        #expect(found.map(\.totalBytes) == [10, 10, 10] && found.map(\.missingBytes) == [nil, 4, nil])
        #expect(found.map(\.fromClient) == [false, false, true] && found[0].sha256 == found[2].sha256)
        #expect(found[0].source == "IRC_DATA" && found[1].sha256.isEmpty)
        let control = box.transactions.first { $0.type == "irc" }?.uid
        #expect(control != nil && records.allSatisfy { $0.bufferText(.ircControlUID) == control })
        #expect(box.services.compactMap { $0 }.sorted() == ["irc", "irc-dcc-data", "irc-dcc-data", "irc-dcc-data"])
    }

    @Test("Random and damaged bytes do no harm")
    func damage() {
        var seed: UInt64 = 7
        func random() -> UInt8 {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(seed >> 56)
        }
        let good: [[UInt8]] = [
            connect(5), packet(0x34, text("t/2") + [0, 2, 0, 9]), packet(0x82, [0, 3, 0] + text("a/#") + [1]),
            Array("RFB 003.008\n".utf8) + [2, 1, 2] + desktop, Array("RFB 003.003\n".utf8) + [0, 0, 0, 30, 0, 2, 255, 255],
            Array("NICK a\r\nJOIN #a,#b x\r\nPRIVMSG a :\u{1}DCC SEND a 1 5000 7\u{1}\r\n:s 001 a\r\n".utf8),
            Array((stream + "<iq type='get' id='1'><a/></iq><x><y><z>t</z></y></x>").utf8),
        ]
        for round in 0..<4000 {
            var bytes = good[round % good.count]
            for _ in 0..<(round % 7) { bytes[Int(random()) % bytes.count] = random() }
            let data = Data(bytes.prefix(bytes.count - Int(random()) % 3))
            func feed(_ analyzer: some ProtocolAnalyzer) {
                var analyzer = analyzer
                for side in [StreamDirection.clientToServer, .serverToClient] {
                    _ = analyzer.handle(.data(side, data), at: .zero)
                    _ = analyzer.handle(.data(side, data), at: .zero)
                    _ = analyzer.handle(.gap(side, 3), at: .zero)
                    _ = analyzer.handle(.data(side, data), at: .zero)
                }
                _ = analyzer.handle(.closed(.finished), at: .zero)
            }
            feed(MQTTConnectionAnalyzer(connection: Self.id))
            feed(RFBConnectionAnalyzer(connection: Self.id))
            feed(IRCConnectionAnalyzer(connection: Self.id))
            feed(XMPPConnectionAnalyzer(connection: Self.id))
        }
    }
}
