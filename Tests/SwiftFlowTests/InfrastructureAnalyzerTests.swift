import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// SIP, DHCP, NTP, CoAP, syslog, Modbus, BGP and TACACS+.
@Suite("Infrastructure protocols")
struct InfrastructureAnalyzerTests {
    // MARK: Datagrams

    /// An Ethernet frame with a UDP datagram.
    private func frame(
        _ payload: [UInt8], _ sourcePort: UInt16, _ port: UInt16, from source: [UInt8] = [10, 0, 0, 2],
        to target: [UInt8] = [10, 0, 0, 9]
    ) -> [UInt8] {
        func be(_ value: Int) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
        let udp = be(Int(sourcePort)) + be(Int(port)) + be(payload.count + 8) + [0, 0] + payload
        var ip: [UInt8] = [0x45, 0] + be(udp.count + 20) + [0, 0, 0x40, 0, 64, 17, 0, 0] + source + target
        ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
        return [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + udp
    }
    private func run(
        _ frames: [[UInt8]], every seconds: Double = 1, workers: Int = 0, minor: Bool = false
    ) async throws -> ([Transaction], [SwiftFlowCore.Flow]) {
        final class Box: @unchecked Sendable {
            var transactions: [Transaction] = []
            var flows: [SwiftFlowCore.Flow] = []
        }
        let box = Box()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let transaction, _): box.transactions.append(transaction)
            case .flow(let flow): box.flows.append(flow)
            default: break
            }
        }
        let engine = FlowEngine(analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false, minorTransactions: minor))
        let source = replay(frames, every: seconds)
        _ = workers == 0
            ? try await engine.run(source, bus: bus) : try await engine.runParallel(source, bus: bus, workers: workers)
        return (box.transactions, box.flows)
    }
    private func summary(_ transactions: [Transaction]) -> [String] {
        transactions.map { "\($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" }
    }

    private func sip(_ first: String, _ sequence: String, _ more: String = "") -> [UInt8] {
        Array(
            ("\(first)\r\nVia: SIP/2.0/UDP a\r\nFrom: <sip:ann:pin@x.test>;tag=1\r\nTo: <sip:bob@x.test>\r\n"
                + "Call-ID: c1\r\nCSeq: \(sequence)\r\n\(more)Content-Length: 0\r\n\r\n").utf8)
    }

    @Test("SIP pairs final answers, and a slow call keeps waiting")
    func sipCall() async throws {
        let invite = sip("INVITE sip:bob:1234@x.test SIP/2.0", "1 INVITE")
        let busy = sip("SIP/2.0 486 Busy Here", "1 INVITE")
        let (transactions, flows) = try await run(
            [
                frame(invite, 5060, 5060), frame(invite, 5060, 5060),
                frame(sip("SIP/2.0 180 Ringing", "1 INVITE"), 5060, 5060, from: [10, 0, 0, 9], to: [10, 0, 0, 2]),
                frame(busy, 5060, 5060, from: [10, 0, 0, 9], to: [10, 0, 0, 2]),
                frame(busy, 5060, 5060, from: [10, 0, 0, 9], to: [10, 0, 0, 2]),
                frame(sip("ACK sip:bob@x.test SIP/2.0", "1 ACK"), 5060, 5060),
                // The other side asks with the same number.
                frame(
                    sip("OPTIONS sip:ann@x.test SIP/2.0", "1 OPTIONS"), 5060, 5060, from: [10, 0, 0, 9],
                    to: [10, 0, 0, 2]),
            ], every: 40)
        #expect(
            summary(transactions) == [
                "INVITE sip:bob:***@x.test = 486 Busy Here error", "OPTIONS sip:ann@x.test = - unanswered",
            ])
        #expect(transactions.first?.latency == .seconds(120))
        #expect(transactions.first?.bufferText(.sipFrom) == "sip:ann:***@x.test")
        #expect(transactions.last?.client.address.description == "10.0.0.9")
        #expect(flows.map(\.service) == ["sip"])
    }

    @Test("The facts of SIP are of each message, and an ACK is a minor transaction")
    func sipFacts() async throws {
        func answer(_ first: String) -> [UInt8] {
            frame(sip(first, "1 INVITE"), 5060, 5060, from: [10, 0, 0, 9], to: [10, 0, 0, 2])
        }
        let frames = [
            frame(sip("INVITE sip:bob@x.test SIP/2.0", "1 INVITE", "Subject: Hi\r\n"), 5060, 5060),
            answer("SIP/2.0 180 Ringing"), answer("SIP/2.0 200 OK"),
            frame(sip("ACK sip:bob@x.test SIP/2.0", "1 ACK"), 5060, 5060),
        ]
        let (transactions, _) = try await run(frames, minor: true)
        #expect(transactions.filter(\.isMinor).map { $0.fact("method") } == ["ACK"])
        let call = try #require(transactions.first { !$0.isMinor })
        #expect(call.facts.map(\.isFromClient) == [true, false, false])
        #expect(call.facts.map { $0["code"] } == [nil, "180", "200"])
        #expect(call.facts.map(\.time) == [.seconds(0), .seconds(1), .seconds(2)])
        #expect(call.fact("subject") == "Hi" && call.fact("callID") == "c1")
        #expect(try await run(frames).0.count == 1)
    }

    private func dhcp(_ op: UInt8, _ kind: UInt8?, _ address: [UInt8] = [0, 0, 0, 0], _ id: UInt8 = 7, wants: UInt8? = nil) -> [UInt8] {
        var bytes: [UInt8] = [op, 1, 6, 0, 0, 0, 0, id] + [UInt8](repeating: 0, count: 8) + address
        bytes += [UInt8](repeating: 0, count: 8) + [2, 0, 0x5E, 0, 0, 0xA] + [UInt8](repeating: 0, count: 202)
        return bytes + [99, 130, 83, 99] + (kind.map { [53, 1, $0] } ?? []) + (wants.map { [50, 4, 10, 0, 0, $0] } ?? []) + [12, 2, 0x70, 0x63, 255]
    }

    @Test("DHCP is paired by its number, because a broadcast has other addresses", arguments: [0, 4])
    func dhcpBroadcast(workers: Int) async throws {
        let (none, all): ([UInt8], [UInt8]) = ([0, 0, 0, 0], [255, 255, 255, 255])
        func ask(_ kind: UInt8) -> [UInt8] { frame(dhcp(1, kind), 68, 67, from: none, to: all) }
        func answer(_ kind: UInt8, _ address: [UInt8]) -> [UInt8] {
            frame(dhcp(2, kind, address), 67, 68, from: [10, 0, 0, 1], to: all)
        }
        let (transactions, flows) = try await run([
            ask(1), ask(1), answer(2, [10, 0, 0, 50]), ask(3), answer(5, [10, 0, 0, 50]), ask(3),
            answer(5, [10, 0, 0, 50]), frame(dhcp(1, 7, none, 8), 68, 67),
            // Random bytes on the port.
            frame([UInt8](repeating: 0xA5, count: 300), 68, 67, from: [10, 9, 9, 9]),
        ], workers: workers)
        #expect(
            summary(transactions) == [
                "DISCOVER 02:00:5e:00:00:0a = OFFER 10.0.0.50 ok", "REQUEST 02:00:5e:00:00:0a = ACK 10.0.0.50 ok",
                "RELEASE 02:00:5e:00:00:0a = - ok",
            ])
        #expect(transactions.first?.bufferText(.dhcpHostName) == "pc")
        #expect(transactions.first?.facts.last?["address"] == "10.0.0.50")
        #expect(transactions.first?.facts.last?["source"] == "10.0.0.1")
        #expect(transactions.last?.fact("transaction") == "8")
        #expect(transactions.first?.bufferText(.dhcpAddress) == "10.0.0.50")
        #expect(transactions.first?.server.address.description == "255.255.255.255")
        #expect(flows.filter { $0.service == nil }.count == 1)
    }

    @Test("After a refusal, DHCP asks for another address under the same number")
    func dhcpRefusal() async throws {
        let server: [UInt8] = [10, 0, 0, 1]
        func ask(_ address: UInt8) -> [UInt8] { frame(dhcp(1, 3, wants: address), 68, 67) }
        let (transactions, _) = try await run([
            ask(50), frame(dhcp(2, 6), 67, 68, from: server, to: [10, 0, 0, 2]), ask(51),
            frame(dhcp(2, 5, [10, 0, 0, 51]), 67, 68, from: server, to: [10, 0, 0, 2]),
        ])
        #expect(transactions.map(\.status) == [.error, .ok])
        #expect(transactions.last?.fact("requestedAddress") == "10.0.0.51")
    }

    private func ntp(_ first: UInt8, _ stratum: UInt8, _ source: [UInt8], origin: UInt8, sent: UInt8) -> [UInt8] {
        let zeros = [UInt8](repeating: 0, count: 7)
        var packet: [UInt8] = [first, stratum, 6, 0]
        packet += [UInt8](repeating: 0, count: 8)
        packet += source
        for last in [0, origin, 0, sent] {
            packet += zeros
            packet.append(last)
        }
        return packet
    }

    @Test("NTP pairs polls, peers and answers in parts")
    func ntpExchange() async throws {
        func reply(_ bytes: [UInt8]) -> [UInt8] { frame(bytes, 123, 123, from: [10, 0, 0, 9], to: [10, 0, 0, 2]) }
        func ask(_ bytes: [UInt8]) -> [UInt8] { frame(bytes, 123, 123) }
        let (transactions, _) = try await run([
            ask(ntp(0x23, 0, [0, 0, 0, 0], origin: 0, sent: 1)),
            ask(ntp(0x23, 0, [0, 0, 0, 0], origin: 0, sent: 2)),
            reply(ntp(0x24, 1, Array("GPS\0".utf8), origin: 2, sent: 3)),
            ask(ntp(0x23, 0, [0, 0, 0, 0], origin: 0, sent: 4)),
            reply(ntp(0xE4, 0, Array("RATE".utf8), origin: 4, sent: 5)),
            // Two peers, each of which answers with its own next message.
            ask(ntp(0x21, 2, [10, 0, 0, 1], origin: 0, sent: 6)),
            reply(ntp(0x21, 3, [10, 0, 0, 3], origin: 6, sent: 7)),
            ask([0x16, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            reply([0x16, 0xA2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4] + Array("a=1,".utf8)),
            reply([0x16, 0x82, 0, 1, 0, 0, 0, 0, 0, 4, 0, 4] + Array("b=22".utf8)),
        ])
        #expect(
            summary(transactions) == [
                "client v4 = - unanswered", "client v4 = stratum 1 GPS ok", "client v4 = kiss RATE error",
                "symmetric-active v4 = stratum 3 10.0.0.3 ok", "control READVAR = 8 bytes ok",
                "symmetric-active v4 = - unanswered",
            ])
        // The message of a peer that answers is a question too, and is there once.
        #expect(transactions.map { $0.facts.count } == [1, 2, 2, 1, 3, 1])
        #expect(transactions[1].facts.map { $0["mode"] } == ["3", "4"])
        #expect(transactions[4].facts.map { $0["hasMore"] } == ["F", "T", "F"])
    }

    @Test("CoAP knows copies, late answers and notifications")
    func coapExchange() async throws {
        func reply(_ bytes: [UInt8]) -> [UInt8] { frame(bytes, 5683, 4000, from: [10, 0, 0, 9], to: [10, 0, 0, 2]) }
        func ask(_ bytes: [UInt8]) -> [UInt8] { frame(bytes, 4000, 5683) }
        let door: [UInt8] = [0xB4] + Array("door".utf8)
        // Observe is option 6, before the path.
        let observe: [UInt8] = [0x41, 1, 0, 1, 0xAA, 0x60, 0x54] + Array("door".utf8)
        let notice: [UInt8] = [0x41, 0x45, 9, 9, 0xAA, 0x61, 5, 0xFF, 0x31]
        let (transactions, _) = try await run([
            ask(observe), ask(observe), reply([0x61, 0x45, 0, 1, 0xAA, 0x61, 4]), ask(observe),
            reply([0x61, 0x45, 0, 1, 0xAA, 0x61, 4]), reply(notice), reply(notice), ask([0x70, 0, 9, 9]),
            ask([0x41, 1, 0, 2, 0xAA] + door), reply([0x60, 0, 0, 2]), reply([0x41, 0x84, 8, 1, 0xAA]),
            ask([0x40, 0, 0, 3]), reply([0x70, 0, 0, 3]),
        ])
        #expect(
            summary(transactions) == [
                "GET /door = 2.05 Content ok", "NOTIFY /door = 2.05 Content ok", "GET /door = 4.04 Not Found error",
                "PING = RST ok",
            ])
    }

    @Test("Syslog needs a priority")
    func syslogDatagram() async throws {
        let (transactions, flows) = try await run([
            frame(Array("<34>Oct 11 22:14:15 web1 su[7]: failed".utf8), 514, 514),
            frame(Array("no priority".utf8), 514, 514, from: [10, 0, 0, 3]),
        ])
        #expect(summary(transactions) == ["auth.crit web1 su = - ok"])
        #expect(transactions.first?.bufferText(.syslogMessage) == "failed")
        #expect(Set(flows.map(\.service)) == ["syslog", nil])
    }

    @Test("Waiting requests have a limit")
    func limit() {
        var matcher = TransactionMatcher(maxPending: 2)
        let end = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 1)
        let place = MessagePlace(transport: .udp, source: end, destination: end, bytes: 1)
        let out = (0..<5).flatMap {
            matcher.observe(ProtocolMessage(type: "x", role: .request, id: "\($0)", text: "\($0)"), place, at: .zero)
        }
        #expect(out.map(\.query) == ["0", "1", "2"])
        #expect(matcher.expire(at: .zero).isEmpty)
        #expect(matcher.expire(at: .seconds(11)).count == 2)
        #expect(matcher.flush().isEmpty)
    }

    // MARK: Connections

    private static let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: 179))
    private typealias Step = (side: StreamDirection, bytes: [UInt8])

    /// Plays the steps whole, then cut into pieces of several sizes, which
    /// must not matter.
    private func play<A: ProtocolAnalyzer>(
        _ make: () -> A, _ steps: [Step], closes: Bool = true
    ) -> [Transaction] {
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

    @Test("SIP over TCP reads several messages and line breaks")
    func sipStream() {
        let ask = sip("REGISTER sip:x.test SIP/2.0", "2 REGISTER", "Authorization: Digest username=\"ann\", response=\"1\"\r\n")
        let transactions = play(
            { SIPConnectionAnalyzer(connection: Self.id) },
            [
                (.clientToServer, [13, 10, 13, 10] + ask + sip("OPTIONS sip:x.test SIP/2.0", "3 OPTIONS")),
                (.serverToClient, sip("SIP/2.0 200 OK", "3 OPTIONS") + sip("SIP/2.0 403 Forbidden", "2 REGISTER")),
            ])
        #expect(
            summary(transactions) == ["OPTIONS sip:x.test = 200 OK ok", "REGISTER sip:x.test = 403 Forbidden error"])
        #expect(transactions.last?.bufferText(.sipUser) == "ann")
        #expect(SIPConnectionAnalyzer.matchesContent(Data(ask)))
        #expect(!SIPConnectionAnalyzer.matchesContent(Data("OPTIONS * HTTP/1.1\r\n".utf8)))
    }

    @Test("Syslog over TCP reads both framings and an unfinished last line")
    func syslogStream() {
        let transactions = play(
            { SyslogConnectionAnalyzer(connection: Self.id) },
            [(.clientToServer, Array("<13>one\n13 <14>a b: two\n<15>last".utf8))])
        #expect(transactions.map(\.query) == ["user.notice -", "user.info -", "user.debug -"])
        #expect(transactions.map { $0.bufferText(.syslogMessage) } == ["one", "a b: two\n", "last"])

        var analyzer = SyslogConnectionAnalyzer(connection: Self.id)
        _ = analyzer.handle(.data(.clientToServer, Data("20 <13>lo".utf8)), at: .zero)
        _ = analyzer.handle(.gap(.clientToServer, 9), at: .zero)
        let after = analyzer.handle(.data(.clientToServer, Data("7 <13>new".utf8)), at: .zero)
        #expect(after.count == 1)
    }

    @Test("Modbus pairs answers in any order, and uses a number again")
    func modbus() {
        func message(_ id: UInt8, _ body: [UInt8]) -> [UInt8] { [0, id, 0, 0, 0, UInt8(body.count + 1), 9] + body }
        let transactions = play(
            { ModbusConnectionAnalyzer(connection: Self.id) },
            [
                (.clientToServer, message(1, [3, 0, 0, 0, 1]) + message(2, [6, 0, 1, 0, 1])),
                (.serverToClient, message(2, [0x86, 2]) + message(1, [3, 2, 0, 5])),
                (.clientToServer, message(1, [100, 1])), (.serverToClient, message(1, [100, 1])),
                (.clientToServer, message(1, [3, 0, 0, 0, 1])),
            ])
        #expect(
            summary(transactions) == [
                "WRITE_SINGLE_REGISTER unit 9 = ILLEGAL_DATA_ADDRESS error", "READ_HOLDING_REGISTERS unit 9 = OK ok",
                "FUNCTION_100 unit 9 = OK ok", "READ_HOLDING_REGISTERS unit 9 = - unanswered",
            ])
        #expect(transactions[0].facts.map { $0["function"] } == ["6", "134"])
        #expect(transactions[0].fact("exception") == "2")
        #expect(transactions[1].fact("register") == "0" && transactions[1].fact("values") == "5")
    }

    private func bgp(_ type: UInt8, _ body: [UInt8]) -> [UInt8] {
        [UInt8](repeating: 0xFF, count: 16) + [UInt8((body.count + 19) >> 8), UInt8((body.count + 19) & 0xFF), type]
            + body
    }

    @Test("A BGP notification answers the message that it is about")
    func bgpSession() {
        let open = { (host: UInt8) in self.bgp(1, [4, 0xFD, 0xE8 + host, 0, 60, 10, 0, 0, host, 0]) }
        let route = bgp(2, [0, 0, 0, 0, 8, 10, 8, 11])
        let transactions = play(
            { BGPConnectionAnalyzer(connection: Self.id) },
            [
                (.clientToServer, open(1)), (.serverToClient, open(2)), (.clientToServer, bgp(4, []) + route),
                (.serverToClient, bgp(4, [])), (.clientToServer, bgp(2, [0, 0, 0, 0])), (.clientToServer, route),
                (.serverToClient, bgp(3, [3, 1])),
            ])
        #expect(
            summary(transactions) == [
                "OPEN AS65001 10.0.0.1 = OPEN AS65002 10.0.0.2 ok", "UPDATE +2 -0 = - ok",
                "End-of-RIB ipv4-unicast = - ok",
                "UPDATE = NOTIFICATION UPDATE Message Error/Malformed Attribute List error",
            ])
        let refused = play(
            { BGPConnectionAnalyzer(connection: Self.id) },
            [(.clientToServer, open(1)), (.serverToClient, bgp(3, [6, 2, 3, 0x62, 0x79, 0x65]))])
        #expect(
            summary(refused) == [
                "OPEN AS65001 10.0.0.1 = - unanswered", "NOTIFICATION Cease/Administrative Shutdown = - error",
            ])
        #expect(refused.last?.bufferText(.bgpReason) == "bye")
        #expect(refused.last?.client.port == 179)
    }

    private func tacacs(_ type: UInt8, _ sequence: UInt8, _ body: [UInt8], clear: Bool = true) -> [UInt8] {
        [0xC0, type, sequence, clear ? 1 : 0, 0, 0, 0, 5, 0, 0, 0, UInt8(body.count)] + body
    }

    @Test("TACACS+ shows users and commands, but no passwords")
    func tacacsReadable() {
        let user = Array("ann".utf8)
        let list = ["service=shell", "cmd=username", "cmd-arg=bob", "cmd-arg=secret", "cmd-arg=hunter2"]
            .map { Array($0.utf8) }
        let request: [UInt8] =
            [6, 15, 1, 1, 3, 0, 0, UInt8(list.count)] + list.map { UInt8($0.count) } + user + list.flatMap { $0 }
        let login: [UInt8] = [1, 1, 1, 1, 0, 0, 0, 0]
        let transactions = play(
            { TACACSConnectionAnalyzer(connection: Self.id) },
            [
                (.clientToServer, tacacs(1, 1, login)), (.serverToClient, tacacs(1, 2, [4, 0, 0, 0, 0, 0])),
                (.clientToServer, tacacs(1, 3, [0, 3, 0, 0, 0] + user)),
                (.serverToClient, tacacs(1, 4, [5, 1, 0, 0, 0, 0])),
                (.clientToServer, tacacs(1, 5, [0, 7, 0, 0, 0] + Array("hunter2".utf8))),
                (.serverToClient, tacacs(1, 6, [2, 0, 0, 0, 0, 0])),
                (.clientToServer, tacacs(2, 1, request)), (.serverToClient, tacacs(2, 2, [1, 0, 0, 0, 0, 0])),
            ])
        #expect(
            summary(transactions) == ["authentication ann = fail error", "authorization ann username = pass-add ok"])
        #expect(transactions.last?.bufferText(.tacacsCommand) == "username bob secret ***")
        let text = transactions.flatMap { $0.buffers.values.map { String(decoding: $0, as: UTF8.self) } }
        #expect(!text.contains { $0.contains("hunter2") })
    }

    @Test("TACACS+ without the secret tells what was asked")
    func tacacsHidden() {
        let noise = [UInt8](repeating: 0x5A, count: 20)
        let transactions = play(
            { TACACSConnectionAnalyzer(connection: Self.id) },
            [
                (.clientToServer, tacacs(3, 1, noise, clear: false)), (.serverToClient, tacacs(3, 2, noise, clear: false)),
                (.clientToServer, tacacs(1, 1, noise, clear: false)), (.serverToClient, tacacs(1, 2, noise, clear: false)),
                (.clientToServer, tacacs(1, 3, noise, clear: false)), (.serverToClient, tacacs(1, 4, noise, clear: false)),
            ])
        #expect(summary(transactions) == ["accounting = hidden ok", "authentication = hidden ok"])
        #expect(transactions.last?.latency == .seconds(3))
    }

    @Test("Random and damaged bytes do no harm")
    func damage() {
        var seed: UInt64 = 42
        func random() -> UInt8 {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(seed >> 56)
        }
        let good: [[UInt8]] = [
            sip("INVITE sip:b@x.test SIP/2.0", "1 INVITE"), Array("20 <13>text".utf8), bgp(2, [0, 0, 0, 0, 8, 10]),
            bgp(1, [4, 0, 1, 0, 60, 10, 0, 0, 1, 0]), tacacs(1, 1, [1, 1, 1, 1, 0, 0, 0, 0]),
            [0, 1, 0, 0, 0, 6, 9, 3, 0, 0, 0, 1],
        ]
        for round in 0..<3000 {
            var bytes = good[round % good.count]
            for _ in 0..<(round % 7) { bytes[Int(random()) % bytes.count] = random() }
            let data = Data(bytes.prefix(bytes.count - Int(random()) % 3))
            func feed(_ analyzer: some ProtocolAnalyzer) {
                var analyzer = analyzer
                for side in [StreamDirection.clientToServer, .serverToClient] {
                    _ = analyzer.handle(.data(side, data), at: .zero)
                    _ = analyzer.handle(.gap(side, 3), at: .zero)
                    _ = analyzer.handle(.data(side, data), at: .zero)
                }
                _ = analyzer.handle(.closed(.finished), at: .zero)
            }
            feed(SIPConnectionAnalyzer(connection: Self.id))
            feed(SyslogConnectionAnalyzer(connection: Self.id))
            feed(ModbusConnectionAnalyzer(connection: Self.id))
            feed(BGPConnectionAnalyzer(connection: Self.id))
            feed(TACACSConnectionAnalyzer(connection: Self.id))
        }
    }
}
