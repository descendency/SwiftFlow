import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// Remote desktops over TCP and UDP.
@Suite("Remote desktops")
struct RDPAnalyzerTests {
    private static let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49200),
        server: FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 3389))

    // MARK: Messages

    private func le16(_ value: Int) -> Data { Data([UInt8(value & 0xFF), UInt8(value >> 8 & 0xFF)]) }
    private func le32(_ value: Int) -> Data { le16(value & 0xFFFF) + le16(value >> 16) }
    private func join(_ parts: [Data]) -> Data { parts.reduce(Data(), +) }
    private func utf16(_ text: String, _ size: Int) -> Data {
        let bytes = Data(text.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] })
        return bytes + Data(count: size - bytes.count)
    }
    private func hex(_ digits: String) -> Data {
        let values = digits.compactMap(\.hexDigitValue)
        return Data(stride(from: 0, to: values.count, by: 2).map { UInt8(values[$0] << 4 | values[$0 + 1]) })
    }
    private func tpkt(_ body: Data) -> Data { Data([3, 0, UInt8((body.count + 4) >> 8), UInt8((body.count + 4) & 0xFF)]) + body }
    private func ber(_ tag: [UInt8], _ content: Data) -> Data {
        Data(tag + [0x82, UInt8(content.count >> 8), UInt8(content.count & 0xFF)]) + content
    }
    private func per(_ count: Int) -> Data { Data([UInt8(0x80 | count >> 8), UInt8(count & 0xFF)]) }
    private func block(_ type: Int, _ content: Data) -> Data { le16(type) + le16(content.count + 4) + content }
    private var domain: Data { hex("3019 020122 020102 020100 020101 020100 020101 0202ffff 020102") }

    private func request(_ cookie: String?, _ protocols: Int) -> Data {
        let line = Data((cookie.map { "Cookie: mstshash=\($0)\r\n" } ?? "").utf8)
        return tpkt(join([Data([UInt8(14 + line.count)]), hex("e00000000000"), line, hex("01000800"), le32(protocols)]))
    }
    private func confirm(_ selected: Int) -> Data { hex("03000013 0ed00000123400 02000800") + le32(selected) }
    private func refusal(_ code: Int) -> Data { hex("03000013 0ed00000123400 03000800") + le32(code) }
    private var clientSettings: Data {
        let core = join([
            le32(0x80004), le16(1280), le16(1024), le16(0xCA01), le16(0xAA03), le32(0x407), le32(19045),
            utf16("DESK-7", 32), le32(4), le32(0), le32(12), Data(count: 64), le16(0xCA01), le16(1), le32(0),
            le16(24), le16(7), le16(3), utf16("69712-783", 64),
        ])
        let channels = join([le32(2), Data("rdpdr\0\0\0".utf8), le32(0x80800000), Data("cliprdr\0".utf8), le32(0xC0A00000)])
        let blocks = block(0xC001, core) + block(0xC003, channels)
        let request = join([hex("0008 0010 0001 c000 44756361"), per(blocks.count), blocks])
        let user = join([hex("0005 0014 7c00 01"), per(request.count), request])
        let fields = join([hex("040101 040101 0101ff"), domain, domain, domain, ber([4], user)])
        return tpkt(hex("02f080") + ber([0x7F, 0x65], fields))
    }
    private func serverSettings(_ security: Data, result: UInt8 = 0) -> Data {
        let blocks = block(0x0C01, le32(0x80004)) + block(0x0C02, security)
        let answer = join([hex("14 760a 0101 00 01 c000 4d63446e"), per(blocks.count), blocks])
        let user = join([hex("0005 0014 7c00 01"), per(answer.count), answer])
        return tpkt(hex("02f080") + ber([0x7F, 0x66], join([Data([0x0A, 1, result]), hex("020100"), domain, ber([4], user)])))
    }
    private var ownEncryption: Data {
        let key = join([Data("RSA1".utf8), le32(72), le32(512), le32(63), le32(65537), Data(count: 72)])
        let certificate = join([le32(1), le32(1), le32(1), le16(6), le16(key.count), key, le16(8), le16(72), Data(count: 72)])
        return join([le32(2), le32(3), le32(32), le32(certificate.count), Data(count: 32), certificate])
    }
    private var user: Data {
        let texts = ["CORP", "ann", "secret", "", ""]
        let info = join([le16(0x40), le16(0), le32(0), le32(0x1B)] + texts.map { le16($0.count * 2) } + texts.map { utf16($0, $0.count * 2 + 2) })
        return tpkt(join([hex("02f080 64 0006 03eb 70"), per(info.count), info]))
    }

    // MARK: Over TCP

    private func run(_ analyzer: inout RDPConnectionAnalyzer, _ data: [(StreamDirection, Data)], from second: Int = 0) -> [Transaction] {
        data.enumerated().flatMap { analyzer.handle(.data($1.0, $1.1), at: .seconds(second + $0)) }
    }

    @Test("RDP's own encryption: the settings of both sides, and nothing after them")
    func standard() throws {
        var analyzer = RDPConnectionAnalyzer(connection: Self.id)
        let settings = clientSettings
        // The messages come in pieces.
        var out = run(
            &analyzer,
            [
                (.clientToServer, request("ann", 0)), (.serverToClient, confirm(0)),
                (.clientToServer, settings.prefix(100)), (.clientToServer, settings.dropFirst(100)),
                (.serverToClient, serverSettings(ownEncryption) + Data([3, 0, 0, 9])),
            ])
        out += run(&analyzer, [(.clientToServer, Data(repeating: 9, count: 300))])
        out += analyzer.handle(.closed(.finished), at: .seconds(9))
        let record = try #require(out.first)
        #expect(out.count == 1)
        #expect((record.type, record.query, record.response, record.status) == ("rdp", "CONNECT ann", "RDP", .ok))
        #expect(record.latency == .seconds(1))
        #expect(record.bufferText(.rdpClientName) == "DESK-7")
        #expect(record.bufferText(.rdpClientBuild) == "19045")
        #expect(record.bufferText(.rdpEncryption) == "128bit high")
        #expect(record.details["channel"] == ["rdpdr", "cliprdr"])
        #expect(record.details["certificate"] == ["proprietary"])
        let facts = ["security", "build", "keyboard", "width", "height", "depth", "product", "level", "method", "result", "certificates", "certificateType"]
        #expect(facts.map { record.fact($0) ?? "-" } == ["0", "19045", "1031", "1280", "1024", "32", "69712-783", "3", "2", "0", "1", "1"])
        #expect(record.bytesOut == request("ann", 0).count + settings.count)
    }

    @Test("Refusals, silence, and another protocol on the port")
    func failures() {
        func only(_ data: [(StreamDirection, Data)]) -> [String] {
            var analyzer = RDPConnectionAnalyzer(connection: Self.id)
            let out = run(&analyzer, data) + analyzer.handle(.closed(.finished), at: .seconds(9))
            return out.map { "\($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" }
        }
        #expect(only([(.clientToServer, request(nil, 0)), (.serverToClient, refusal(5))]) == ["CONNECT = HYBRID_REQUIRED_BY_SERVER error"])
        #expect(only([(.clientToServer, request("a", 3))]) == ["CONNECT a = - unanswered"])
        #expect(only([(.serverToClient, confirm(2))]) == ["- = HYBRID unmatched"])
        #expect(only([(.clientToServer, Data("GET / HTTP/1.1\r\n\r\n".utf8)), (.serverToClient, Data("HTTP/1.1 400 no\r\n\r\n".utf8))]).isEmpty)
        #expect(
            only([
                (.clientToServer, request("a", 0)), (.serverToClient, confirm(0)), (.clientToServer, clientSettings),
                (.serverToClient, serverSettings(le32(0) + le32(0), result: 15)),
            ]) == ["CONNECT a = user-rejected error"])
        // Connection without an end: the settings stay known.
        #expect(
            only([(.clientToServer, request("a", 0)), (.serverToClient, confirm(0)), (.clientToServer, clientSettings)])
                == ["CONNECT a = RDP ok"])
    }

    @Test("TLS follows, also if the answer that leads to it was lost")
    func upgrade() {
        let hello = Data(TLSFixture.clientHello(serverName: "desk.test"))
        for isLost in [false, true] {
            var analyzer = RDPConnectionAnalyzer(connection: Self.id)
            var out = run(&analyzer, [(.clientToServer, request("ann", 3))])
            out += isLost ? analyzer.handle(.gap(.serverToClient, 19), at: .zero) : run(&analyzer, [(.serverToClient, confirm(2))])
            out += run(&analyzer, [(.clientToServer, hello), (.serverToClient, Data(TLSFixture.serverHello()))], from: 2)
            out += analyzer.handle(.closed(.finished), at: .seconds(9))
            #expect(Set(out.map(\.type)) == ["rdp", "tls"])
            #expect(out.count == 2)
            #expect(out.first { $0.type == "rdp" }?.response == (isLost ? nil : "HYBRID"))
            #expect(out.first { $0.type == "tls" }?.bufferText(.tlsSni) == "desk.test")
        }
    }

    /// What `contents` of TLS lead to, if a key log opens it.
    private func inside(_ selected: Int, _ data: [(StreamDirection, Data)]) -> [Transaction] {
        var analyzer = RDPConnectionAnalyzer(connection: Self.id, keyLog: SSLKeyLog.parse(""))
        var out = run(&analyzer, [(.clientToServer, request("ann", 11)), (.serverToClient, confirm(selected))])
        #expect(out.isEmpty)
        for (side, bytes) in data { out += analyzer.read(.data(side, bytes), at: .seconds(3)) }
        return out + analyzer.read(.closed(.finished), at: .seconds(9))
    }

    @Test("Inside TLS: the login, the settings and the user")
    func decrypted() throws {
        let token = hex("3012 a003020106 a10b 3009 3007 a005 0403 010203")
        let credentials = hex("3009 a003020106 a2020400")
        let none = serverSettings(le32(0) + le32(0))
        let all: [(StreamDirection, Data)] = [
            (.clientToServer, token), (.serverToClient, token), (.clientToServer, credentials),
            (.serverToClient, Data(count: 4)), (.clientToServer, clientSettings), (.serverToClient, none), (.clientToServer, user),
        ]
        let out = inside(8, all)
        let record = try #require(out.first)
        #expect(out.count == 1)
        #expect((record.response, record.status) == ("HYBRID_EX", .ok))
        #expect(record.bufferText(.rdpUser) == "CORP\\ann")
        #expect(record.bufferText(.rdpClientName) == "DESK-7")
        #expect(record.bufferText(.rdpEncryption) == nil)
        #expect(record.details["login"] == ["password", "automatic"])
        #expect(!String(describing: record).contains("secret"))

        let failed = inside(2, [(.clientToServer, token), (.serverToClient, hex("300e a003020106 a4070205 00c000006d"))])
        #expect(failed.map(\.response) == ["STATUS_LOGON_FAILURE"])
        #expect(failed.map(\.status) == [.error])
        let denied = inside(8, [(.clientToServer, credentials), (.serverToClient, Data([5, 0, 0, 0]))])
        #expect(denied.map(\.response) == ["ACCESS_DENIED"])
        // Without CredSSP.
        #expect(inside(1, Array(all.suffix(3))).first?.bufferText(.rdpUser) == "CORP\\ann")
    }

    @Test("Found on other ports by its request alone")
    func ports() {
        #expect(RDPConnectionAnalyzer.claims(request("ann", 3)))
        #expect(RDPConnectionAnalyzer.claims(request(nil, 3)))
        #expect(!RDPConnectionAnalyzer.claims(hex("03000016 11e00000000100 c1020100c2020102c0010a")))
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(RDPConnectionAnalyzer.self)
        let id = TCPConnectionID(client: Self.id.client, server: FlowEndpoint(address: Self.id.server.address, port: 80))
        var out = registry.observe(.opened(id), at: .zero)
        out += registry.observe(.data(id, .clientToServer, request("ann", 3)), at: .zero)
        out += registry.observe(.data(id, .serverToClient, refusal(1)), at: .seconds(1))
        #expect(out.map(\.response) == ["SSL_REQUIRED_BY_SERVER"])
    }

    @Test("Hostile bytes end in at most one record")
    func hostile() {
        var seed: UInt64 = 7
        func next() -> Int {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int(seed >> 40)
        }
        let messages = [request("ann", 3), confirm(0), clientSettings, serverSettings(ownEncryption), user]
        for _ in 0..<2000 {
            var analyzer = RDPConnectionAnalyzer(connection: Self.id)
            var out: [Transaction] = []
            for _ in 0..<8 {
                var bytes = messages[next() % messages.count]
                for _ in 0..<(next() % 4) { bytes[next() % bytes.count] = UInt8(next() & 0xFF) }
                let side: StreamDirection = next() % 2 == 0 ? .clientToServer : .serverToClient
                out += analyzer.handle(.data(side, bytes.prefix(next() % 8 == 0 ? next() % bytes.count : bytes.count)), at: .zero)
            }
            out += analyzer.handle(.closed(.finished), at: .zero)
            #expect(out.filter { $0.type == "rdp" }.count <= 1)
        }
    }

    // MARK: Over UDP

    private func frame(_ payload: Data, fromServer: Bool = false) -> [UInt8] {
        func be(_ value: Int) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
        let ports = fromServer ? be(3389) + be(50000) : be(50000) + be(3389)
        let udp: [UInt8] = joined(ports, be(payload.count + 8), [0, 0], [UInt8](payload))
        let (client, server): ([UInt8], [UInt8]) = ([10, 0, 0, 2], [10, 0, 0, 9])
        var ip: [UInt8] = joined([0x45, 0], be(udp.count + 20), [0, 0, 0x40, 0, 64, 17, 0, 0])
        ip += fromServer ? server + client : client + server
        ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
        return [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + udp
    }
    private func records(_ frames: [[UInt8]]) async throws -> ([Transaction], [SwiftFlowCore.Flow]) {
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
        var registry = AnalyzerRegistry()
        registry.register(RDPConnectionAnalyzer.self)
        _ = try await FlowEngine(analyzers: registry).run(replay(frames, every: 1), bus: bus)
        return (box.transactions, box.flows)
    }

    @Test("A connection is named once the server answers")
    func service() async throws {
        let (ask, answer) = ([UInt8](request("ann", 3)), [UInt8](confirm(0)))
        func frame(_ seq: UInt32, _ ack: UInt32, _ flags: PcapFixture.TCPFlags, _ payload: [UInt8] = [], fromServer: Bool = false) -> [UInt8] {
            PcapFixture.tcpFrame(fromClient: !fromServer, seq: seq, ack: ack, flags: flags, payload: payload)
        }
        let start = [frame(1, 0, .init(syn: true)), frame(7, 2, .init(syn: true, ack: true), fromServer: true), frame(2, 8, .init(ack: true, psh: true), ask)]
        let end = UInt32(2 + ask.count)
        let silent = try await records(start + [frame(8, end, .init(ack: true, rst: true), fromServer: true)])
        #expect(silent.0.map(\.status) == [.unanswered])
        // Only the port suggests a service.
        #expect(silent.1.map(\.service) == ["http"])
        #expect(silent.0.first?.communityID != nil)
        let open = try await records(start + [frame(8, end, .init(ack: true, psh: true), answer, fromServer: true)])
        #expect(open.0.map(\.type) == ["rdp"])
        #expect(open.1.map(\.service) == ["rdp"])
    }

    @Test("RDP over UDP is named once the server answers")
    func datagrams() async throws {
        let syn = hex("ffffffff 0040 1001 00000007 04d0 04d0 0001 0101")
        let request = frame(syn + Data(count: 1232 - syn.count))
        let silent = try await records([request, request, request])
        #expect(silent.0.map(\.status) == [.unanswered])
        #expect(silent.0.map(\.query) == ["SYN v3"])
        #expect(silent.1.map(\.service) == [nil])

        let synAck = hex("00000007 0040 1005 00000009 04d0 04d0 0001 0002")
        let answer = frame(synAck + Data(count: 1232 - synAck.count), fromServer: true)
        let open = try await records([request, answer, answer, frame(hex("00000009 0040 0004 0000 0000"))])
        #expect(open.0.map(\.response) == ["SYN-ACK v2"])
        #expect(open.1.map(\.service) == ["rdpeudp"])
        #expect(try await records([answer]).1.map(\.service) == [nil])
    }
}
