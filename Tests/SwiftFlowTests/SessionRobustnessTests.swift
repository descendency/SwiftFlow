import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// TLS, DTLS, QUIC, DNS, HTTP/2, and SSH tracking when a session does something
/// legal but less common than one clean exchange.
@Suite("Session robustness")
struct SessionRobustnessTests {
    private static let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000)
    private static func server(_ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress("10.0.0.2")!, port: port)
    }

    private enum Step {
        case client(Data), server(Data), serverGap(Int), close
    }

    private func play(_ analyzer: some ProtocolAnalyzer, _ steps: [Step]) -> [Transaction] {
        var analyzer = analyzer
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            let event: ConnectionStreamEvent =
                switch step {
                case .client(let data): .data(.clientToServer, data)
                case .server(let data): .data(.serverToClient, data)
                case .serverGap(let count): .gap(.serverToClient, count)
                case .close: .closed(.finished)
                }
            out += analyzer.handle(event, at: .seconds(index))
        }
        return out
    }

    // MARK: - DNS

    private func dns(
        _ id: UInt16, _ question: String?, response: Bool = false, name: String? = nil
    ) -> DNSSample {
        DNSSample(
            flowKey: FlowKey(transport: .udp, between: Self.client, and: Self.server(53)),
            sourceEndpoint: response ? Self.server(53) : Self.client,
            message: DNSMessageView(
                transactionID: id, isResponse: response, questionSummary: question,
                queryName: name, responseSummary: response ? "NOERROR, 1 answer(s)" : nil,
                isError: false),
            bytes: 50)
    }

    @Test("Each copy of a query may be answered without a second transaction")
    func dnsRetransmission() {
        var tracker = DNSTransactionTracker()
        var out = tracker.observe(dns(1, "A a.example"), at: .seconds(0))
        out += tracker.observe(dns(1, "A a.example"), at: .seconds(1))
        out += tracker.observe(dns(1, "A a.example", response: true), at: .seconds(2))
        #expect(tracker.pendingCount == 0)
        out += tracker.observe(dns(1, "A a.example", response: true), at: .seconds(3))
        #expect(out.map(\.status) == [.ok])
        #expect(out.first?.latency == .seconds(2))
        // Only as many as were asked for.
        #expect(
            tracker.observe(dns(1, "A a.example", response: true), at: .seconds(4)).map(\.status)
                == [.unmatched])
        // A lost duplicate does not hide the next query with the same ID.
        _ = tracker.observe(dns(2, "A b.example"), at: .seconds(5))
        _ = tracker.observe(dns(2, "A b.example"), at: .seconds(5))
        _ = tracker.observe(dns(2, "A b.example", response: true), at: .seconds(5))
        _ = tracker.observe(dns(2, "A c.example"), at: .seconds(6))
        #expect(tracker.pendingCount == 1)
        #expect(tracker.flush(at: .seconds(7)).map(\.query) == ["A c.example"])
        #expect(tracker.pendingCount == 0)
    }

    @Test("Queries sharing an ID are told apart by their question")
    func dnsSharedID() {
        var tracker = DNSTransactionTracker()
        for question in ["A a.example", "AAAA a.example", "A b.example"] {
            #expect(tracker.observe(dns(0, question), at: .zero).isEmpty)
        }
        #expect(tracker.pendingCount == 3)
        var out = tracker.observe(dns(0, "a B.EXAMPLE", response: true), at: .seconds(1))
        out += tracker.observe(dns(0, "A a.example", response: true), at: .seconds(1))
        out += tracker.observe(dns(0, "MX a.example", response: true), at: .seconds(1))
        // An error may leave the question out.
        out += tracker.observe(dns(0, "AAAA a.example", response: true), at: .seconds(1))
        #expect(out.map(\.query) == ["A b.example", "A a.example", "MX a.example", "AAAA a.example"])
        #expect(out.map(\.status) == [.ok, .ok, .unmatched, .ok])
        _ = tracker.observe(dns(5, "A z.example"), at: .seconds(1))
        #expect(tracker.observe(dns(5, nil, response: true), at: .seconds(1)).map(\.status) == [.ok])
        #expect(tracker.pendingCount == 0)
    }

    private func dnsMessage(id: UInt8, type: UInt8, response: Bool, name: String = "a") -> Data {
        var message = Data([0, id, response ? 0x80 : 0, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        message += [UInt8(name.utf8.count)] + Array(name.utf8) + [0, 0, type, 0, 1]
        return Data([0, UInt8(message.count)]) + message
    }

    @Test(
        "DNS over TCP survives a bad message and joins a zone transfer",
        arguments: [(UInt8(252), "AXFR a"), (251, "IXFR a")])
    func dnsTCP(type: UInt8, query: String) {
        // Claims a question that is not there.
        let bad = Data([0, 12, 0, 9, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0])
        let out = play(
            DNSTCPConnectionAnalyzer(
                connection: TCPConnectionID(client: Self.client, server: Self.server(53))),
            [
                .client(bad + dnsMessage(id: 1, type: 1, response: false)),
                .server(dnsMessage(id: 1, type: 1, response: true)),
                .client(dnsMessage(id: 2, type: type, response: false)),
                .server(dnsMessage(id: 2, type: type, response: true)),
                .server(dnsMessage(id: 2, type: type, response: true)),
                .server(dnsMessage(id: 2, type: type, response: true)), .close,
            ])
        #expect(out.map(\.query) == ["A a", query])
        #expect(out.map(\.status) == [.ok, .ok])
    }

    @Test("DNS types and codes use their registered names")
    func dnsNames() {
        #expect([13, 60, 251, 256, 65280].map(DNSNames.type) == ["HINFO", "CDNSKEY", "IXFR", "URI", "TYPE65280"])
        #expect([0, 6, 23, 99].map(DNSNames.responseCode) == ["NOERROR", "YXDOMAIN", "BADCOOKIE", "RCODE-99"])
        // One pair from the wire, with YXDOMAIN in the answer.
        var answer = dnsMessage(id: 1, type: 13, response: true)
        answer[5] = 6
        let out = play(
            DNSTCPConnectionAnalyzer(
                connection: TCPConnectionID(client: Self.client, server: Self.server(53))),
            [.client(dnsMessage(id: 1, type: 13, response: false)), .server(answer), .close])
        #expect(out.map(\.query) == ["HINFO a"])
        #expect(out.map(\.response) == ["YXDOMAIN, 0 answer(s)"])
    }

    // MARK: - TLS

    private func tls() -> TLSConnectionAnalyzer {
        TLSConnectionAnalyzer(
            connection: TCPConnectionID(client: Self.client, server: Self.server(443)))
    }
    private let clientHello = Data(TLSFixture.clientHello(serverName: "a.example"))
    /// `unrecognized_name`, a warning.
    private let warning = Data([21, 3, 3, 0, 2, 1, 112])

    @Test("A warning alert fails a handshake only when nothing follows it")
    func tlsWarning() {
        let hello = Data(TLSFixture.serverHello())
        let carriedOn = play(
            tls(), [.client(clientHello), .server(warning), .server(hello), .close])
        #expect(carriedOn.map(\.status) == [.ok])
        let gaveUp = play(tls(), [.client(clientHello), .server(warning), .close])
        #expect(gaveUp.map(\.status) == [.error])
        #expect(gaveUp.first?.response == "unrecognized_name")
        // The fatal one, split between its two bytes.
        let alert = Data(TLSFixture.alertRecord())
        let split = play(
            tls(), [.client(clientHello), .server(alert.prefix(6)), .server(alert.suffix(1)), .close])
        #expect(split.map(\.response) == ["handshake_failure"])
        // An encrypted alert after ChangeCipherSpec ends a session that worked.
        let resumed = Data(
            joined(
                TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303),
                TLSFixture.changeCipherSpecRecord(), [21, 3, 3, 0, 26],
                [UInt8](repeating: 0, count: 26)))
        #expect(play(tls(), [.client(clientHello), .server(resumed), .close]).map(\.status) == [.ok])
    }

    @Test("A gap after the ServerHello does not stretch the handshake")
    func tlsGapLatency() {
        let hello = Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303))
        for ending in [[Step.serverGap(3000)], []] {
            let out = play(
                tls(), [.client(clientHello), .server(hello)] + ending + [.client(Data([1])), .close])
            #expect(out.map(\.status) == [.ok])
            #expect(out.first?.latency == .seconds(1))
        }
    }

    @Test("A handshake parses the same however it is split")
    func tlsSplits() {
        let server =
            Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303))
            + TLSFixture.certificateRecord()
        for size in [1, 3, 500, 10_000] {
            var steps = clientHello.map { Step.client(Data([$0])) }
            var rest = server[...]
            while !rest.isEmpty {
                steps.append(.server(Data(rest.prefix(size))))
                rest = rest.dropFirst(size)
            }
            let out = play(tls(), steps + [.close])
            #expect(out.count == 1)
            #expect(out.first?.certificates.count == 1)
        }
        // One handshake byte per record.
        let tiny = server.prefix(70).dropFirst(5)
        let records = tiny.reduce(into: Data()) { $0 += [22, 3, 3, 0, 1, $1] }
        let out = play(tls(), [.client(clientHello), .server(records), .close])
        #expect(out.map(\.status) == [.ok])
    }

    // MARK: - DTLS and QUIC

    private func dtls(_ message: DTLSMessageView, fromClient: Bool = true) -> DTLSSample {
        DTLSSample(
            flowKey: FlowKey(transport: .udp, between: Self.client, and: Self.server(4433)),
            sourceEndpoint: fromClient ? Self.client : Self.server(4433),
            destinationEndpoint: fromClient ? Self.server(4433) : Self.client,
            message: message, bytes: 100)
    }
    private func dtlsHello(_ sni: String, random: UInt8) -> DTLSMessageView {
        DTLSMessageView(
            clientHelloSNI: sni, clientHelloLegacyVersion: 0xFEFD, clientHelloJA3: "j",
            clientHelloJA4: "k", clientHelloRandom: Data(repeating: random, count: 32))
    }
    private let dtlsServerHello = DTLSMessageView(
        serverHelloVersionName: "DTLS 1.3", serverHelloCipherName: "c",
        serverHelloNegotiatedVersion: 0xFEFC, serverHelloJA3S: "j", serverHelloJA4S: "k")

    @Test("DTLS reports each session on the same ports, once")
    func dtlsSessions() {
        var tracker = DTLSConnectionTracker()
        var out: [Transaction] = []
        for (name, random) in [("one", UInt8(1)), ("one", 1), ("two", 2)] {
            out += tracker.observe(dtls(dtlsHello(name, random: random)), at: .zero)
            out += tracker.observe(dtls(dtlsServerHello, fromClient: false), at: .seconds(1))
            // How every session ends.
            out += tracker.observe(dtls(DTLSMessageView(hasEncryptedAlert: true)), at: .seconds(2))
        }
        out += tracker.flush(at: .seconds(3))
        #expect(out.map(\.query) == ["one", "two"])
        #expect(out.map(\.status) == [.ok, .ok])
    }

    private func quic(
        dcid: UInt8, sni: String? = nil, fromClient: Bool = true, bytes: Int = 1200
    ) -> QUICSample {
        QUICSample(
            flowKey: FlowKey(transport: .udp, between: Self.client, and: Self.server(443)),
            sourceEndpoint: fromClient ? Self.client : Self.server(443),
            destinationEndpoint: fromClient ? Self.server(443) : Self.client,
            message: QUICMessageView(
                version: 1, versionName: "QUIC v1", destinationConnectionID: "", sourceConnectionID: "",
                serverName: sni, destinationConnectionIDBytes: Data([dcid]),
                cryptoFragments: sni == nil ? [] : [QUICCryptoSlice(offset: 0, data: Data([1]))]),
            bytes: bytes)
    }

    @Test("A QUIC client that nobody answered is unanswered")
    func quicUnanswered() {
        var tracker = QUICConnectionTracker()
        _ = tracker.observe(quic(dcid: 1, sni: "a"), at: .zero)
        #expect(tracker.flush(at: .zero).map(\.status) == [.unanswered])
        // Answered with something that could not be read.
        _ = tracker.observe(quic(dcid: 1, sni: "a"), at: .zero)
        _ = tracker.observe(quic(dcid: 1, fromClient: false), at: .zero)
        #expect(tracker.flush(at: .zero).map(\.status) == [.ok])
    }

    @Test("Bytes arriving in any order are joined without trusting offsets for memory")
    func sparseBuffer() {
        var generator = SystemRandomNumberGenerator()
        for _ in 0..<300 {
            let whole = (0..<Int.random(in: 1...60)).map { _ in UInt8.random(in: 0...255) }
            var buffer = SparseBuffer()
            var received = [Bool](repeating: false, count: whole.count)
            while received.contains(false) {
                let start = Int.random(in: 0..<whole.count, using: &generator)
                let end = min(whole.count, start + Int.random(in: 0...12, using: &generator))
                buffer.insert(Data(whole[start..<end]), at: start)
                for index in start..<end { received[index] = true }
                let prefix = received.prefix { $0 }.count
                #expect(buffer.prefix == Array(whole.prefix(prefix)))
                #expect(buffer.count == received.count { $0 })
            }
        }
        var sparse = SparseBuffer()
        sparse.insert(Data([1]), at: 1 << 40)
        #expect(sparse.count == 1)
        #expect(sparse.prefix.isEmpty)
    }

    // MARK: - HTTP/2

    private func frame(_ type: UInt8, _ flags: UInt8, _ stream: UInt32, _ payload: Data) -> Data {
        let count = payload.count
        return Data([UInt8(count >> 16), UInt8(count >> 8 & 255), UInt8(count & 255), type, flags])
            + withUnsafeBytes(of: stream.bigEndian) { Data($0) } + payload
    }
    /// Header fields as literals, added to the dynamic table if `indexed`.
    private func block(_ fields: [(String, String)], indexed: Bool = false) -> Data {
        fields.reduce(into: Data()) { out, field in
            out.append(indexed ? 0x40 : 0)
            for text in [field.0, field.1] {
                // A length of 127 or more continues in more bytes.
                var length = text.utf8.count
                if length < 127 {
                    out.append(UInt8(length))
                } else {
                    out.append(127)
                    length -= 127
                    while length >= 128 {
                        out.append(UInt8(length & 127 | 128))
                        length >>= 7
                    }
                    out.append(UInt8(length))
                }
                out += Data(text.utf8)
            }
        }
    }
    private func request(_ stream: UInt32, _ path: String, end: Bool = true) -> Data {
        frame(1, end ? 5 : 4, stream, block([(":method", "GET"), (":path", path)]))
    }
    private func response(_ stream: UInt32, end: Bool = true) -> Data {
        frame(1, end ? 5 : 4, stream, block([(":status", "200")]))
    }
    private let preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    private func h2() -> HTTP2ConnectionAnalyzer {
        HTTP2ConnectionAnalyzer(
            connection: TCPConnectionID(client: Self.client, server: Self.server(80)))
    }

    @Test("Pushed requests are decoded, paired, and keep header compression in step")
    func http2Push() {
        let promise = frame(
            5, 4, 1,
            Data([0, 0, 0, 2])
                + block([(":method", "GET"), (":path", "/pushed"), ("x-a", "1")], indexed: true))
        // Refers to entry 62, the newest of the table that the promise filled.
        // (0x80 | 62, which Swift 6.1 takes for an Int.)
        let newest: [UInt8] = [0xBE]
        let answer = frame(1, 5, 1, block([(":status", "200")]) + newest)
        let out = play(
            h2(),
            [.client(preface + request(1, "/a")), .server(promise), .server(answer), .server(response(2)), .close])
        #expect(out.map(\.query) == ["GET /a", "GET /pushed"])
        #expect(out.map(\.status) == [.ok, .ok])
    }

    @Test("A stream that ended does not come back")
    func http2Cancelled() {
        let cancel = frame(3, 0, 1, Data([0, 0, 0, 8]))
        let out = play(
            h2(),
            [
                .client(preface + request(1, "/a")), .client(cancel),
                .server(response(1, end: false)), .server(frame(0, 1, 1, Data("late".utf8))),
                .client(request(3, "/b")), .server(response(3)), .close,
            ])
        #expect(out.map(\.query) == ["GET /a", "GET /b"])
        #expect(out.map(\.status) == [.error, .ok])
    }

    @Test("Bodies that did not finish are files without a hash")
    func http2PartialBodies() {
        let part = frame(0, 0, 1, Data("part".utf8))
        let out = play(
            h2(),
            [
                .client(preface + request(1, "/up", end: false)), .client(part), .server(response(1)),
                .client(request(3, "/down")), .server(response(3, end: false)),
                .server(frame(0, 0, 3, Data("part".utf8))), .close,
            ])
        #expect(out.map(\.query) == ["GET /up", "GET /down"])
        #expect(out.allSatisfy { $0.files.count == 1 && $0.files[0].missingBytes == 0 && $0.files[0].sha256.isEmpty })
    }

    @Test("Streams dropped to stay within the limit are still reported")
    func http2Eviction() {
        let requests = (0..<1030).map { request(UInt32($0 * 2 + 1), "/\($0)") }
        let out = play(h2(), [.client(preface)] + requests.map { .client($0) } + [.close])
        #expect(out.count == 1030)
        #expect(Set(out.compactMap(\.query)).count == 1030)
    }

    @Test("One header block cannot expand without limit")
    func http2HeaderExpansion() {
        let value = String(repeating: "v", count: 3900)
        let first = frame(1, 5, 1, block([(":method", "GET"), (":path", "/"), ("cookie", value)], indexed: true))
        let bomb = frame(
            1, 5, 3, block([(":method", "GET"), (":path", "/b")]) + Data(repeating: 0x80 | 62, count: 500))
        let out = play(h2(), [.client(preface + first), .client(bomb), .close])
        #expect(out.count == 2)
        #expect(out.allSatisfy { ($0.buffers[.httpHeader]?.count ?? 0) <= 70_000 })
        #expect(out.allSatisfy { ($0.buffers[.httpCookie]?.count ?? 0) <= 70_000 })
        #expect((out.last?.buffers[.httpCookie]?.count ?? 0) >= 3900)
    }

    // MARK: - SSH

    @Test("JA4SSH keeps client and server apart when joining midway")
    func ja4sshMidstream() {
        func fingerprint(serverFirst: Bool) -> [String] {
            var tracker = JA4SSHTracker()
            let key = FlowKey(transport: .tcp, between: Self.client, and: Self.server(22))
            for index in 0..<20 {
                let fromServer = (index % 2 == 0) == serverFirst
                _ = tracker.observe(
                    FlowPacket(
                        key: key,
                        source: fromServer ? Self.server(22) : Self.client,
                        destination: fromServer ? Self.client : Self.server(22),
                        transport: .tcp, ipBytes: 100, payloadBytes: fromServer ? 76 : 36,
                        syn: false, ack: true, fin: false, rst: false,
                        timestamp: Date(timeIntervalSince1970: Double(index))))
            }
            return tracker.finish(key: key)
        }
        #expect(fingerprint(serverFirst: true) == fingerprint(serverFirst: false))
    }
}
