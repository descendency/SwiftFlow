import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore
@testable import SwiftFlowEVE
@testable import SwiftFlowZeek

/// The hand-written formatting must give what the library formatters do.
@Suite("Rendering")
struct RenderingTests {
    private static let time = CaptureTime(
        wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .seconds(5))

    @Test("Seconds are printed as printf prints them")
    func secondsFormat() {
        var rng = SeededRNG(seed: 21)
        var values: [Double] = [
            0, 0.0000005, 0.0000015, 0.0000025, 0.9999995, 0.99999949999, 0.5, 1e-9, 1_700_000_000.123456,
            1_700_000_000.9999999, 3_999_999_999.999999, 4_000_000_000, 1e12, -0.0, -1.5, -1e-9, .infinity,
            0.0078125, 1.0000005, 2.5e-7, 5e-7,
        ]
        for _ in 0..<50_000 {
            values.append(.random(in: 0..<2_000_000_000, using: &rng))
            values.append(.random(in: 0..<10, using: &rng))
            // Halves of a microsecond, as close as a Double comes.
            values.append((Double(Int.random(in: 0..<4_000_000_000_000, using: &rng)) + 0.5) / 1e6)
            values.append(Double(Int.random(in: 0..<1 << 40, using: &rng)) / 128)
        }
        for value in values {
            var text = ""
            TSVLine.append(value, to: &text)
            let expected = String(format: "%.6f", value)
            if text != expected { Issue.record("\(value.debugDescription): \(text), not \(expected)") }
        }
    }

    @Test("EVE timestamps match the calendar")
    func timestamps() {
        var rng = SeededRNG(seed: 22)
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(identifier: "UTC")
        formatter.calendar = Calendar(identifier: .gregorian)
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss"
        var dates = [0, 951_782_399, 951_782_400, 1_709_164_800, 1_735_689_599, 4_107_542_400, -1, -86_400]
        for _ in 0..<5_000 { dates.append(.random(in: -4_000_000_000..<20_000_000_000, using: &rng)) }
        for seconds in dates {
            let expected = formatter.string(from: Date(timeIntervalSince1970: Double(seconds)))
            let text = EveRecord.timestamp(Date(timeIntervalSince1970: Double(seconds) + 0.25))
            if text != expected + ".250000+0000" { Issue.record("\(seconds): \(text), not \(expected)") }
        }
        let next = Date(timeIntervalSince1970: 1_699_999_999.9999998)
        #expect(EveRecord.timestamp(next) == "2023-11-14T22:13:20.000000+0000")
        #expect(EveRecord.timestamp(.distantPast).hasPrefix("0001"))
    }

    @Test("EVE lines are the bytes that JSONEncoder gives")
    func eveLines() throws {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        var rng = SeededRNG(seed: 23)
        let pieces = [
            "a", "/", "\"", "\\", "\n", "\r", "\t", "\u{0}", "\u{1F}", "\u{7F}", "\u{8}", "\u{C}", "é",
            "\u{2028}", "🙂", "example.com", " ", "\u{FFFD}",
        ]
        func text() -> String? {
            Bool.random(using: &rng)
                ? nil : (0..<Int.random(in: 0..<6, using: &rng)).map { _ in pieces.randomElement(using: &rng)! }.joined()
        }
        func string() -> String { text() ?? "x" }
        func number() -> Int { .random(in: -3..<5_000_000_000, using: &rng) }
        for step in 0..<4_000 {
            let payload: EveRecord.Payload
            switch step % 9 {
            case 0:
                payload = .alert(
                    EveAlert(
                        action: string(), gid: number(), signatureID: number(), rev: number(),
                        signature: text(), category: text(), severity: number()), appProto: text())
            case 1:
                payload = .http(
                    method: text(), host: text(), url: text(), userAgent: text(),
                    status: Bool.random(using: &rng) ? nil : number(), ja4h: text())
            case 2:
                payload = .dns(
                    type: string(), query: text(), qtype: text(), rcode: text(),
                    answers: (0..<Int.random(in: 0..<3, using: &rng)).map { _ in string() })
            case 3:
                payload = .tls(
                    sni: text(), version: text(), cipher: text(), ja3: text(), ja3s: text(), ja4: text(),
                    ja4s: text(), subject: text(), issuer: text(), ja4x: text())
            case 4:
                payload = .dtls(
                    sni: text(), version: text(), cipher: text(), ja3: text(), ja3s: text(), ja4: text(),
                    ja4s: text(), subject: text(), issuer: text(), ja4x: text())
            case 5:
                payload = .ssh(
                    client: text(), server: text(), hassh: text(), hasshServer: text(),
                    hostKeyAlgorithm: text(), hostKeyFingerprint: text())
            case 6:
                payload = .quic(
                    version: text(), sni: text(), alpn: text(), cipher: text(), ja4: text(), ja4s: text(),
                    cyu: text())
            case 7:
                payload = .flow(
                    state: text(), service: text(), pktsToServer: number(), pktsToClient: number(),
                    bytesToServer: number(), bytesToClient: number(), history: text(), ja4t: text(),
                    ja4ts: text())
            default:
                payload = .fileinfo(
                    fuid: string(), mimeType: text(), size: number(), md5: string(), sha256: string())
            }
            let record = EveRecord(
                timestamp: string(), communityID: text(), sourceIP: string(),
                sourcePort: Bool.random(using: &rng) ? nil : 80, destinationIP: string(),
                destinationPort: Bool.random(using: &rng) ? nil : 65535, proto: string(), payload: payload)
            let expected = String(decoding: try encoder.encode(record), as: UTF8.self)
            let line = try EveEventRenderer().jsonLine(for: record)
            if line != expected { Issue.record("\(line)\nnot\n\(expected)") }
        }
    }

    // MARK: Zeek's conventions

    private func columns(_ line: String, _ header: String) -> [String: String] {
        let names = header.split(separator: "\t").map(String.init)
        let values = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
        #expect(names.count == values.count)
        return Dictionary(uniqueKeysWithValues: zip(names, values))
    }

    private func dns(query: String?, answers: [DNSAnswer] = []) -> Transaction {
        var transaction = Transaction(
            type: "dns", transport: .udp,
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 5353),
            server: FlowEndpoint(address: IPAddress("8.8.8.8")!, port: 53),
            start: .milliseconds(1500), latency: .milliseconds(3500), status: .ok, query: query,
            response: "NOERROR, 1 answer(s)", bytesOut: 1, bytesIn: 1)
        transaction.dnsAnswers = answers
        return transaction
    }

    @Test("A Zeek line has the time its transaction began")
    func startTime() throws {
        let record = try #require(DNSLogRecord(transaction: dns(query: "A a"), time: Self.time))
        #expect(columns(record.logLine, DNSLogRecord.logHeader)["ts"] == "1699999996.500000")
    }

    @Test("Vector elements and markers in values are escaped")
    func vectors() throws {
        let answers = [
            DNSAnswer(name: "a", typeName: "TXT", rdata: "v=1, x", ttl: 60),
            DNSAnswer(name: "a", typeName: "TXT", rdata: "", ttl: 5),
        ]
        let record = try #require(
            DNSLogRecord(transaction: dns(query: "TXT a", answers: answers), time: Self.time))
        let line = columns(record.logLine, DNSLogRecord.logHeader)
        #expect(line["answers"] == "v=1\\x2c x,(empty)")
        #expect(line["TTLs"] == "60.000000,5.000000")
        #expect(tsv("(empty)") == "\\x28empty)" && tsv("-") == "\\x2d" && tsv("") == "(empty)")

        let certificate = CertificateInfo(
            subject: "", issuer: "CN=x", serial: "01", version: 3, notBeforeSeconds: -1,
            notAfterSeconds: 1, keyAlgorithm: "rsa", signatureAlgorithm: "s", keyBits: nil, sanDNS: [],
            sha1: "ab", sha256: "cd", isCA: nil, isSelfIssued: false)
        let x509 = X509LogRecord(certificate: certificate, uid: nil, date: Self.time.wallClock)
        let fields = columns(x509.logLine, X509LogRecord.logHeader)
        #expect(fields["certificate.subject"] == "(empty)")
        #expect(fields["certificate.not_valid_before"] == "-1.000000")
    }

    @Test("ICMPv6 has the names that Zeek and Suricata give it")
    func icmpv6() {
        let flow = SwiftFlow.Flow(
            start: Self.time.wallClock, uid: "C1",
            originator: FlowEndpoint(address: IPAddress("fe80::1")!),
            responder: FlowEndpoint(address: IPAddress("fe80::2")!), transport: .icmpv6, service: nil,
            duration: 0, originatorBytes: 0, responderBytes: 0, originatorPackets: 1,
            responderPackets: 0, originatorIPBytes: 0, responderIPBytes: 0, state: .attempted,
            history: "", communityID: nil, icmpType: 128, icmpCode: 0)
        #expect(ConnLogRecord(flow: flow).proto == "icmp")
        #expect(EveRecord(flow: flow).proto == "IPv6-ICMP")
    }

    @Test("A query for the DNS root names it")
    func rootQuery() throws {
        var session = DecodedSession()
        // NS of the root: no labels before the terminating zero.
        let message: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]
        var frame = PcapFixture.dnsQueryFrame()
        frame.replaceSubrange(42..., with: message)
        frame[16] = 0
        frame[17] = UInt8(20 + 8 + message.count)
        frame[38] = 0
        frame[39] = UInt8(8 + message.count)
        session.decode(PcapFixture.captured(frame))
        let sample = try #require(session.dnsSample)
        #expect(sample.message.questionSummary == "NS .")
        #expect(sample.message.queryName == ".")
    }
}
