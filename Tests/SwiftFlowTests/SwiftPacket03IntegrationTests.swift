import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow
@testable import SwiftFlowEVE
@testable import SwiftFlowZeek

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Integration tests for SwiftPacket 0.3.0 capabilities wired into SwiftFlow:
/// QUIC v1 Initial decryption, DNS-over-TCP framing + EDNS0 extended rcodes,
/// TLS HelloRetryRequest + structured TLSAlert, ICMP/SCTP checksum weirds,
/// IPv6 extension headers + 6in4 tunnels, and multi-interface pcapng filtering.
@Suite("SwiftPacket 0.3 integration")
struct SwiftPacket03IntegrationTests {

    // MARK: - QUIC v1 Initial fixture (RFC 9001)

    /// Minimal FIPS-197 AES-128 single-block encryption for crafting a valid
    /// RFC 9001 QUIC Initial header-protection mask in tests.
    private static func aes128ECB(block: [UInt8], key: [UInt8]) -> [UInt8] {
        let sbox: [UInt8] = [
            0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
            0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
            0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
            0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
            0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
            0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
            0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
            0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
            0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
            0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
            0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
            0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
            0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
            0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
            0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
            0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
        ]
        let rcon: [UInt8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
        func xtime(_ x: UInt8) -> UInt8 { (x & 0x80) != 0 ? ((x << 1) ^ 0x1B) : (x << 1) }

        var rk = [UInt8](repeating: 0, count: 176)
        for i in 0..<16 { rk[i] = key[i] }
        for round in 1...10 {
            let prev = (round - 1) * 16, cur = round * 16
            rk[cur] = rk[prev] ^ sbox[Int(rk[prev + 13])] ^ rcon[round - 1]
            rk[cur + 1] = rk[prev + 1] ^ sbox[Int(rk[prev + 14])]
            rk[cur + 2] = rk[prev + 2] ^ sbox[Int(rk[prev + 15])]
            rk[cur + 3] = rk[prev + 3] ^ sbox[Int(rk[prev + 12])]
            for j in 4..<16 { rk[cur + j] = rk[prev + j] ^ rk[cur + j - 4] }
        }
        var s = block
        for i in 0..<16 { s[i] ^= rk[i] }
        for round in 1...10 {
            for i in 0..<16 { s[i] = sbox[Int(s[i])] }
            let t1 = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t1
            let t2 = s[2]; let t6 = s[6]; s[2] = s[10]; s[6] = s[14]; s[10] = t2; s[14] = t6
            let t15 = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t15
            if round < 10 {
                for c in 0..<4 {
                    let i = c * 4
                    let a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3]
                    let u = a0 ^ a1 ^ a2 ^ a3
                    s[i] = a0 ^ u ^ xtime(a0 ^ a1)
                    s[i + 1] = a1 ^ u ^ xtime(a1 ^ a2)
                    s[i + 2] = a2 ^ u ^ xtime(a2 ^ a3)
                    s[i + 3] = a3 ^ u ^ xtime(a3 ^ a0)
                }
            }
            let base = round * 16
            for i in 0..<16 { s[i] ^= rk[base + i] }
        }
        return s
    }

    private static func hkdfExpandLabel(prk: Data, label: String, length: Int) -> Data {
        let fullLabel = Array(("tls13 " + label).utf8)
        var info = Data()
        info.append(UInt8((length >> 8) & 0xFF))
        info.append(UInt8(length & 0xFF))
        info.append(UInt8(fullLabel.count))
        info.append(contentsOf: fullLabel)
        info.append(0)
        info.append(1)
        let mac = HMAC<SHA256>.authenticationCode(for: info, using: SymmetricKey(data: prk))
        return Data(mac.prefix(length))
    }

    private static func quicV1InitialFrame(serverName: String, alpn: String = "h3") throws -> [UInt8] {
        // Build TLS 1.3 ClientHello handshake message (with SNI, ALPN, supported_versions=1.3).
        var body: [UInt8] = [0x03, 0x03]  // legacy_version
        body += [UInt8](repeating: 0, count: 32)  // random
        body.append(0)  // session id len
        body += [0x00, 0x02, 0x13, 0x01]  // cipher suite TLS_AES_128_GCM_SHA256
        body += [0x01, 0x00]  // null compression

        var ext: [UInt8] = []
        // SNI extension (0x0000)
        let host = Array(serverName.utf8)
        let sniListLen = 3 + host.count
        let sniExtLen = 2 + sniListLen
        ext += [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)]
        ext += [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF), 0x00, UInt8(host.count >> 8), UInt8(host.count & 0xFF)]
        ext += host
        // ALPN extension (0x0010)
        let alpnBytes = Array(alpn.utf8)
        let alpnListLen = 1 + alpnBytes.count
        let alpnExtLen = 2 + alpnListLen
        ext += [0x00, 0x10, UInt8(alpnExtLen >> 8), UInt8(alpnExtLen & 0xFF)]
        ext += [UInt8(alpnListLen >> 8), UInt8(alpnListLen & 0xFF), UInt8(alpnBytes.count)]
        ext += alpnBytes
        // supported_versions (0x002B) = TLS 1.3 (0x0304)
        ext += [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]

        body += [UInt8(ext.count >> 8), UInt8(ext.count & 0xFF)]
        body += ext

        var chHandshake: [UInt8] = [
            0x01,
            UInt8((body.count >> 16) & 0xFF),
            UInt8((body.count >> 8) & 0xFF),
            UInt8(body.count & 0xFF),
        ]
        chHandshake += body

        var plaintext = Data([0x06, 0x00])  // CRYPTO frame, offset 0
        plaintext.append(UInt8(0x40 | ((chHandshake.count >> 8) & 0x3F)))
        plaintext.append(UInt8(chHandshake.count & 0xFF))
        plaintext.append(contentsOf: chHandshake)
        plaintext.append(Data(repeating: 0, count: 32))

        let dcid = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let scid = Data([0x01, 0x02, 0x03, 0x04])
        let v1Salt = Data([
            0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17,
            0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD, 0xCC, 0xBB, 0x7F, 0x0A,
        ])
        let initialPRK = HKDF<SHA256>.extract(inputKeyMaterial: SymmetricKey(data: dcid), salt: v1Salt)
        let clientIn = hkdfExpandLabel(
            prk: initialPRK.withUnsafeBytes { Data($0) }, label: "client in", length: 32)
        let key = hkdfExpandLabel(prk: clientIn, label: "quic key", length: 16)
        let iv = hkdfExpandLabel(prk: clientIn, label: "quic iv", length: 12)
        let hp = hkdfExpandLabel(prk: clientIn, label: "quic hp", length: 16)

        let pn: UInt32 = 1
        let pnBytes: [UInt8] = [0x00, 0x00, 0x00, UInt8(pn)]
        let payloadLength = pnBytes.count + plaintext.count + 16

        var header = Data([0xC3, 0x00, 0x00, 0x00, 0x01])
        header.append(UInt8(dcid.count))
        header.append(dcid)
        header.append(UInt8(scid.count))
        header.append(scid)
        header.append(0x00)
        header.append(UInt8(0x40 | ((payloadLength >> 8) & 0x3F)))
        header.append(UInt8(payloadLength & 0xFF))
        let pnOffset = header.count
        header.append(contentsOf: pnBytes)

        var nonceBytes = Array(iv)
        nonceBytes[11] ^= UInt8(pn)
        let sealed = try AES.GCM.seal(
            plaintext, using: SymmetricKey(data: key),
            nonce: try AES.GCM.Nonce(data: nonceBytes), authenticating: header)
        let ctAndTag = sealed.ciphertext + sealed.tag

        let mask = aes128ECB(block: Array(ctAndTag.prefix(16)), key: Array(hp))
        var protectedHeader = Array(header)
        protectedHeader[0] ^= (mask[0] & 0x0F)
        for i in 0..<4 { protectedHeader[pnOffset + i] ^= mask[1 + i] }

        let quicPayload = Data(protectedHeader) + ctAndTag
        let wire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])!,
                    source: MACAddress([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])!,
                    etherType: .ipv4),
                IPv4(
                    proto: .udp,
                    sourceAddress: IPv4Address(10, 0, 0, 2),
                    destinationAddress: IPv4Address(93, 184, 216, 34)),
                UDP(sourcePort: 54321, destinationPort: 443),
                Payload(quicPayload),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        return Array(wire)
    }

    @Test("QUIC v1 Initial flows end-to-end through FlowEngine, Zeek quic.log, and EVE quic")
    func quicEndToEnd() async throws {
        let initial = try Self.quicV1InitialFrame(serverName: "quic.example.com", alpn: "h3")

        // Verify DecodedSession extracts the QUIC sample from the single decode.
        var session = DecodedSession()
        session.decode(PcapFixture.captured(initial))
        let sample = try #require(session.quicSample)
        #expect(sample.message.versionName == "QUIC v1")
        #expect(sample.message.serverName == "quic.example.com")
        #expect(sample.message.alpnProtocols == ["h3"])
        #expect(sample.message.ja4?.hasPrefix("q13d") == true)

        // Feed the same Initial twice (retransmission) through FlowEngine.
        final class Sink: @unchecked Sendable { var events: [FlowEvent] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }

        let engine = FlowEngine(analyzers: AnalyzerRegistry())
        let summary = try await engine.run(replay([initial, initial]), bus: bus)

        #expect(summary.transactions == 1)  // retransmission deduplicated
        let txTuple = try #require(sink.events.compactMap {
            if case .transaction(let t, let at) = $0 { (t, at) } else { nil }
        }.first)
        let tx = txTuple.0
        #expect(tx.type == "quic")
        #expect(tx.transport == .udp)
        #expect(tx.bufferText(.tlsSni) == "quic.example.com")
        #expect(tx.bufferText(.tlsAlpn) == "h3")
        #expect(tx.bufferText(.tlsJa4)?.hasPrefix("q13d") == true)

        let flow = try #require(sink.events.compactMap {
            if case .flow(let f) = $0 { f } else { nil }
        }.first)
        #expect(flow.service == "quic")
        #expect(tx.uid == flow.uid)
        #expect(tx.communityID == flow.communityID)

        // Zeek quic.log rendering.
        let zeek = ZeekEventRenderer()
        let zeekLines = zeek.lines(for: .transaction(tx, txTuple.1))
        #expect(zeekLines.count == 1)
        #expect(zeekLines[0].log == "quic")
        #expect(zeekLines[0].line.contains("quic.example.com"))
        #expect(zeekLines[0].line.contains("q13d"))
        let headerCols = try #require(ZeekEventRenderer.header(for: "quic")).split(separator: "\t").count
        #expect(zeekLines[0].line.split(separator: "\t", omittingEmptySubsequences: false).count == headerCols)

        // Suricata EVE quic rendering.
        let eve = EveEventRenderer()
        let eveLines = try eve.jsonLines(for: .transaction(tx, txTuple.1))
        #expect(eveLines.count == 1)
        #expect(eveLines[0].contains("\"event_type\":\"quic\""))
        #expect(eveLines[0].contains("\"app_proto\":\"quic\""))
        #expect(eveLines[0].contains("\"sni\":\"quic.example.com\""))
        #expect(eveLines[0].contains("\"alpn\":\"h3\""))
    }

    // MARK: - DNS-over-TCP & EDNS0

    @Test("DNSTCPConnectionAnalyzer correlates split RFC 1035 length-prefixed DNS-over-TCP messages")
    func dnsOverTCP() throws {
        // Extract raw DNS bytes from our existing UDP fixture frames (14 Eth + 20 IP + 8 UDP = 42).
        let rawQuery = Array(PcapFixture.dnsQueryFrame()[42...])
        let rawResponse = Array(PcapFixture.dnsResponseFrame()[42...])
        let tcpQuery = Data([UInt8(rawQuery.count >> 8), UInt8(rawQuery.count & 0xFF)] + rawQuery)
        let tcpResponse = Data([UInt8(rawResponse.count >> 8), UInt8(rawResponse.count & 0xFF)] + rawResponse)

        var registry = AnalyzerRegistry()
        registry.register(DNSTCPConnectionAnalyzer.self)
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 54321),
            server: FlowEndpoint(address: IPAddress("8.8.8.8")!, port: 53))

        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        // Deliver the query split across 2 TCP segments.
        events += registry.observe(.data(id, .clientToServer, tcpQuery.prefix(5)), at: .seconds(0))
        events += registry.observe(.data(id, .clientToServer, tcpQuery.dropFirst(5)), at: .seconds(0.01))
        events += registry.observe(.data(id, .serverToClient, tcpResponse), at: .seconds(0.05))

        #expect(events.count == 1)
        let tx = events[0]
        #expect(tx.type == "dns")
        #expect(tx.transport == .tcp)
        #expect(tx.status == .ok)
        #expect(tx.query == "A example.com")
        #expect(tx.dnsAnswers.first?.rdata == "93.184.216.34")
    }

    @Test("DNS EDNS0 BADVERS (extended RCODE 16) is classified as an error")
    func dnsEDNS0BadversIsError() throws {
        // Header rcode=0, OPT additional with upper 8 bits = 1 -> extended rcode = 16 (BADVERS).
        let msg: [UInt8] = [
            0x12, 0x34, 0x81, 0x80,  // id, response, base rcode=0
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,  // 1 additional (OPT)
            0x00,  // root name "."
            0x00, 0x29,  // TYPE OPT (41)
            0x10, 0x00,  // UDP payload size 4096
            0x01, 0x00, 0x80, 0x00,  // extended rcode upper=1 (16 = BADVERS), DO=1
            0x00, 0x00,  // RDLENGTH 0
        ]
        let wire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv4),
                IPv4(
                    proto: .udp,
                    sourceAddress: IPv4Address(8, 8, 8, 8),
                    destinationAddress: IPv4Address(10, 0, 0, 2)),
                UDP(sourcePort: 53, destinationPort: 54321),
                Payload(Data(msg)),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        var session = DecodedSession()
        session.decode(PcapFixture.captured(Array(wire)))
        let sample = try #require(session.dnsSample)
        #expect(sample.message.isError == true)
        #expect(sample.message.responseSummary?.hasPrefix("BADVERS") == true)
    }

    // MARK: - TLS HelloRetryRequest & structured TLSAlert

    @Test("TLS analyzer skips HelloRetryRequest and reports exact fatal alert description")
    func tlsHRRAndAlertDescriptions() {
        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443))

        // Build a HelloRetryRequest (ServerHello with RFC 8446 §4.1.3 magic random).
        var hrrBody: [UInt8] = [0x03, 0x03]
        hrrBody += Array(TLSServerHello.helloRetryRequestRandom)
        hrrBody += [0x00, 0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]
        let hrrHandshake: [UInt8] = [2, 0, UInt8(hrrBody.count >> 8), UInt8(hrrBody.count & 0xFF)] + hrrBody
        let hrrRecord: [UInt8] = [22, 0x03, 0x03, UInt8(hrrHandshake.count >> 8), UInt8(hrrHandshake.count & 0xFF)] + hrrHandshake

        var analyzer = TLSConnectionAnalyzer(connection: id)
        #expect(analyzer.handle(.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "hrr.example"))), at: .zero).isEmpty)
        // HRR must NOT settle the handshake yet.
        #expect(analyzer.handle(.data(.serverToClient, Data(hrrRecord)), at: .milliseconds(10)).isEmpty)
        // Real ServerHello with a different cipher settles it.
        let settled = analyzer.handle(
            .data(.serverToClient, Data(TLSFixture.serverHello(cipher: 0x1302, negotiatedVersion: 0x0304))),
            at: .milliseconds(25))
        #expect(settled.count == 1)
        #expect(settled[0].bufferText(.tlsCipher) == "TLS_AES_256_GCM_SHA384")

        // Structured alert: fatal unrecognized_name (level 2, code 112).
        var alertAnalyzer = TLSConnectionAnalyzer(connection: id)
        _ = alertAnalyzer.handle(.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "bad.example"))), at: .zero)
        let unrecognizedNameAlert = Data([21, 0x03, 0x03, 0x00, 0x02, 2, 112])
        let alertEvents = alertAnalyzer.handle(.data(.serverToClient, unrecognizedNameAlert), at: .milliseconds(5))
        #expect(alertEvents.count == 1)
        #expect(alertEvents[0].status == .error)
        #expect(alertEvents[0].response == "unrecognized_name")
    }

    // MARK: - ICMP/SCTP checksums, IPv6 extensions, 6in4 tunnels

    @Test("DecodedSession flags bad ICMP and SCTP checksums and resolves SCTP ports")
    func icmpAndSCTPChecksums() throws {
        // Corrupt ICMPv4 checksum.
        var badICMP = PcapFixture.icmpFrame(type: 8, code: 0)
        badICMP[36] ^= 0xFF  // 14 Eth + 20 IP + 2 ICMP checksum offset
        var session = DecodedSession()
        session.decode(PcapFixture.captured(badICMP))
        #expect(session.weirds.contains { $0.name == Weird.Name.badICMPChecksum })

        // Clean SCTP packet serialized via SwiftPacket.
        let sctpWire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv4),
                IPv4(
                    proto: .sctp,
                    sourceAddress: IPv4Address(10, 0, 0, 1),
                    destinationAddress: IPv4Address(10, 0, 0, 2)),
                SCTP(
                    sourcePort: 9000,
                    destinationPort: 9001,
                    verificationTag: 0x1234_5678,
                    chunks: [SCTPChunk(type: 0, value: Data([0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0x41]))]),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        session.decode(PcapFixture.captured(Array(sctpWire)))
        #expect(session.transport?.sourcePort == 9000)
        #expect(session.transport?.destinationPort == 9001)
        #expect(session.weirds.isEmpty)

        // Corrupt SCTP CRC-32C checksum (14 Eth + 20 IP + 8 SCTP checksum).
        var badSCTP = Array(sctpWire)
        badSCTP[42] ^= 0xFF
        session.decode(PcapFixture.captured(badSCTP))
        #expect(session.weirds.contains { $0.name == Weird.Name.badSCTPChecksum })
    }

    @Test("DecodedSession walks IPv6 extension headers and resolves inner 6in4 tunnel headers")
    func ipv6ExtensionsAnd6in4Tunnel() throws {
        // IPv6 + HopByHop extension header + UDP.
        let extWire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv6),
                IPv6(
                    nextHeader: .hopByHop,
                    sourceAddress: IPv6Address(string: "2001:db8::1")!,
                    destinationAddress: IPv6Address(string: "2001:db8::2")!),
                IPv6HopByHop(nextHeader: .udp),
                UDP(sourcePort: 12345, destinationPort: 5000),
                Payload(Data([0x01, 0x02, 0x03, 0x04])),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        var session = DecodedSession()
        session.decode(PcapFixture.captured(Array(extWire)))
        #expect(session.ipProtocol == .udp)
        #expect(session.flowKey?.transport == .udp)
        #expect(session.weirds.isEmpty)

        // 6in4 tunnel: IPv4(proto=41) -> IPv6 -> UDP.
        let tunnelWire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv4),
                IPv4(
                    proto: IPProtocol(rawValue: 41),
                    sourceAddress: IPv4Address(198, 51, 100, 1),
                    destinationAddress: IPv4Address(198, 51, 100, 2)),
                IPv6(
                    nextHeader: .udp,
                    sourceAddress: IPv6Address(string: "2001:db8::a")!,
                    destinationAddress: IPv6Address(string: "2001:db8::b")!),
                UDP(sourcePort: 40000, destinationPort: 443),
                Payload(Data([0xAA, 0xBB])),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        session.decode(PcapFixture.captured(Array(tunnelWire)))
        #expect(session.ipProtocol == .udp)
        #expect(session.sourceAddress == IPAddress("2001:db8::a"))
        #expect(session.destinationAddress == IPAddress("2001:db8::b"))
        #expect(session.weirds.isEmpty)
    }

    @Test("Multi-interface pcapng with mixed link types filters accurately via openFileSource")
    func multiInterfacePcapNGFilter() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftflow-multi-\(UUID().uuidString)")
            .appendingPathExtension("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }

        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        let sllInterface = try writer.addInterface(linkType: .linuxSLL)
        try writer.write(PcapFixture.captured(PcapFixture.dnsQueryFrame()), interfaceID: 0)
        try writer.write(PcapFixture.captured(PcapFixture.tcpSynFrame()), interfaceID: 0)
        let sllDNS = CapturedPacket(
            data: Data(PcapFixture.sllFramed(PcapFixture.dnsResponseFrame())),
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1_700_000_002),
                captureLength: PcapFixture.sllFramed(PcapFixture.dnsResponseFrame()).count,
                originalLength: PcapFixture.sllFramed(PcapFixture.dnsResponseFrame()).count),
            linkType: .linuxSLL)
        try writer.write(sllDNS, interfaceID: sllInterface)
        writer.close()

        let source = try openFileSource(path: url.path, filter: "udp port 53")
        var linkTypes: [LinkType] = []
        for try await packet in source.packets() {
            linkTypes.append(packet.linkType)
        }
        #expect(linkTypes == [.ethernet, .linuxSLL])
    }
}
