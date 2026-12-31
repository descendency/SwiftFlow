import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Integration tests for SwiftPacket 0.4.0 adoption and the new stateful
/// monitoring capabilities built on top of 0.4.0's stateless primitives:
/// - Multi-datagram QUIC Initial CRYPTO reassembly + Server Initial JA4S + CYU
/// - Stateful DTLS 1.2 handshake tracking (fragmented certs, d12 JA4/JA4S, alerts)
/// - HTTP JA4H, multi-Cookie joining, chunk extensions/trailers, smuggling anomalies
/// - SSH ignorable packets before KEXINIT + KEXDH_REPLY host key fingerprint
/// - TLS/X.509 JA4X + IANA cipher names
/// - DecodedSession VLAN fast slots, outer tunnel IP headers, failedLayerType, JA4T/JA4TS
/// - Lossless nanosecond CaptureClock + zero-copy FlowEngine.run(source: any PacketSource)
/// - Multi-link userspace BPF filtering + expanded MIMESniffer
@Suite("SwiftPacket 0.4 integration")
struct SwiftPacket04IntegrationTests {

    // MARK: - Helpers for QUIC Initial encryption (RFC 9001)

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

    private static func buildQUICInitialFrame(
        clientDCID: Data,
        headerDCID: Data,
        headerSCID: Data,
        isClient: Bool,
        packetNumber: UInt32,
        cryptoOffset: Int,
        cryptoData: Data,
        otherFrames: Data = Data(),
        srcIP: IPv4Address,
        dstIP: IPv4Address,
        srcPort: UInt16,
        dstPort: UInt16
    ) throws -> [UInt8] {
        // Build CRYPTO frame (type 0x06, 2-byte varint offset, 2-byte varint len) + padding.
        var plaintext = Data([0x06])
        plaintext.append(UInt8(0x40 | ((cryptoOffset >> 8) & 0x3F)))
        plaintext.append(UInt8(cryptoOffset & 0xFF))
        plaintext.append(UInt8(0x40 | ((cryptoData.count >> 8) & 0x3F)))
        plaintext.append(UInt8(cryptoData.count & 0xFF))
        plaintext.append(cryptoData)
        plaintext.append(otherFrames)
        plaintext.append(Data(repeating: 0, count: 24))

        let keys = QUICDecoder.deriveInitialKeys(
            dcid: clientDCID, version: QUICDecoder.version1, isClient: isClient)
        let pnBytes: [UInt8] = [
            UInt8((packetNumber >> 24) & 0xFF),
            UInt8((packetNumber >> 16) & 0xFF),
            UInt8((packetNumber >> 8) & 0xFF),
            UInt8(packetNumber & 0xFF),
        ]
        let payloadLength = pnBytes.count + plaintext.count + 16

        var header = Data([0xC3, 0x00, 0x00, 0x00, 0x01])
        header.append(UInt8(headerDCID.count))
        header.append(headerDCID)
        header.append(UInt8(headerSCID.count))
        header.append(headerSCID)
        header.append(0x00)  // token length 0
        header.append(UInt8(0x40 | ((payloadLength >> 8) & 0x3F)))
        header.append(UInt8(payloadLength & 0xFF))
        let pnOffset = header.count
        header.append(contentsOf: pnBytes)

        var nonceBytes = Array(keys.iv)
        for i in 0..<4 {
            nonceBytes[11 - i] ^= UInt8((packetNumber >> (8 * i)) & 0xFF)
        }
        let sealed = try AES.GCM.seal(
            plaintext, using: SymmetricKey(data: keys.key),
            nonce: try AES.GCM.Nonce(data: nonceBytes), authenticating: header)
        let ctAndTag = sealed.ciphertext + sealed.tag

        let mask = aes128ECB(block: Array(ctAndTag.prefix(16)), key: Array(keys.hp))
        var protectedHeader = Array(header)
        protectedHeader[0] ^= (mask[0] & 0x0F)
        for i in 0..<4 { protectedHeader[pnOffset + i] ^= mask[1 + i] }

        let wire = try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])!,
                    source: MACAddress([0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])!,
                    etherType: .ipv4),
                IPv4(proto: .udp, sourceAddress: srcIP, destinationAddress: dstIP),
                UDP(sourcePort: srcPort, destinationPort: dstPort),
                Payload(Data(protectedHeader) + ctAndTag),
            ],
            options: .init(fixLengths: true, computeChecksums: true))
        return Array(wire)
    }

    // MARK: - 1. Multi-datagram QUIC Initial CRYPTO reassembly + Server Initial JA4S + CYU

    @Test("QUIC tracker reassembles split ClientHello CRYPTO frames and decrypts Server Initial JA4S + CYU")
    func quicSplitClientHelloAndServerInitial() async throws {
        // Build a TLS 1.3 ClientHello with SNI, ALPN "h3", supported_versions=1.3,
        // and QUIC transport parameters (0x0039) so CYU is computed too.
        var chBody: [UInt8] = [0x03, 0x03]
        chBody += [UInt8](repeating: 0x11, count: 32)
        chBody.append(0)
        chBody += [0x00, 0x02, 0x13, 0x01]
        chBody += [0x01, 0x00]

        var ext: [UInt8] = []
        let host = Array("pq.quic.example".utf8)
        let sniListLen = 3 + host.count
        let sniExtLen = 2 + sniListLen
        ext += [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)]
        ext += [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF), 0x00, UInt8(host.count >> 8), UInt8(host.count & 0xFF)]
        ext += host
        let alpn = Array("h3".utf8)
        ext += [0x00, 0x10, 0x00, UInt8(3 + alpn.count), 0x00, UInt8(1 + alpn.count), UInt8(alpn.count)]
        ext += alpn
        ext += [0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04]
        // quic_transport_parameters (0x0039): max_idle_timeout(0x01)=0x1E, initial_max_data(0x04)=0x20
        let tp: [UInt8] = [0x01, 0x01, 0x1E, 0x04, 0x01, 0x20]
        ext += [0x00, 0x39, 0x00, UInt8(tp.count)] + tp

        chBody += [UInt8(ext.count >> 8), UInt8(ext.count & 0xFF)]
        chBody += ext
        let chHandshake = Data(
            [0x01, UInt8((chBody.count >> 16) & 0xFF), UInt8((chBody.count >> 8) & 0xFF), UInt8(chBody.count & 0xFF)]
                + chBody)

        // Build a TLS 1.3 ServerHello handshake message (cipher 0x1302).
        var shBody: [UInt8] = [0x03, 0x03]
        shBody += [UInt8](repeating: 0x22, count: 32)
        shBody.append(0)
        shBody += [0x13, 0x02, 0x00]
        shBody += [0x00, 0x06, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04]
        let shHandshake = Data(
            [0x02, UInt8((shBody.count >> 16) & 0xFF), UInt8((shBody.count >> 8) & 0xFF), UInt8(shBody.count & 0xFF)]
                + shBody)

        let clientDCID = Data([0x83, 0x94, 0xC8, 0xF0, 0x3E, 0x51, 0x57, 0x08])
        let clientSCID = Data([0x01, 0x02, 0x03, 0x04])
        let serverSCID = Data([0xAA, 0xBB, 0xCC, 0xDD])
        let clientIP = IPv4Address(10, 0, 0, 2)
        let serverIP = IPv4Address(93, 184, 216, 34)

        // Split ClientHello across two Initial packets delivered OUT OF ORDER!
        let split = chHandshake.count / 2
        let chPart2 = try Self.buildQUICInitialFrame(
            clientDCID: clientDCID, headerDCID: clientDCID, headerSCID: clientSCID,
            isClient: true, packetNumber: 2,
            cryptoOffset: split, cryptoData: chHandshake[split...],
            srcIP: clientIP, dstIP: serverIP, srcPort: 54321, dstPort: 443)
        let chPart1 = try Self.buildQUICInitialFrame(
            clientDCID: clientDCID, headerDCID: clientDCID, headerSCID: clientSCID,
            isClient: true, packetNumber: 1,
            cryptoOffset: 0, cryptoData: chHandshake[..<split],
            srcIP: clientIP, dstIP: serverIP, srcPort: 54321, dstPort: 443)
        let serverInitial = try Self.buildQUICInitialFrame(
            clientDCID: clientDCID, headerDCID: clientSCID, headerSCID: serverSCID,
            isClient: false, packetNumber: 1,
            cryptoOffset: 0, cryptoData: shHandshake,
            srcIP: serverIP, dstIP: clientIP, srcPort: 443, dstPort: 54321)

        final class Sink: @unchecked Sendable { var events: [FlowEvent] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }

        let engine = FlowEngine(analyzers: AnalyzerRegistry())
        let summary = try await engine.run(replay([chPart2, chPart1, serverInitial]), bus: bus)
        #expect(summary.transactions == 1)

        let txTuple = try #require(sink.events.compactMap {
            if case .transaction(let t, let at) = $0 { (t, at) } else { nil }
        }.first)
        let tx = txTuple.0
        #expect(tx.type == "quic")
        #expect(tx.status == .ok)
        #expect(tx.bufferText(.tlsSni) == "pq.quic.example")
        #expect(tx.bufferText(.tlsAlpn) == "h3")
        #expect(tx.bufferText(.tlsJa4)?.hasPrefix("q13d") == true)
        #expect(tx.bufferText(.tlsJa4s)?.hasPrefix("q13") == true)
        #expect(tx.bufferText(.tlsCipher) == "TLS_AES_256_GCM_SHA384")
        #expect(tx.bufferText(.quicCyu)?.count == 32)
        #expect(tx.latency != nil)
        #expect(tx.bytesIn > 0)
    }

    @Test("QUIC tracker follows the connection ID change a Retry causes", arguments: [1.0, 4.0])
    func quicRetry(roundTrip: Double) async throws {
        func handshake(_ type: UInt8, _ body: [UInt8]) -> Data {
            Data([type, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body)
        }
        let random = [UInt8](repeating: 0x11, count: 32)
        let clientHello = handshake(
            1,
            [3, 3] + random + [0, 0, 2, 0x13, 0x01, 1, 0]
                + [0, 7, 0x00, 0x2B, 0x00, 0x03, 0x02, 0x03, 0x04])
        let serverHello = handshake(
            2, [3, 3] + random + [0, 0x13, 0x01, 0, 0, 6, 0x00, 0x2B, 0x00, 0x02, 0x03, 0x04])

        let firstDCID = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let retryDCID = Data([9, 8, 7, 6, 5, 4, 3, 2])  // chosen by the server's Retry
        let clientSCID = Data([0xC1]), serverSCID = Data([0x51])
        let clientIP = IPv4Address(10, 0, 0, 2), serverIP = IPv4Address(93, 184, 216, 34)
        func client(_ dcid: Data, number: UInt32) throws -> [UInt8] {
            try Self.buildQUICInitialFrame(
                clientDCID: dcid, headerDCID: dcid, headerSCID: clientSCID, isClient: true,
                packetNumber: number, cryptoOffset: 0, cryptoData: clientHello,
                srcIP: clientIP, dstIP: serverIP, srcPort: 54321, dstPort: 443)
        }
        let server = try Self.buildQUICInitialFrame(
            clientDCID: retryDCID, headerDCID: clientSCID, headerSCID: serverSCID, isClient: false,
            packetNumber: 1, cryptoOffset: 0, cryptoData: serverHello,
            srcIP: serverIP, dstIP: clientIP, srcPort: 443, dstPort: 54321)

        final class Sink: @unchecked Sendable { var transactions: [Transaction] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { if case .transaction(let transaction, _) = $0 { sink.transactions.append(transaction) } }
        _ = try await FlowEngine(analyzers: AnalyzerRegistry()).run(
            replay(
                [client(firstDCID, number: 1), client(retryDCID, number: 2), server], every: roundTrip),
            bus: bus)
        #expect(sink.transactions.count == 1)
        #expect(sink.transactions.first?.bufferText(.tlsCipher) == "TLS_AES_128_GCM_SHA256")
        #expect(sink.transactions.first?.latency != nil)
    }

    @Test("QUIC tracker reads past a HelloRetryRequest and reports a refusal")
    func quicRetriedOrRefused() async throws {
        func handshake(_ type: UInt8, _ random: [UInt8], _ cipher: UInt8, isClient: Bool) -> Data {
            let extensions: [UInt8] =
                isClient ? [0, 7, 0, 0x2B, 0, 3, 2, 3, 4] : [0, 6, 0, 0x2B, 0, 2, 3, 4]
            let body =
                [3, 3] + random + [0] + (isClient ? [0, 2, 0x13, cipher, 1, 0] : [0x13, cipher, 0]) + extensions
            return Data([type, 0, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body)
        }
        let random = [UInt8](repeating: 0x11, count: 32)
        let dcid = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let clientIP = IPv4Address(10, 0, 0, 2), serverIP = IPv4Address(93, 184, 216, 34)
        let hello = try Self.buildQUICInitialFrame(
            clientDCID: dcid, headerDCID: dcid, headerSCID: Data([0xC1]), isClient: true, packetNumber: 1,
            cryptoOffset: 0, cryptoData: handshake(1, random, 1, isClient: true),
            srcIP: clientIP, dstIP: serverIP, srcPort: 54321, dstPort: 443)
        func server(_ number: UInt32, _ offset: Int, _ data: Data, _ frames: [UInt8] = []) throws -> [UInt8] {
            try Self.buildQUICInitialFrame(
                clientDCID: dcid, headerDCID: Data([0xC1]), headerSCID: Data([0x51]), isClient: false,
                packetNumber: number, cryptoOffset: offset, cryptoData: data, otherFrames: Data(frames),
                srcIP: serverIP, dstIP: clientIP, srcPort: 443, dstPort: 54321)
        }
        func result(_ packets: [[UInt8]], every seconds: Double = 1) async throws -> Transaction? {
            final class Sink: @unchecked Sendable { var transactions: [Transaction] = [] }
            let sink = Sink()
            var bus = FlowEventBus()
            bus.subscribe { if case .transaction(let transaction, _) = $0 { sink.transactions.append(transaction) } }
            _ = try await FlowEngine(analyzers: AnalyzerRegistry()).run(
                replay([hello] + packets, every: seconds), bus: bus)
            #expect(sink.transactions.count == 1)
            return sink.transactions.first
        }

        let retry = handshake(2, Array(TLSServerHello.helloRetryRequestRandom), 1, isClient: false)
        for roundTrip in [1.0, 4.0] {
            let retried = try await result(
                [server(1, 0, retry), server(2, retry.count, handshake(2, random, 2, isClient: false))],
                every: roundTrip)
            #expect(retried?.status == .ok)
            #expect(retried?.bufferText(.tlsCipher) == "TLS_AES_256_GCM_SHA384")
            #expect(retried?.bufferText(.tlsJa3s) != nil)
        }

        // An acknowledgment, and CONNECTION_CLOSE with a TLS alert or a transport error.
        let acknowledgment: [UInt8] = [2, 0, 0, 0, 0]
        for (code, name) in [([0x41, 0x28], "handshake_failure"), ([2], "CONNECTION_REFUSED"), ([0x5F, 0xFF], "0x1fff")]
            as [([UInt8], String)]
        {
            let refused = try await result([server(1, 0, Data(), acknowledgment + [0x1C] + code + [6, 0])])
            #expect(refused?.status == .error)
            #expect(refused?.response == name)
            #expect(refused?.latency == nil)
        }
    }

    // MARK: - 2. Stateful DTLS 1.2 Handshake Tracker (including fragmented certificates)

    private static func dtlsRecord(
        contentType: UInt8, version: UInt16 = 0xFEFD, epoch: UInt16 = 0, seq: UInt64,
        fragment: [UInt8]
    ) -> [UInt8] {
        var out: [UInt8] = [
            contentType,
            UInt8(version >> 8), UInt8(version & 0xFF),
            UInt8(epoch >> 8), UInt8(epoch & 0xFF),
            UInt8((seq >> 40) & 0xFF), UInt8((seq >> 32) & 0xFF),
            UInt8((seq >> 24) & 0xFF), UInt8((seq >> 16) & 0xFF),
            UInt8((seq >> 8) & 0xFF), UInt8(seq & 0xFF),
            UInt8(fragment.count >> 8), UInt8(fragment.count & 0xFF),
        ]
        out += fragment
        return out
    }

    private static func dtlsHandshakeFragment(
        msgType: UInt8, totalLength: Int, msgSeq: UInt16, offset: Int, data: [UInt8]
    ) -> [UInt8] {
        [
            msgType,
            UInt8((totalLength >> 16) & 0xFF), UInt8((totalLength >> 8) & 0xFF), UInt8(totalLength & 0xFF),
            UInt8(msgSeq >> 8), UInt8(msgSeq & 0xFF),
            UInt8((offset >> 16) & 0xFF), UInt8((offset >> 8) & 0xFF), UInt8(offset & 0xFF),
            UInt8((data.count >> 16) & 0xFF), UInt8((data.count >> 8) & 0xFF), UInt8(data.count & 0xFF),
        ] + data
    }

    @Test("DTLS tracker correlates ClientHello, ServerHello, and multi-datagram fragmented certificates")
    func dtlsEndToEnd() async throws {
        // DTLS 1.2 ClientHello body (includes cookie_len=0 after session_id_len=0).
        var chBody: [UInt8] = [0xFE, 0xFD]
        chBody += [UInt8](repeating: 0x33, count: 32)
        chBody.append(0)  // session_id_len
        chBody.append(0)  // cookie_len (DTLS-specific)
        chBody += [0x00, 0x02, 0xC0, 0x2F]  // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        chBody += [0x01, 0x00]
        let host = Array("dtls.example.org".utf8)
        let sniListLen = 3 + host.count
        let sniExtLen = 2 + sniListLen
        var ext: [UInt8] = [0x00, 0x00, UInt8(sniExtLen >> 8), UInt8(sniExtLen & 0xFF)]
        ext += [UInt8(sniListLen >> 8), UInt8(sniListLen & 0xFF), 0x00, UInt8(host.count >> 8), UInt8(host.count & 0xFF)]
        ext += host
        chBody += [UInt8(ext.count >> 8), UInt8(ext.count & 0xFF)] + ext

        let chRec = Self.dtlsRecord(
            contentType: 22, seq: 0,
            fragment: Self.dtlsHandshakeFragment(
                msgType: 1, totalLength: chBody.count, msgSeq: 0, offset: 0, data: chBody))

        // DTLS 1.2 ServerHello body.
        var shBody: [UInt8] = [0xFE, 0xFD]
        shBody += [UInt8](repeating: 0x44, count: 32)
        shBody.append(0)
        shBody += [0xC0, 0x2F, 0x00]
        let shRec = Self.dtlsRecord(
            contentType: 22, seq: 0,
            fragment: Self.dtlsHandshakeFragment(
                msgType: 2, totalLength: shBody.count, msgSeq: 0, offset: 0, data: shBody))

        // Extract raw Certificate handshake body from TLSFixture.certificateRecord()
        // (skip 5-byte TLS record header + 4-byte TLS handshake header).
        let certBody = Array(TLSFixture.certificateRecord().dropFirst(9))
        let mid = certBody.count / 2
        let certRec1 = Self.dtlsRecord(
            contentType: 22, seq: 1,
            fragment: Self.dtlsHandshakeFragment(
                msgType: 11, totalLength: certBody.count, msgSeq: 1,
                offset: 0, data: Array(certBody[..<mid])))
        let certRec2 = Self.dtlsRecord(
            contentType: 22, seq: 2,
            fragment: Self.dtlsHandshakeFragment(
                msgType: 11, totalLength: certBody.count, msgSeq: 1,
                offset: mid, data: Array(certBody[mid...])))

        func udpFrame(fromClient: Bool, payload: [UInt8]) throws -> [UInt8] {
            let srcIP = fromClient ? IPv4Address(10, 0, 0, 2) : IPv4Address(198, 51, 100, 9)
            let dstIP = fromClient ? IPv4Address(198, 51, 100, 9) : IPv4Address(10, 0, 0, 2)
            let srcPort: UInt16 = fromClient ? 55000 : 4433
            let dstPort: UInt16 = fromClient ? 4433 : 55000
            return Array(try serializeLayers(
                [
                    Ethernet(
                        destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                        source: MACAddress([6, 7, 8, 9, 10, 11])!,
                        etherType: .ipv4),
                    IPv4(proto: .udp, sourceAddress: srcIP, destinationAddress: dstIP),
                    UDP(sourcePort: srcPort, destinationPort: dstPort),
                    Payload(Data(payload)),
                ],
                options: .init(fixLengths: true, computeChecksums: true)))
        }

        let frames = [
            try udpFrame(fromClient: true, payload: chRec),
            try udpFrame(fromClient: false, payload: shRec),
            try udpFrame(fromClient: false, payload: certRec1),
            try udpFrame(fromClient: false, payload: certRec2),
        ]

        final class Sink: @unchecked Sendable { var events: [FlowEvent] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }

        let engine = FlowEngine(analyzers: AnalyzerRegistry())
        let summary = try await engine.run(replay(frames), bus: bus)
        #expect(summary.transactions == 1)

        let txTuple = try #require(sink.events.compactMap {
            if case .transaction(let t, let at) = $0 { (t, at) } else { nil }
        }.first)
        let tx = txTuple.0
        #expect(tx.type == "dtls")
        #expect(tx.transport == .udp)
        #expect(tx.status == .ok)
        #expect(tx.bufferText(.tlsSni) == "dtls.example.org")
        #expect(tx.bufferText(.tlsVersion) == "DTLS 1.2")
        #expect(tx.bufferText(.tlsCipher) == "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
        #expect(tx.bufferText(.tlsJa4)?.hasPrefix("dd2d") == true)
        #expect(tx.bufferText(.tlsJa4s)?.hasPrefix("dd2") == true)
        let leaf = try #require(tx.certificates.first)
        #expect(leaf.subject.contains("test.swiftpacket.example"))
        #expect(leaf.ja4x?.split(separator: "_").count == 3)
        #expect(tx.bufferText(.tlsCertJa4x) == leaf.ja4x)
    }

    // MARK: - 3. HTTP 0.4: JA4H, multi-Cookie, chunk extensions/trailers, smuggling weirds

    @Test("HTTP analyzer exposes JA4H, joins multiple Cookie headers, handles chunk trailers, and surfaces framing anomalies")
    func http04Features() async throws {
        let reqText =
            "POST /smuggle HTTP/1.1\r\n"
            + "Host: victim.example\r\n"
            + "Accept-Language: en-US,en;q=0.9\r\n"
            + "Cookie: a=1\r\n"
            + "Cookie: b=2\r\n"
            + "Transfer-Encoding: chunked\r\n"
            + "Content-Length: 5\r\n"
            + "\r\n"
            + "5;ext=1\r\nhello\r\n0\r\nX-Trailer: done\r\n\r\n"
        let respText = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

        let reqBytes = Array(reqText.utf8)
        let respBytes = Array(respText.utf8)
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, flags: .init(ack: true, psh: true), payload: reqBytes),
            PcapFixture.tcpFrame(fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: respBytes),
            PcapFixture.tcpFrame(fromClient: true, seq: UInt32(1001 + reqBytes.count), flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: UInt32(5001 + respBytes.count), flags: .init(ack: true, fin: true)),
        ]

        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)

        final class Sink: @unchecked Sendable { var events: [FlowEvent] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.events.append($0) }

        let engine = FlowEngine(analyzers: analyzers, configuration: .init(weirdDetection: true))
        _ = try await engine.run(replay(frames), bus: bus)

        let txTuple = try #require(sink.events.compactMap {
            if case .transaction(let t, let at) = $0 { (t, at) } else { nil }
        }.first)
        let tx = txTuple.0
        #expect(tx.bufferText(.httpCookie) == "a=1; b=2")
        #expect(tx.bufferText(.httpRequestBody) == "hello")
        let ja4h = try #require(tx.bufferText(.httpJa4h))
        #expect(ja4h.hasPrefix("po11cn"))
        #expect(ja4h.contains("enus"))
        #expect(tx.bufferText(.httpAnomalies)?.contains("cl_te_conflict") == true)

        // FlowEngine surfaces HTTP smuggling anomalies into weird.log too!
        let weird = try #require(sink.events.compactMap {
            if case .weird(let w) = $0, w.name == Weird.Name.httpFramingAnomaly { w } else { nil }
        }.first)
        #expect(weird.detail?.contains("cl_te_conflict") == true)
        #expect(weird.uid == tx.uid)
    }

    // MARK: - 4. SSH 0.4: Skip SSH_MSG_IGNORE before KEXINIT & parse KEXDH_REPLY host key

    @Test("SSH analyzer skips SSH_MSG_IGNORE before KEXINIT and extracts coalesced KEXDH_REPLY host key")
    func sshIgnorableAndHostKey() throws {
        func sshBinaryPacket(payload: [UInt8]) -> [UInt8] {
            let pad = 4
            let pktLen = 1 + payload.count + pad
            return [
                UInt8((pktLen >> 24) & 0xFF), UInt8((pktLen >> 16) & 0xFF),
                UInt8((pktLen >> 8) & 0xFF), UInt8(pktLen & 0xFF),
                UInt8(pad),
            ] + payload + [UInt8](repeating: 0, count: pad)
        }

        func kexInitPayload() -> [UInt8] {
            let lists = [
                "curve25519-sha256", "ssh-ed25519",
                "aes128-ctr", "aes256-ctr",
                "hmac-sha2-256", "hmac-sha2-512",
                "none", "none", "", "",
            ]
            var p: [UInt8] = [20] + [UInt8](repeating: 0, count: 16)
            for list in lists {
                let b = Array(list.utf8)
                p += [UInt8(b.count >> 24), UInt8((b.count >> 16) & 0xFF), UInt8((b.count >> 8) & 0xFF), UInt8(b.count & 0xFF)] + b
            }
            return p + [0, 0, 0, 0, 0]
        }

        func kexDHReplyPayload() -> [UInt8] {
            let alg = Array("ssh-ed25519".utf8)
            let pubKey = [UInt8](repeating: 0xAB, count: 32)
            var keyBlob: [UInt8] = [0, 0, 0, UInt8(alg.count)] + alg
            keyBlob += [0, 0, 0, UInt8(pubKey.count)] + pubKey
            return [31, 0, 0, 0, UInt8(keyBlob.count)] + keyBlob
        }

        let ignorePacket = sshBinaryPacket(payload: [2, 0, 0, 0, 4, 0x6E, 0x6F, 0x6F, 0x70])
        let kexPacket = sshBinaryPacket(payload: kexInitPayload())
        let replyPacket = sshBinaryPacket(payload: kexDHReplyPayload())

        let id = TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
            server: FlowEndpoint(address: IPAddress("1.2.3.4")!, port: 22))
        var analyzer = SSHConnectionAnalyzer(connection: id)

        let clientFlight = Data(Array("SSH-2.0-client\r\n".utf8) + ignorePacket + kexPacket)
        let serverFlight = Data(Array("SSH-2.0-server\r\n".utf8) + ignorePacket + kexPacket + replyPacket)

        _ = analyzer.handle(.data(.clientToServer, clientFlight), at: .zero)
        let events = analyzer.handle(.data(.serverToClient, serverFlight), at: .milliseconds(10))
        #expect(events.count == 1)
        let tx = events[0]
        #expect(tx.bufferText(.sshHassh)?.count == 32)
        #expect(tx.bufferText(.sshHasshServer)?.count == 32)
        #expect(tx.bufferText(.sshHostKeyAlgorithm) == "ssh-ed25519")
        #expect(tx.bufferText(.sshHostKeyFingerprint)?.hasPrefix("SHA256:") == true)
    }

    // MARK: - 5. DecodedSession 0.4: VLAN fast slots, outer tunnel IP, failedLayerType, JA4T/JA4TS

    @Test("DecodedSession exposes VLAN fast slots, outer tunnel IPs, failedLayerType, and JA4T/JA4TS on Flow")
    func decodedSession04ViewsAndJA4T() async throws {
        // 1) VLAN fast slot (non-boxing).
        let vlanFrame = PcapFixture.vlanTagged(PcapFixture.dnsQueryFrame(), vlan: 200)
        var session = DecodedSession()
        session.decode(PcapFixture.captured(vlanFrame))
        #expect(session.vlan?.vlanID == 200)
        #expect(session.vlans.count == 1)

        // 2) Tunneled 6in4 outer IP visibility + bad outer IPv4 checksum weird.
        var tunnelWire = Array(try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv4),
                IPv4(
                    ttl: 42,
                    proto: IPProtocol(rawValue: 41),
                    sourceAddress: IPv4Address(198, 51, 100, 1),
                    destinationAddress: IPv4Address(198, 51, 100, 2)),
                IPv6(
                    nextHeader: .udp,
                    hopLimit: 64,
                    sourceAddress: IPv6Address(string: "2001:db8::a")!,
                    destinationAddress: IPv6Address(string: "2001:db8::b")!),
                UDP(sourcePort: 40000, destinationPort: 443),
                Payload(Data([0xAA, 0xBB])),
            ],
            options: .init(fixLengths: true, computeChecksums: true)))
        session.decode(PcapFixture.captured(tunnelWire))
        #expect(session.isTunneled == true)
        #expect(session.outerSourceAddress == IPAddress("198.51.100.1"))
        #expect(session.outerDestinationAddress == IPAddress("198.51.100.2"))
        #expect(session.outerTTL == 42)
        #expect(session.ttl == 64)
        #expect(session.sourceAddress == IPAddress("2001:db8::a"))

        // Corrupt outer IPv4 header checksum (14 Eth + 10 checksum byte).
        tunnelWire[24] ^= 0xFF
        session.decode(PcapFixture.captured(tunnelWire))
        #expect(session.weirds.contains { $0.name == Weird.Name.badIPChecksum && $0.detail?.hasPrefix("outer ") == true })

        // 3) DecodeFailure.failedLayerType surfaced in weird detail.
        let truncatedIPv4: [UInt8] = Array(repeating: 0, count: 12) + [0x08, 0x00, 0x45, 0x00, 0x00]
        session.decode(PcapFixture.captured(truncatedIPv4))
        #expect(session.failedLayerType == .ipv4)
        #expect(session.weirds.first?.detail?.hasPrefix("IPv4:") == true)

        // 4) JA4T / JA4TS flow fingerprinting from TCP SYN & SYN-ACK.
        let synWire = Array(try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([0, 1, 2, 3, 4, 5])!,
                    source: MACAddress([6, 7, 8, 9, 10, 11])!,
                    etherType: .ipv4),
                IPv4(proto: .tcp, sourceAddress: IPv4Address(10, 0, 0, 2), destinationAddress: IPv4Address(93, 184, 216, 34)),
                TCP(
                    sourcePort: 50000, destinationPort: 80, sequenceNumber: 1000,
                    window: 65535,
                    options: Data([2, 4, 0x05, 0xB4, 3, 3, 6, 0]),
                    syn: true),  // MSS 1460, WScale 6, end of options
            ],
            options: .init(fixLengths: true, computeChecksums: true)))
        let synAckWire = Array(try serializeLayers(
            [
                Ethernet(
                    destination: MACAddress([6, 7, 8, 9, 10, 11])!,
                    source: MACAddress([0, 1, 2, 3, 4, 5])!,
                    etherType: .ipv4),
                IPv4(proto: .tcp, sourceAddress: IPv4Address(93, 184, 216, 34), destinationAddress: IPv4Address(10, 0, 0, 2)),
                TCP(
                    sourcePort: 80, destinationPort: 50000, sequenceNumber: 5000,
                    acknowledgmentNumber: 1001, window: 29200,
                    options: Data([2, 4, 0x05, 0xB4, 3, 3, 7, 0]),
                    ack: true, syn: true),  // MSS 1460, WScale 7, end of options
            ],
            options: .init(fixLengths: true, computeChecksums: true)))

        final class Sink: @unchecked Sendable { var flows: [SwiftFlow.Flow] = [] }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { if case .flow(let f) = $0 { sink.flows.append(f) } }

        let engine = FlowEngine(analyzers: AnalyzerRegistry())
        _ = try await engine.run(replay([synWire, synAckWire]), bus: bus)
        let flow = try #require(sink.flows.first)
        #expect(flow.ja4t == "65535_2-3-0_1460_6")
        #expect(flow.ja4ts == "29200_2-3-0_1460_7")
    }

    // MARK: - 6. Lossless nanosecond CaptureClock + zero-copy FlowEngine.run(source:)

    @Test("CaptureClock preserves exact nanosecond offsets without Date Double rounding loss")
    func exactNanosecondClock() {
        var clock = CaptureClock()
        let t0: Int64 = 1_700_000_000_000_000_000
        let t1: Int64 = t0 + 50  // 50 ns delta — smaller than Date's ~120 ns resolution!
        let c0 = clock.note(nanoseconds: t0)
        let c1 = clock.note(nanoseconds: t1)
        #expect(c0.offset == .zero)
        #expect(c1.offset == .nanoseconds(50))
        #expect(clock.duration == .nanoseconds(50))
    }

    @Test("Zero-copy FlowEngine.run(source: any PacketSource) produces identical results to AsyncSequence path")
    func zeroCopyPacketSourceRun() async throws {
        let req = Array("GET /zero-copy HTTP/1.1\r\nHost: fast.example\r\n\r\n".utf8)
        let resp = Array("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfast".utf8)
        let frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, flags: .init(ack: true, psh: true), payload: req),
            PcapFixture.tcpFrame(fromClient: false, seq: 5001, flags: .init(ack: true, psh: true), payload: resp),
            PcapFixture.tcpFrame(fromClient: true, seq: UInt32(1001 + req.count), flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(fromClient: false, seq: UInt32(5001 + resp.count), flags: .init(ack: true, fin: true)),
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ]

        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftflow-zc-\(UUID().uuidString)")
            .appendingPathExtension("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }
        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        for (i, frame) in frames.enumerated() {
            try writer.write(
                PcapFixture.captured(frame, at: Date(timeIntervalSince1970: 1_700_000_000 + Double(i))))
        }
        writer.close()
        let reader = try CaptureFileReader(contentsOf: url)

        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)

        final class Sink: @unchecked Sendable {
            var transactions: [Transaction] = []
            var flows: [SwiftFlow.Flow] = []
            var files: [FileEvent] = []
        }
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let t, _): sink.transactions.append(t)
            case .flow(let f): sink.flows.append(f)
            case .file(let f): sink.files.append(f)
            default: break
            }
        }

        let engine = FlowEngine(analyzers: analyzers)
        let summary = try await engine.run(source: reader, bus: bus, batchSize: 4)
        #expect(summary.packets == frames.count)
        #expect(summary.flows == 2)
        #expect(summary.transactions == 2)
        #expect(summary.files == 1)
        #expect(sink.transactions.contains { $0.type == "http" && $0.bufferText(.httpResponseBody) == "fast" })
        #expect(sink.transactions.contains { $0.type == "dns" && $0.query == "A example.com" })
    }

    // MARK: - 7. Expanded MIMESniffer & multi-link .filtered()

    @Test("MIMESniffer inherits SwiftPacketCore 0.4 formats and .filtered() handles mixed link types")
    func mimeAndMultiLinkFilter() async throws {
        // Formats newly added via SwiftPacketCore.MIMESniffer:
        #expect(MIMESniffer.sniff(Array("-----BEGIN CERTIFICATE-----\n".utf8)) == "application/x-pem-file")
        #expect(MIMESniffer.sniff([0x52, 0x49, 0x46, 0x46, 0, 0, 0, 0, 0x57, 0x41, 0x56, 0x45]) == "audio/wav")
        #expect(MIMESniffer.sniff([0x49, 0x49, 0x2A, 0x00]) == "image/tiff")

        // Mixed Ethernet + Raw IP stream filtered with a single .filtered() stage.
        let ethDNS = PcapFixture.captured(PcapFixture.dnsQueryFrame(), at: Date(timeIntervalSince1970: 1))
        let rawIPBytes = Data(PcapFixture.dnsResponseFrame().dropFirst(14))
        let rawDNS = CapturedPacket(
            data: rawIPBytes,
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 2),
                captureLength: rawIPBytes.count, originalLength: rawIPBytes.count),
            linkType: .raw)
        let ethTCP = PcapFixture.captured(PcapFixture.tcpSynFrame(), at: Date(timeIntervalSince1970: 3))

        let stream = AsyncStream<CapturedPacket> { continuation in
            continuation.yield(ethDNS)
            continuation.yield(rawDNS)
            continuation.yield(ethTCP)
            continuation.finish()
        }
        var kept: [LinkType] = []
        for try await pkt in try stream.filtered("udp port 53") {
            kept.append(pkt.linkType)
        }
        #expect(kept == [.ethernet, .raw])
    }
}
