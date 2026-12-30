import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// Deterministic RNG (SplitMix64) so fuzz corpora are reproducible.
struct SeededRNG: RandomNumberGenerator {
    private var state: UInt64
    init(seed: UInt64) { state = seed }
    mutating func next() -> UInt64 {
        state = state &+ 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}

/// F1: the decode-once session — views, anomaly detection, reuse, and parity
/// with `Packet.decode`.
@Suite("DecodedSession")
struct DecodedSessionTests {
    @Test("A copy of a session keeps its packet when the original moves on")
    func copiesAreIndependent() throws {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        let dns = session
        session.decode(PcapFixture.captured(PcapFixture.tcpFrame(fromClient: true, seq: 7, flags: .init(syn: true))))
        #expect(session.tcp?.sequenceNumber == 7 && session.dnsSample == nil)
        #expect(dns.tcp == nil && dns.dnsSample != nil)
        let tcp = session
        session.reset()
        #expect(session.tcp == nil && session.flowKey == nil && session.timestamp == nil)
        #expect(tcp.tcp?.sequenceNumber == 7 && tcp.flowKey?.transport == .tcp)
    }

    @Test("A TCP frame exposes the transport and flow views")
    func tcpViews() {
        let frame = PcapFixture.tcpFrame(
            fromClient: true, seq: 1000,
            flags: .init(syn: true), payload: [])
        var session = DecodedSession()
        session.decode(PcapFixture.captured(frame))

        #expect(session.ipProtocol == .tcp)
        #expect(session.ttl == 64)
        #expect(session.sourceAddress == IPAddress("10.0.0.2"))
        #expect(session.destinationAddress == IPAddress("93.184.216.34"))

        let transport = session.transport
        #expect(transport?.sourcePort == 49152)
        #expect(transport?.destinationPort == 80)
        #expect(transport?.flags?.contains(.syn) == true)
        #expect(transport?.flags?.contains(.ack) == false)

        let segment = session.tcpSegment
        #expect(segment?.sequence == 1000)
        #expect(segment?.syn == true)
        #expect(segment?.payload.isEmpty == true)
        #expect(segment?.bytes == frame.count)
    }

    @Test("Both directions of a conversation produce equal flow keys")
    func canonicalFlowKey() {
        var query = DecodedSession()
        query.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        var response = DecodedSession()
        response.decode(PcapFixture.captured(PcapFixture.dnsResponseFrame()))

        #expect(query.flowKey != nil)
        #expect(query.flowKey == response.flowKey)
        #expect(query.sourceEndpoint == response.destinationEndpoint)
    }

    @Test("Datagram bytes leave out Ethernet, VLAN tags and padding")
    func datagramBytes() throws {
        let frame = PcapFixture.dnsQueryFrame()
        let raw = CapturedPacket(
            data: Data(frame.dropFirst(14)),
            info: CaptureInfo(
                timestamp: Date(timeIntervalSince1970: 1), captureLength: frame.count - 14,
                originalLength: frame.count - 14),
            linkType: .raw)
        let packets = [
            PcapFixture.captured(frame, at: Date(timeIntervalSince1970: 1)),
            PcapFixture.captured(PcapFixture.vlanTagged(frame), at: Date(timeIntervalSince1970: 1)),
            PcapFixture.captured(frame + [0, 0, 0, 0, 0, 0], at: Date(timeIntervalSince1970: 1)), raw,
        ]
        var table = FlowTable()
        for (index, packet) in packets.enumerated() {
            var session = DecodedSession()
            session.decode(packet)
            let sample = try #require(session.flowPacket)
            #expect(sample.datagramBytes == frame.count - 14, "packet \(index)")
            _ = table.observe(sample)
        }
        let flow = try #require(table.flush().first)
        #expect(flow.originatorDatagramBytes == 4 * (frame.count - 14))
        #expect(flow.originatorIPBytes == 4 * frame.count + 4 + 6 - 14)
        #expect(flow.withService("dns").originatorDatagramBytes == flow.originatorDatagramBytes)
    }

    @Test("A flow packet carries accounting facts from one decode")
    func flowPacketView() throws {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        let sample = try #require(session.flowPacket)
        #expect(sample.transport == .udp)
        #expect(sample.ipBytes == 71)
        #expect(sample.payloadBytes == 29)  // the DNS message
        #expect(sample.source.port == 54321)
        #expect(sample.destination.port == 53)
        #expect(!sample.syn && !sample.ack)
    }

    @Test("ICMP folds to a portless flow with type/code carried separately")
    func icmpViews() throws {
        var request = DecodedSession()
        request.decode(PcapFixture.captured(PcapFixture.icmpFrame(type: 8, code: 0)))
        var reply = DecodedSession()
        reply.decode(
            PcapFixture.captured(
                PcapFixture.icmpFrame(
                    type: 0, code: 0,
                    source: (192, 0, 2, 1), destination: (10, 0, 0, 2))))

        let sample = try #require(request.flowPacket)
        #expect(sample.transport == .icmp)
        #expect(sample.icmpType == 8)
        #expect(sample.icmpCode == 0)
        #expect(sample.source.port == 0)
        // Request and reply share one flow key (addresses alone).
        #expect(request.flowKey == reply.flowKey)
    }

    @Test("A VLAN-tagged frame still decodes and yields a flow key")
    func vlanTagged() {
        let frame = PcapFixture.vlanTagged(PcapFixture.dnsQueryFrame())
        var session = DecodedSession()
        session.decode(PcapFixture.captured(frame))
        #expect(session.udp?.destinationPort == 53)
        #expect(session.flowKey != nil)
        #expect(session.layerTypes.contains(.vlan))
    }

    @Test("The session resets fully between packets")
    func reuse() {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        #expect(session.udp != nil)

        session.decode(PcapFixture.captured(PcapFixture.tcpSynFrame()))
        #expect(session.udp == nil)  // no stale UDP slot
        #expect(session.tcp != nil)
        #expect(session.transport?.destinationPort == 80)

        session.decode(PcapFixture.captured(PcapFixture.icmpFrame(type: 8, code: 0)))
        #expect(session.tcp == nil)
        #expect(session.icmpv4?.type == 8)
    }

    @Test("layer(_:) reaches boxed overflow layers")
    func overflowLayer() {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        #expect(session.layer(DNS.self)?.questions.first?.name == "example.com")
        #expect(session.layer(UDP.self)?.destinationPort == 53)
    }

    // MARK: Anomalies (weirds), computed in-session

    @Test("A clean packet produces no weirds")
    func cleanPacket() {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        #expect(session.weirds.isEmpty)
    }

    @Test("A corrupted IPv4 header checksum is flagged")
    func badIPChecksum() throws {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.badIPChecksumFrame()))
        let weird = try #require(session.weirds.first { $0.name == Weird.Name.badIPChecksum })
        #expect(weird.source?.address == IPAddress("10.0.0.2"))
        #expect(weird.destination?.address == IPAddress("8.8.8.8"))
    }

    @Test("A corrupted TCP checksum is flagged")
    func badTCPChecksum() {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.badTCPChecksumFrame()))
        #expect(session.weirds.contains { $0.name == Weird.Name.badTCPChecksum })
    }

    @Test("A corrupted UDP checksum is flagged")
    func badUDPChecksum() {
        var session = DecodedSession()
        session.decode(PcapFixture.captured(PcapFixture.badUDPChecksumFrame()))
        #expect(session.weirds.contains { $0.name == Weird.Name.badUDPChecksum })
    }

    @Test("A malformed header surfaces as decode_failure")
    func decodeFailure() {
        // An Ethernet frame claiming IPv4 but with a truncated IP header.
        var frame: [UInt8] = Array(repeating: 0, count: 12)  // MACs
        frame.append(contentsOf: [0x08, 0x00])  // EtherType IPv4
        frame.append(contentsOf: [0x45, 0x00, 0x00])  // 3 bytes, then nothing
        var session = DecodedSession()
        session.decode(PcapFixture.captured(frame))
        #expect(session.weirds.contains { $0.name == Weird.Name.decodeFailure })
    }

    // MARK: Parity with Packet.decode

    /// The corpus: every fixture frame, plus truncations and random single-
    /// byte mutations of each (seeded, so failures reproduce).
    private static func corpus() -> [[UInt8]] {
        let base: [[UInt8]] = [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
            PcapFixture.tcpSynFrame(),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1, flags: .init(ack: true, psh: true),
                payload: Array("GET / HTTP/1.1\r\n\r\n".utf8)),
            PcapFixture.icmpFrame(type: 8, code: 0),
            PcapFixture.icmpFrame(type: 3, code: 1),
            PcapFixture.vlanTagged(PcapFixture.dnsQueryFrame()),
            PcapFixture.badIPChecksumFrame(),
        ]
        var corpus = base
        var rng = SeededRNG(seed: 0xF10)
        for frame in base {
            // Truncations at a few depths (link, IP, transport, payload).
            for keep in [10, 14, 20, 34, 40] where keep < frame.count {
                corpus.append(Array(frame.prefix(keep)))
            }
            // Random single-byte mutations.
            for _ in 0..<8 {
                var mutated = frame
                let index = Int.random(in: 0..<mutated.count, using: &rng)
                mutated[index] ^= UInt8.random(in: 1...255, using: &rng)
                corpus.append(mutated)
            }
        }
        return corpus
    }

    @Test("DecodedSession agrees with Packet.decode across a fuzz corpus")
    func parity() {
        var session = DecodedSession()
        for frame in Self.corpus() {
            let captured = PcapFixture.captured(frame)
            session.decode(captured)
            let packet = captured.decoded(using: .standard)

            // Same layers decoded, in the same order.
            #expect(
                session.summary == packet.layers.map { type(of: $0).layerType.name }
                    .joined(separator: " | "),
                "frame: \(frame.map { String(format: "%02x", $0) }.joined())")

            // Same transport facts.
            #expect(session.tcp?.sourcePort == packet.layer(TCP.self)?.sourcePort)
            #expect(session.tcp?.sequenceNumber == packet.layer(TCP.self)?.sequenceNumber)
            #expect(session.udp?.destinationPort == packet.layer(UDP.self)?.destinationPort)
            #expect(session.tcp?.payload == packet.layer(TCP.self)?.payload)
            #expect(session.udp?.payload == packet.layer(UDP.self)?.payload)
            #expect(session.icmpv4?.type == packet.layer(ICMPv4.self)?.type)

            // Same addresses.
            #expect(
                session.ipv4?.sourceAddress == packet.layer(IPv4.self)?.sourceAddress)
            #expect(
                session.ipv4?.destinationAddress == packet.layer(IPv4.self)?.destinationAddress)

            // Same failure verdict.
            #expect((session.decodeFailure != nil) == (packet.decodeFailure != nil))
        }
    }
}
