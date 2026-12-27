import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// F2: the `CapturedPacket`-preserving IP defragmentation adapter.
@Suite("IP defragmentation")
struct DefragTests {
    @Test("A fragmented DNS query is reassembled and decodes downstream")
    func fragmentedQueryReassembles() async throws {
        // The 71-byte query splits into three fragments; no downstream
        // consumer could parse any of them alone.
        var frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        #expect(frames.count == 3)
        frames.append(PcapFixture.dnsResponseFrame())

        var session = DecodedSession()
        var seen: [(ports: (UInt16, UInt16)?, payloadBytes: Int)] = []
        for try await captured in replay(frames).defragmented() {
            session.decode(captured)
            let transport = session.transport
            seen.append(
                (
                    transport.map { ($0.sourcePort, $0.destinationPort) },
                    transport?.payload.count ?? 0
                ))
        }

        // Downstream saw two packets: the reassembled query, the response —
        // and the reassembled datagram decodes like any other packet.
        #expect(seen.count == 2)
        #expect(seen[0].ports?.0 == 54321 && seen[0].ports?.1 == 53)
        #expect(seen[0].payloadBytes == 29)  // the whole DNS message
        #expect(seen[1].ports?.0 == 53 && seen[1].ports?.1 == 54321)
    }

    @Test("The reassembled datagram keeps the CapturedPacket shape")
    func reassembledShape() async throws {
        let frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        var reassembled: [CapturedPacket] = []
        for try await captured in replay(frames).defragmented() {
            reassembled.append(captured)
        }
        let packet = try #require(reassembled.first)
        // Bare IP, no synthetic Ethernet framing; still a decodable source.
        #expect(packet.linkType == .raw)
        var session = DecodedSession()
        session.decode(packet)
        #expect(session.ipv4 != nil)
        #expect(session.weirds.isEmpty)  // checksums re-computed correctly
    }

    @Test("Unfragmented traffic passes through byte-identical")
    func passThrough() async throws {
        let frames = [PcapFixture.dnsQueryFrame(), PcapFixture.tcpSynFrame()]
        var seen: [Data] = []
        for try await packet in replay(frames).defragmented() {
            seen.append(packet.data)
        }
        #expect(seen == frames.map { Data($0) })
    }

    @Test("An incomplete datagram is held back, not delivered broken")
    func incompleteHeldBack() async throws {
        // Drop the last fragment: nothing should reach the consumer.
        let fragments = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        var count = 0
        for try await _ in replay(Array(fragments.dropLast())).defragmented() {
            count += 1
        }
        #expect(count == 0)
    }

    @Test("The adapter composes with the bridge's file source")
    func composesWithFileSource() async throws {
        var frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        frames.append(PcapFixture.dnsResponseFrame())
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try openFileSource(path: url.path)
        var count = 0
        for try await _ in source.packets().defragmented() {
            count += 1
        }
        #expect(count == 2)
    }

    @Test("QinQ (0x88A8) frames are not skipped by the non-fragment fast path")
    func qinqNotSkippedByFastPath() {
        var frame = Array(repeating: UInt8(0), count: 40)
        frame[12] = 0x88
        frame[13] = 0xA8
        let packet = PcapFixture.captured(frame)
        #expect(DefragmentedPackets<AsyncStream<CapturedPacket>>.AsyncIterator.definitelyNotFragment(packet) == false)
    }
}
