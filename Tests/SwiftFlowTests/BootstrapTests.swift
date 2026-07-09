import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// F0: the package links against SwiftPacket and the fixture harness
/// round-trips through the bridge's file source.
@Suite("Bootstrap")
struct BootstrapTests {
    @Test("A fixture pcap reads back through the bridge, packet for packet")
    func fixtureRoundTrip() async throws {
        let frames = [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.tcpSynFrame(),
            PcapFixture.dnsResponseFrame(),
        ]
        let url = try PcapFixture.write(frames: frames)
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try openFileSource(path: url.path)
        var read: [Data] = []
        for try await packet in source.packets() {
            read.append(packet.data)
        }
        #expect(read == frames.map { Data($0) })
    }

    @Test("A bridge-read packet decodes through SwiftPacket")
    func linkage() async throws {
        let url = try PcapFixture.write(frames: [PcapFixture.dnsQueryFrame()])
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try openFileSource(path: url.path)
        var count = 0
        for try await captured in source.packets() {
            count += 1
            let packet = captured.decoded(using: .standard)
            #expect(packet.layer(UDP.self)?.destinationPort == 53)
            #expect(captured.byteCount == 71)
        }
        #expect(count == 1)
    }

    @Test("A BPF filter narrows the file source")
    func filtered() async throws {
        let url = try PcapFixture.write(frames: [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.tcpSynFrame(),
        ])
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try openFileSource(path: url.path, filter: "udp port 53")
        var count = 0
        for try await _ in source.packets() { count += 1 }
        #expect(count == 1)
    }
}
