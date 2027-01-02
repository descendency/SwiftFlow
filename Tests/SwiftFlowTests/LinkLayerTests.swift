import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

@Suite("Captures with other link layers")
struct LinkLayerTests {
    private final class Flows: @unchecked Sendable { var services: [String?] = [] }

    private func run(
        _ packets: [(bytes: [UInt8], link: LinkType)], workers: Int = 0
    ) async throws -> (summary: FlowEngine.Summary, services: [String?]) {
        let flows = Flows()
        var bus = FlowEventBus()
        bus.subscribe { if case .flow(let flow) = $0 { flows.services.append(flow.service) } }
        let source = AsyncStream<CapturedPacket> { stream in
            for (index, packet) in packets.enumerated() {
                let time = Date(timeIntervalSince1970: 1_700_000_000 + Double(index))
                let info = CaptureInfo(
                    timestamp: time, captureLength: packet.bytes.count, originalLength: packet.bytes.count)
                stream.yield(CapturedPacket(data: Data(packet.bytes), info: info, linkType: packet.link))
            }
            stream.finish()
        }
        let engine = FlowEngine(analyzers: AnalyzerRegistry())
        let summary = workers == 0
            ? try await engine.run(source, bus: bus)
            : try await engine.runParallel(source, bus: bus, workers: workers)
        return (summary, flows.services)
    }

    @Test("every link type around the same packets gives the same flow")
    func flows() async throws {
        let ip = Array(PcapFixture.dnsQueryFrame().dropFirst(14))
        let snap: [UInt8] = [0xAA, 0xAA, 3, 0, 0, 0, 8, 0]
        let size = UInt8(ip.count + 4)
        let variants: [(bytes: [UInt8], link: LinkType)] = [
            (ip, .raw), (ip, .ipv4), ([0xFF, 3, 0, 0x21] + ip, .ppp),
            ([0x50] + [UInt8](repeating: 2, count: 12) + snap + ip, .fddi),
            ([2, 0, 0, 1, size, 0, 9, 0] + ip, .nflog),
        ]
        for variant in variants {
            let result = try await run([variant])
            #expect(result.services == ["dns"], "\(variant.link)")
            #expect(result.summary.unread.isEmpty)
        }
    }

    @Test("frames that cannot be read are counted by kind", arguments: [0, 3])
    func unread(workers: Int) async throws {
        let macs = [UInt8](repeating: 2, count: 12)
        let frames: [(bytes: [UInt8], link: LinkType)] = [
            ([1, 2, 3], LinkType(rawValue: 230)), ([4, 5, 6], LinkType(rawValue: 230)),
            (macs + [0x66, 0x66, 1, 2], .ethernet),
            (macs + [0x81, 0, 0, 5, 0x66, 0x66, 1, 2], .ethernet),
            (macs + [0, 4, 0xE0, 0xE0, 3, 9], .ethernet),
            // Link control of PPP is no traffic, and ARP is read.
            ([0xFF, 3, 0xC0, 0x21, 1, 1, 0, 4], .ppp),
            (macs + [8, 6, 0, 1, 8, 0, 6, 4, 0, 1] + [UInt8](repeating: 1, count: 20), .ethernet),
            (PcapFixture.dnsQueryFrame(), .ethernet),
        ]
        let unread = try await run(frames, workers: workers).summary.unread
        #expect(unread.counts == [.linkType(LinkType(rawValue: 230)): 2, .etherType(0x6666): 2, .llc(0xE0): 1])
        #expect(
            unread.summaryText
                == "5 frames could not be read: 2 with EtherType 0x6666, "
                + "2 with link type 230 (IEEE802_15_4_NOFCS), 1 with LLC service 0xe0")
    }

    @Test("QUIC is found on any port")
    func quicPorts() async throws {
        let file = try #require(Bundle.module.url(forResource: "protocols", withExtension: "pcap", subdirectory: "Fixtures"))
        func connections(onPort port: UInt16) async throws -> [String] {
            let found = Names()
            var bus = FlowEventBus()
            bus.subscribe {
                if case .transaction(let quic, _) = $0, quic.type == "quic" {
                    found.names.append("\(quic.server.port) \(quic.query ?? "-")")
                }
            }
            let reader = try CaptureFileReader(data: try Data(contentsOf: file))
            var packets: [CapturedPacket] = []
            for try await packet in reader.packets() {
                var bytes = [UInt8](packet.data)
                // UDP directly in IPv4 or IPv6, on Ethernet
                let udp = bytes.count > 62 && bytes[12] == 8 && bytes[23] == 17 ? 34
                    : bytes.count > 62 && bytes[12] == 0x86 && bytes[20] == 17 ? 54 : nil
                if let udp {
                    for at in [udp, udp + 2] where bytes[at] == 1 && bytes[at + 1] == 0xBB {
                        (bytes[at], bytes[at + 1]) = (UInt8(port >> 8), UInt8(port & 0xFF))
                    }
                }
                packets.append(CapturedPacket(data: Data(bytes), info: packet.info, linkType: packet.linkType))
            }
            let source = AsyncStream<CapturedPacket> { stream in
                for packet in packets { stream.yield(packet) }
                stream.finish()
            }
            _ = try await FlowEngine(analyzers: AnalyzerRegistry()).run(source, bus: bus)
            return found.names
        }
        let usual = try await connections(onPort: 443)
        #expect(!usual.isEmpty)
        let moved = try await connections(onPort: 4433)
        #expect(moved == usual.map { $0.replacingOccurrences(of: "443 ", with: "4433 ") })
    }

    private final class Names: @unchecked Sendable { var names: [String] = [] }
}
