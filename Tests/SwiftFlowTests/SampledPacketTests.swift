import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

@Suite("Packets and counters of sFlow")
struct SampledPacketTests {
    private struct Sent: Decodable {
        let kind: String
        let fields: [String: String]
        let lost: Bool?
    }
    private final class Found: @unchecked Sendable {
        var packets: [ExportedFlow] = []
        var counters: [ExportedCounters] = []
        var weirds: Set<String> = []
        var services: Set<String> = []
    }

    private func run(_ name: String, workers: Int) async throws -> (Found, FlowEngine.Summary) {
        let found = Found()
        var bus = FlowEventBus()
        bus.subscribe {
            switch $0 {
            case .exportedFlow(let flow, _): found.packets.append(flow)
            case .exportedCounters(let counters, _): found.counters.append(counters)
            case .weird(let weird): found.weirds.insert(weird.name)
            case .flow(let flow): found.services.insert(flow.service ?? "-")
            default: break
            }
        }
        let engine = FlowEngine(
            analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false, weirdDetection: true))
        let reader = try CaptureFileReader(data: ProtocolRecordTests.fixture("export-\(name).pcap"))
        defer { reader.close() }
        let summary =
            workers == 0
            ? try await engine.run(reader.packets(), bus: bus)
            : try await engine.runParallel(reader.packets(), bus: bus, workers: workers)
        return (found, summary)
    }

    @Test("Every sample is read as it was sent", arguments: ["sflow", "sflow-fields"], [0, 2])
    func samples(name: String, workers: Int) async throws {
        let truth = try ProtocolRecordTests.fixture("export-\(name).jsonl").split(separator: 10)
            .map { try JSONDecoder().decode(Sent.self, from: Data($0)) }
        let (found, summary) = try await run(name, workers: workers)
        #expect(found.services == ["sflow"])
        #expect(found.weirds == (truth.contains { $0.lost == true } ? [Weird.Name.flowExportGap] : []))
        #expect(summary.exportedFlows == found.packets.count && summary.exportedCounters == found.counters.count)

        let packets = truth.filter { $0.kind == "packet" && $0.lost != true }.map(\.fields)
        #expect(packets.count == found.packets.count)
        for (sent, flow) in zip(packets, found.packets) {
            #expect(flow.source.address.description == sent["source"] && flow.destination.address.description == sent["destination"])
            #expect(String(flow.source.port) == sent["sourcePort"] && String(flow.destination.port) == sent["destinationPort"])
            #expect(String(flow.transport.rawValue) == sent["protocol"] && flow.packets == 1)
            #expect(flow.bytes.map(String.init) == sent["octets"] && flow.samplingInterval.map(String.init) == sent["sampling"])
            #expect(flow.tcpFlags.map { String($0.rawValue) } == sent["tcpFlags"])
            #expect(flow.input.map(String.init) == sent["input"] && flow.output.map(String.init) == sent["output"])
            for detail in ["samplePool", "frameLength", "sourceMacAddress", "vlanId", "bgpDestinationAsNumber", "url", "outputCount"] {
                #expect(flow.details?[detail].first == sent[detail], "\(detail)")
            }
        }
        let counters = truth.filter { $0.kind == "counters" && $0.lost != true }.map(\.fields)
        #expect(counters.count == found.counters.count)
        for (sent, counters) in zip(counters, found.counters) {
            #expect(String(counters.sourceIndex) == sent["sourceIndex"])
            #expect(counters.interface.map { String($0.inBytes) } == sent["inOctets"])
            #expect(counters.interface.map { String($0.outUnicast) } == sent["outUnicast"])
            #expect(counters.interface?.name == sent["name"])
            for detail in ["dot3StatsSymbolErrors", "octets", "load5Seconds", "freeMemory"] {
                #expect(counters.details?[detail].first == sent[detail], "\(detail)")
            }
        }
    }

    @Test("Gaps, restarts and damage")
    func sequences() throws {
        let end = FlowEndpoint(address: .v4([10, 0, 0, 1]), port: 6343)
        func datagram(_ sequence: UInt8, agent: UInt8 = 1, high: UInt8 = 0) -> Data {
            Data([0, 0, 0, 5, 0, 0, 0, 1, 10, 0, 0, agent, 0, 0, 0, 0, high, 0, 0, sequence, 0, 0, 0, 1, 0, 0, 0, 0])
        }
        var reader = FlowExportReader()
        func missed(_ data: Data) -> Int? { reader.read(data, from: end, to: end)?.missed }
        #expect([datagram(9), datagram(10), datagram(13), datagram(12), datagram(14)].map(missed) == [0, 0, 2, 0, 0])
        // Another agent has numbers of its own.
        #expect([datagram(1, agent: 2), datagram(15), datagram(2, agent: 2)].map(missed) == [0, 0, 0])
        // After a restart the numbers begin again.
        #expect([datagram(1, agent: 3, high: 9), datagram(1, agent: 3), datagram(3, agent: 3)].map(missed) == [0, 0, 1])
        let cut = reader.read(datagram(1).dropLast(3), from: end, to: end)
        #expect(cut?.isMalformed == true && cut?.format == "sflow")
        var promise = datagram(16)
        promise[promise.count - 1] = 200
        #expect(reader.read(promise, from: end, to: end)?.isMalformed == true)
    }
}
