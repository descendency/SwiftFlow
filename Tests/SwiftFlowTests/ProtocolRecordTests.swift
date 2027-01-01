import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Every record of connections that SwiftPacketBench made.
///
/// `Fixtures/protocols.pcap` holds 369 connections that show nearly every
/// behaviour of 20 protocols, and `protocols.keys` their secrets.
/// SwiftPacketBench compared the records with what its generator expects, and
/// `protocols.txt` keeps them. Set `UPDATE_RECORDS` to a path to write what each
/// number of workers finds, and check it with `flow-check --secrets` there.
@Suite("Protocol records")
struct ProtocolRecordTests {
    private final class Sink: @unchecked Sendable {
        var lines: [String: [String]] = [:]
        func add(_ client: FlowEndpoint, _ server: FlowEndpoint, _ line: String) {
            lines["\(client) \(server)", default: []].append(line)
        }
        var text: String {
            lines.sorted { $0.key < $1.key }
                .map { "# \($0.key)\n" + $0.value.sorted().joined(separator: "\n") + "\n" }.joined()
        }
    }

    static func fixture(_ name: String) throws -> Data {
        let url = try #require(Bundle.module.url(forResource: "Fixtures/\(name)", withExtension: nil))
        return try Data(contentsOf: url)
    }

    private static func text(_ details: ProtocolDetails?) -> String {
        let values = (details?.values ?? [:]).sorted { $0.key < $1.key }
        return values.map { "\($0.key)=\($0.value.joined(separator: ","))" }.joined(separator: " ")
            .replacingOccurrences(of: "\n", with: "\\n").replacingOccurrences(of: "\r", with: "\\r")
    }

    private func records(workers: Int, secrets: SessionSecrets) async throws -> String {
        var registry = AnalyzerRegistry()
        registry.register(HTTP2ConnectionAnalyzer.self)
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(RESPConnectionAnalyzer.self)
        registry.register(DNSTCPConnectionAnalyzer.self)
        registry.register(KerberosConnectionAnalyzer.self)
        registry.register(SIPConnectionAnalyzer.self)
        registry.register(SyslogConnectionAnalyzer.self)
        registry.register(ModbusConnectionAnalyzer.self)
        registry.register(BGPConnectionAnalyzer.self)
        registry.register(secrets: secrets)
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let record, _):
                let files = record.files.map { "\($0.name ?? "-"):\($0.totalBytes):\($0.sha256)" }
                let parts: [String] = [
                    record.type, record.query ?? "", record.response ?? "", record.status.rawValue,
                    Self.text(record.details), files.joined(separator: ","),
                ]
                let line = parts.joined(separator: "|").replacingOccurrences(of: "\n", with: "\\n")
                    .replacingOccurrences(of: "\r", with: "\\r")
                sink.add(record.client, record.server, line)
            case .flow(let flow):
                let line = "flow|\(flow.service ?? "-")|\(Self.text(flow.details))"
                sink.add(flow.originator, flow.responder, line)
            default: break
            }
        }
        let reader = try CaptureFileReader(data: Self.fixture("protocols.pcap"))
        defer { reader.close() }
        let engine = FlowEngine(
            analyzers: registry, configuration: .init(quic: .init(keyLog: secrets.tls), packetEvents: false))
        let packets = reader.packets().defragmented()
        _ =
            workers == 0
            ? try await engine.run(packets, bus: bus)
            : try await engine.runParallel(packets, bus: bus, workers: workers)
        return sink.text
    }

    @Test("The records of every connection", arguments: [0, 3])
    func records(workers: Int) async throws {
        var secrets = SessionSecrets.parse(String(decoding: try Self.fixture("protocols.keys"), as: UTF8.self))
        secrets.tacacs = "bench-secret"
        let found = try await records(workers: workers, secrets: secrets)
        if let path = ProcessInfo.processInfo.environment["UPDATE_RECORDS"] {
            try Data(found.utf8).write(to: URL(fileURLWithPath: path + ".\(workers)"))
            return
        }
        let wanted = String(decoding: try Self.fixture("protocols.txt"), as: UTF8.self)
        func blocks(_ text: String) -> [String] { text.components(separatedBy: "\n# ") }
        let (left, right) = (blocks(wanted), blocks(found))
        #expect(left.count == right.count)
        for (want, got) in zip(left, right) where want != got {
            Issue.record("expected \(want)\nfound \(got)")
            break
        }
    }

    // MARK: Flow records of exporters

    private struct Exported: Decodable {
        struct Reverse: Decodable { let packets, octets: UInt64 }
        let source, destination: String
        let sourcePort, destinationPort: UInt16
        let `protocol`: UInt8
        let packets, octets, firstMillisecond, lastMillisecond: UInt64
        let reverse: Reverse?
        let lost, unread: Bool?
    }

    @Test("Flow records of NetFlow and IPFIX", arguments: ["netflow5", "netflow9", "ipfix", "ipfix-tcp"], [0, 2])
    func exports(name: String, workers: Int) async throws {
        final class Found: @unchecked Sendable {
            var flows: [ExportedFlow] = []
            var weirds: Set<String> = []
            var services: Set<String> = []
        }
        let truth = try Self.fixture("export-\(name).jsonl").split(separator: 10)
            .map { try JSONDecoder().decode(Exported.self, from: Data($0)) }
        let found = Found()
        var bus = FlowEventBus()
        bus.subscribe {
            switch $0 {
            case .exportedFlow(let flow, _): found.flows.append(flow)
            case .weird(let weird): found.weirds.insert(weird.name)
            case .flow(let flow): found.services.insert(flow.service ?? "-")
            default: break
            }
        }
        let engine = FlowEngine(
            analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false, weirdDetection: true))
        let reader = try CaptureFileReader(data: Self.fixture("export-\(name).pcap"))
        defer { reader.close() }
        let summary =
            workers == 0
            ? try await engine.run(reader.packets(), bus: bus)
            : try await engine.runParallel(reader.packets(), bus: bus, workers: workers)
        #expect(summary.exportedFlows == found.flows.count)
        #expect(found.services == [name.hasPrefix("ipfix") ? "ipfix" : "netflow"])
        let hasGaps = truth.contains { $0.lost == true }
        #expect(found.weirds.contains(Weird.Name.flowExportGap) == hasGaps)
        #expect(found.weirds.contains(Weird.Name.flowExportWithoutTemplate) == truth.contains { $0.unread == true })
        let readable = truth.filter { $0.lost != true && $0.unread != true }
        #expect(readable.count == found.flows.count)
        for (want, got) in zip(readable, found.flows) {
            #expect(got.source.address.description == want.source && got.source.port == want.sourcePort)
            #expect(got.destination.address.description == want.destination && got.destination.port == want.destinationPort)
            #expect(got.transport.rawValue == want.protocol && got.packets == want.packets && got.bytes == want.octets)
            #expect(got.reversePackets == want.reverse?.packets && got.reverseBytes == want.reverse?.octets)
            let start = try #require(got.start).timeIntervalSince1970 * 1000
            let end = try #require(got.end).timeIntervalSince1970 * 1000
            // NetFlow 9 gives the time of its clock in whole seconds.
            let tolerance = name == "netflow9" ? 1000.0 : 1.5
            #expect(abs(start - Double(want.firstMillisecond)) <= tolerance)
            #expect(abs(end - Double(want.lastMillisecond)) <= tolerance)
            #expect(got.uid != nil)
        }
    }

    @Test("Damaged exports never stop the reader")
    func damage() throws {
        var reader = FlowExportReader(configuration: .init(maxExporters: 2, maxTemplates: 2))
        let collector = FlowEndpoint(address: .v4([10, 0, 0, 9]), port: 4739)
        let data = try Self.fixture("export-ipfix.pcap")
        for seed in 0..<2000 {
            let start = seed * 37 % (data.count - 1500)
            var message = Data([0, [5, 9, 10][seed % 3]]) + data[start..<(start + 300 + seed % 1000)]
            message[seed % message.count] ^= 0x41
            let exporter = FlowEndpoint(address: .v4([10, 0, 0, UInt8(seed % 5)]), port: 999)
            _ = reader.read(message, from: exporter, to: collector)
            _ = reader.read(file: message, from: exporter, to: collector)
        }
    }
}
