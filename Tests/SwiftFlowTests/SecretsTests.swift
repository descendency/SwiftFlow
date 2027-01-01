import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Encrypted connections of SwiftPacketBench, with and without their secrets.
///
/// `Fixtures/secrets.pcap` holds one connection for each way in which
/// something starts to be encrypted. `secrets.json` has the key log and the
/// records that the generator, not SwiftFlow, expects for both cases.
@Suite("Secrets")
struct SecretsTests {
    private struct Truth: Decodable {
        struct Connection: Decodable {
            let name: String
            let sealed, opened: [String]
        }
        let keyLog: [String]
        let flows: [String: Connection]
    }
    private final class Sink: @unchecked Sendable {
        var records: [String: [String]] = [:]
        var last: [String: String] = [:]
    }

    private static func fixture(_ name: String) throws -> Data {
        let url = try #require(
            Bundle.module.url(forResource: "Fixtures/\(name)", withExtension: nil))
        return try Data(contentsOf: url)
    }

    private func records(
        keyLog: SSLKeyLog?, workers: Int, change: (Int, inout Data) -> Bool = { _, _ in true }
    ) async throws -> [String: [String]] {
        var registry = AnalyzerRegistry()
        registry.register(HTTP2ConnectionAnalyzer.self)
        registry.register(HTTPConnectionAnalyzer.self)
        // The later registration counts, also where the content decides, as for
        // the data connections of FTP.
        registry.register(TLSConnectionAnalyzer.self)
        registry.registerTLS(keyLog: keyLog)
        registry.registerUpgrades(keyLog: keyLog)
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { event in
            guard case .transaction(let record, _) = event else { return }
            let flow = "\(record.client.port)-\(record.server.port)"
            let parts: [String] = [
                record.type, record.query ?? "", record.response ?? "", record.status.rawValue,
                record.bufferText(.tlsCertSubject) ?? "",
            ]
            sink.records[flow, default: []].append(parts.joined(separator: " | "))
        }
        var packets: [CapturedPacket] = []
        var index = 0
        let reader = try CaptureFileReader(data: Self.fixture("secrets.pcap"))
        defer { reader.close() }
        for try await packet in reader.packets() {
            var data = packet.data
            index += 1
            if change(index, &data) {
                packets.append(
                    CapturedPacket(data: data, info: packet.info, linkType: packet.linkType))
            }
        }
        let source = AsyncStream { stream in
            for packet in packets { stream.yield(packet) }
            stream.finish()
        }
        let engine = FlowEngine(
            analyzers: registry,
            configuration: .init(quic: .init(keyLog: keyLog), packetEvents: false))
        _ =
            workers == 0
            ? try await engine.run(source, bus: bus)
            : try await engine.runParallel(source, bus: bus, workers: workers)
        return sink.records.mapValues { $0.sorted() }
    }

    @Test("The records of every connection", arguments: [false, true], [0, 3])
    func records(hasSecrets: Bool, workers: Int) async throws {
        let truth = try JSONDecoder().decode(Truth.self, from: Self.fixture("secrets.json"))
        let keyLog = SSLKeyLog.parse(truth.keyLog.joined(separator: "\n"))
        let found = try await records(keyLog: hasSecrets ? keyLog : nil, workers: workers)
        #expect(truth.flows.count == 26)
        for (flow, wanted) in truth.flows {
            let list = hasSecrets ? wanted.opened : wanted.sealed
            #expect(found[flow] ?? [] == list, "\(wanted.name)")
        }
    }

    @Test("Lost and damaged packets hide records but never invent any")
    func damage() async throws {
        let truth = try JSONDecoder().decode(Truth.self, from: Self.fixture("secrets.json"))
        let keyLog = SSLKeyLog.parse(truth.keyLog.joined(separator: "\n"))
        func request(_ record: String) -> String {
            record.components(separatedBy: " | ").prefix(2).joined(separator: " ")
        }
        let requests = Set(truth.flows.values.flatMap(\.opened).map(request))
        for seed in 0..<12 {
            let found = try await records(keyLog: keyLog, workers: 0) { index, data in
                if (index * 7 + seed) % 31 == 0 { return false }
                if (index * 5 + seed) % 23 == 0, data.count > 100 {
                    data[data.startIndex + 60 + index * 13 % (data.count - 60)] ^= 0x40
                }
                return true
            }
            #expect(found.count > 20, "seed \(seed)")
            for record in found.values.joined() where record.hasPrefix("http") {
                // A request is whole or left out. An answer without one is unmatched.
                if record.contains(" | unmatched | ") { continue }
                #expect(requests.contains(request(record)), "seed \(seed) \(record)")
            }
        }
    }
}
