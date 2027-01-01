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
        var flows: [SwiftFlowCore.Flow] = []
    }

    private static func fixture(_ name: String) throws -> Data {
        let url = try #require(
            Bundle.module.url(forResource: "Fixtures/\(name)", withExtension: nil))
        return try Data(contentsOf: url)
    }

    private func records(
        keyLog: SSLKeyLog?, workers: Int, sink: Sink = Sink(), change: (Int, inout Data) -> Bool = { _, _ in true }
    ) async throws -> [String: [String]] {
        var registry = AnalyzerRegistry()
        registry.register(HTTP2ConnectionAnalyzer.self)
        registry.register(HTTPConnectionAnalyzer.self)
        // The later registration counts, also where the content decides, as for
        // the data connections of FTP.
        registry.register(TLSConnectionAnalyzer.self)
        registry.registerTLS(keyLog: keyLog)
        registry.registerUpgrades(keyLog: keyLog)
        var bus = FlowEventBus()
        bus.subscribe { event in
            if case .flow(let flow) = event { sink.flows.append(flow) }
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

    /// Gives a QUIC client another port, 20,000 lower, from its first packet
    /// after the handshake on.
    private static func move(_ data: inout Data, _ moved: inout Set<UInt16>, changesAddress: Bool) {
        var bytes = [UInt8](data)
        guard bytes.count > 43 else { return }
        let header: [UInt8] = [bytes[12], bytes[13], bytes[14], bytes[23]]
        guard header == [8, 0, 0x45, 17] else { return }
        func port(_ place: Int) -> UInt16 {
            let high = UInt16(bytes[place]) * 256
            return high + UInt16(bytes[place + 1])
        }
        let source = port(34)
        let destination = port(36)
        let isServer = source == 443
        guard isServer || destination == 443 else { return }
        let client = isServer ? destination : source
        if !isServer, bytes[42] & 0xC0 == 0x40 { moved.insert(client) }
        guard moved.contains(client) else { return }
        let place = isServer ? 36 : 34
        let new = client - 20_000
        bytes[place] = UInt8(new >> 8)
        bytes[place + 1] = UInt8(new & 0xFF)
        // Without a checksum.
        bytes[40] = 0
        bytes[41] = 0
        if changesAddress { bytes[isServer ? 33 : 29] ^= 0x55 }
        data = Data(bytes)
    }

    /// Each QUIC client takes another port, or also another address, with its
    /// first packet after the handshake.
    @Test("QUIC connections that move", arguments: [false, true], [false, true])
    func moves(hasSecrets: Bool, changesAddress: Bool) async throws {
        let truth = try JSONDecoder().decode(Truth.self, from: Self.fixture("secrets.json"))
        let keyLog = SSLKeyLog.parse(truth.keyLog.joined(separator: "\n"))
        for workers in changesAddress ? [0] : [0, 3] {
            var moved: Set<UInt16> = []
            let sink = Sink()
            let found = try await records(
                keyLog: hasSecrets ? keyLog : nil, workers: workers, sink: sink
            ) { _, data in
                Self.move(&data, &moved, changesAddress: changesAddress)
                return true
            }
            #expect(moved.count >= 2)
            for (flow, wanted) in truth.flows {
                let list = hasSecrets ? wanted.opened : wanted.sealed
                #expect(found[flow] ?? [] == list, "\(wanted.name)")
            }
            // TCP connections can have the same ports.
            let flows = sink.flows.filter { $0.transport == .udp }
            for port in moved {
                let first = try #require(flows.first { $0.originator.port == port })
                let second = try #require(flows.first { $0.originator.port == port - 20_000 })
                #expect(second.details?["quic.connection"] == [first.uid])
                #expect(second.service == "quic")
                #expect(first.details?["quic.path"] == ["rebinding"])
            }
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
