import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Connections of SwiftPacketBench with what its generator, and not SwiftFlow,
/// expects for each.
struct GeneratedTraffic {
    struct Connection: Decodable {
        struct Item: Decodable {
            let kind, request, outcome: String
            let response: String?
            let fields: [String: String]?
            var line: String { "\(kind)|\(request)|\(response ?? "")|\(outcome)" }
        }
        let name: String
        let clientPort: UInt16
        let transactions: [Item]
        let decrypted: [Item]?
        let keyLog: [String]?
        func lines(opened: Bool) -> [String] { (opened ? decrypted ?? transactions : transactions).map(\.line).sorted() }
    }
    final class Sink: @unchecked Sendable {
        var transactions: [UInt16: [SwiftFlowCore.Transaction]] = [:]
        var flows: [UInt16: SwiftFlowCore.Flow] = [:]
        func lines(_ port: UInt16) -> [String] {
            (transactions[port] ?? []).map {
                "\($0.type)|\($0.query ?? "")|\($0.response ?? "")|\($0.status.rawValue)"
            }.sorted()
        }
    }

    let connections: [Connection]
    private let capture: Data

    init(_ name: String) throws {
        let truth = String(decoding: try ProtocolRecordTests.fixture("\(name).jsonl"), as: UTF8.self)
        connections = try truth.split(separator: "\n").map {
            try JSONDecoder().decode(Connection.self, from: Data($0.utf8))
        }
        capture = try ProtocolRecordTests.fixture("\(name).pcap")
    }

    var secrets: SessionSecrets {
        .parse(Set(connections.flatMap { $0.keyLog ?? [] }).sorted().joined(separator: "\n"))
    }

    func run(_ secrets: SessionSecrets?, workers: Int = 0) async throws -> Sink {
        var registry = AnalyzerRegistry()
        registry.register(secrets: secrets ?? SessionSecrets())
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let record, _): sink.transactions[record.client.port, default: []].append(record)
            case .flow(let flow): sink.flows[flow.originator.port] = flow
            default: break
            }
        }
        let reader = try CaptureFileReader(data: capture)
        defer { reader.close() }
        let engine = FlowEngine(analyzers: registry, configuration: .init(packetEvents: false))
        let packets = reader.packets()
        _ =
            workers == 0
            ? try await engine.run(packets, bus: bus)
            : try await engine.runParallel(packets, bus: bus, workers: workers)
        return sink
    }
}

@Suite("LDAP that a login seals")
struct SealedDirectoryTests {
    private static let ciphers = [
        "sealed": "aes256-cts-hmac-sha1-96", "sealed.gssapi": "aes256-cts-hmac-sha1-96",
        "sealed.aes128": "aes128-cts-hmac-sha1-96", "sealed.aes128-sha256": "aes128-cts-hmac-sha256-128",
        "sealed.aes256-sha384": "aes256-cts-hmac-sha384-192", "sealed.rc4": "rc4-hmac",
        "sealed.ntlm": "ntlm", "signed": "aes256-cts-hmac-sha1-96", "signed.ntlm": "ntlm",
    ]

    @Test("The keys of services and users open it", arguments: [0, 3])
    func opened(workers: Int) async throws {
        let traffic = try GeneratedTraffic("sealed")
        #expect(traffic.secrets.kerberos.count == 5)
        #expect(traffic.secrets.ntlm.count == 1)
        let found = try await traffic.run(traffic.secrets, workers: workers)
        for connection in traffic.connections {
            #expect(found.lines(connection.clientPort) == connection.lines(opened: true), "\(connection.name)")
            let details = found.flows[connection.clientPort]?.details
            #expect(details?["ldap.cipher"].first == Self.ciphers[connection.name], "\(connection.name)")
            let level = connection.name.hasPrefix("sealed") ? "sealed" : connection.name == "login.gssapi" ? nil : "signed"
            #expect(details?["ldap.protection"].first == level, "\(connection.name)")
            let user = connection.name.hasSuffix("ntlm") ? "EXAMPLE\\alice" : "alice@EXAMPLE.TEST"
            #expect(details?["ldap.principal"] == [user], "\(connection.name)")
        }
    }

    @Test("Without the right keys only the login and signed messages can be read", arguments: [false, true])
    func closed(hasWrongKeys: Bool) async throws {
        let traffic = try GeneratedTraffic("sealed")
        var secrets: SessionSecrets?
        if hasWrongKeys {
            secrets = .parse(
                "KERBEROS_KEY 18 \(String(repeating: "5a", count: 32))\nNTLM_HASH \(String(repeating: "5a", count: 16))")
        }
        let found = try await traffic.run(secrets)
        for connection in traffic.connections {
            #expect(found.lines(connection.clientPort) == connection.lines(opened: false), "\(connection.name)")
            #expect(found.flows[connection.clientPort]?.details?["ldap.cipher"].first == Self.ciphers[connection.name])
        }
    }

    @Test("A keytab file adds its keys once")
    func keytab() {
        // One key of 16 bytes for a service with no name parts.
        var file = Data([5, 2, 0, 0, 0, 41, 0, 0, 0, 1]) + Data("E".utf8) + Data([0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 17, 0, 16])
        file += Data(repeating: 7, count: 16) + Data([0, 0, 0, 1])
        file[5] = UInt8(file.count - 6)
        var secrets = SessionSecrets()
        #expect(secrets.add(keytab: file) && secrets.add(keytab: file))
        #expect(secrets.kerberos.map(\.encryptionType) == [17])
        #expect(!secrets.add(keytab: Data("none".utf8)) && secrets.kerberos.count == 1)
    }

    @Test("Lines with bad keys are ignored")
    func badLines() {
        let secrets = SessionSecrets.parse(
            "KERBEROS_KEY 18 00\nKERBEROS_KEY x 00\nKERBEROS_KEY 99 0011\nNTLM_HASH 0011\nNTLM_HASH\nKERBEROS_KEY")
        #expect(secrets.kerberos.isEmpty && secrets.ntlm.isEmpty)
    }
}
