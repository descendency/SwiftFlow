import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowEVE

/// F9: the Suricata EVE JSON renderer companion.
@Suite("EVE renderer")
struct EveRendererTests {
    private func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    private let time = CaptureTime(
        wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .seconds(1))

    private func json(_ record: EveRecord) throws -> [String: Any] {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys]
        let data = try encoder.encode(record)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    @Test("An HTTP transaction becomes an event_type http record")
    func httpRecord() throws {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            start: .zero, latency: .milliseconds(50), status: .ok,
            query: "GET /index.html", response: "200 OK",
            bytesOut: 100, bytesIn: 200)
        transaction.buffers = [
            .httpMethod: Array("GET".utf8),
            .httpHost: Array("example.com".utf8),
            .httpUri: Array("/index.html".utf8),
            .httpStatus: Array("200".utf8),
        ]
        let record = try #require(EveRecord(transaction: transaction, time: time))
        let object = try json(record)
        #expect(object["event_type"] as? String == "http")
        #expect(object["src_ip"] as? String == "10.0.0.2")
        #expect(object["src_port"] as? Int == 49152)
        #expect(object["dest_ip"] as? String == "93.184.216.34")
        #expect(object["proto"] as? String == "TCP")
        #expect(object["app_proto"] as? String == "http")
        #expect((object["community_id"] as? String)?.hasPrefix("1:") == true)
        let http = object["http"] as! [String: Any]
        #expect(http["hostname"] as? String == "example.com")
        #expect(http["url"] as? String == "/index.html")
        #expect(http["http_method"] as? String == "GET")
        #expect(http["status"] as? Int == 200)
    }

    @Test("A DNS transaction carries rrname, rrtype, rcode, and answers")
    func dnsRecord() throws {
        var transaction = Transaction(
            type: "dns", transport: .udp,
            client: endpoint("10.0.0.2", 54321),
            server: endpoint("8.8.8.8", 53),
            start: .zero, latency: .milliseconds(40), status: .ok,
            query: "A example.com", response: "NOERROR, 1 answer(s)",
            bytesOut: 71, bytesIn: 87,
            buffers: [.dnsQuery: Array("example.com".utf8)])
        transaction.dnsAnswers = [
            DNSAnswer(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)
        ]
        let object = try json(try #require(EveRecord(transaction: transaction, time: time)))
        #expect(object["event_type"] as? String == "dns")
        let dns = object["dns"] as! [String: Any]
        #expect(dns["rrname"] as? String == "example.com")
        #expect(dns["rrtype"] as? String == "A")
        #expect(dns["rcode"] as? String == "NOERROR")
        #expect(dns["answers"] as? [String] == ["93.184.216.34"])
        // The UDP DNS community ID matches the F3 golden vector.
        #expect(object["community_id"] as? String == "1:N57djTfSBnsMHb6PN5Wdd38OkaI=")
    }

    @Test("A TLS transaction nests ja3/ja3s as hash objects")
    func tlsRecord() throws {
        var transaction = Transaction(
            type: "tls", transport: .tcp,
            client: endpoint("10.0.0.2", 51000),
            server: endpoint("93.184.216.34", 443),
            start: .zero, latency: .milliseconds(30), status: .ok,
            query: "example.com", response: "TLS 1.3, TLS_AES_128_GCM_SHA256",
            bytesOut: 0, bytesIn: 0)
        transaction.buffers = [
            .tlsSni: Array("example.com".utf8),
            .tlsVersion: Array("TLS 1.3".utf8),
            .tlsCipher: Array("TLS_AES_128_GCM_SHA256".utf8),
            .tlsJa3: Array("aabbccdd".utf8),
            .tlsJa3s: Array("eeff0011".utf8),
        ]
        let object = try json(try #require(EveRecord(transaction: transaction, time: time)))
        let tls = object["tls"] as! [String: Any]
        #expect(tls["sni"] as? String == "example.com")
        #expect(tls["version"] as? String == "TLS 1.3")
        #expect((tls["ja3"] as? [String: String])?["hash"] == "aabbccdd")
        #expect((tls["ja3s"] as? [String: String])?["hash"] == "eeff0011")
    }

    @Test("An SSH transaction nests client and server sides")
    func sshRecord() throws {
        var transaction = Transaction(
            type: "ssh", transport: .tcp,
            client: endpoint("10.0.0.2", 51000),
            server: endpoint("1.2.3.4", 22),
            start: .zero, latency: .milliseconds(10), status: .ok,
            query: "SSH-2.0-cli", response: "SSH-2.0-srv",
            bytesOut: 0, bytesIn: 0)
        transaction.buffers = [
            .sshClientVersion: Array("SSH-2.0-cli".utf8),
            .sshServerVersion: Array("SSH-2.0-srv".utf8),
            .sshHassh: Array("abc123".utf8),
            .sshHasshServer: Array("def456".utf8),
        ]
        let object = try json(try #require(EveRecord(transaction: transaction, time: time)))
        #expect(object["event_type"] as? String == "ssh")
        let ssh = object["ssh"] as! [String: Any]
        let client = ssh["client"] as! [String: Any]
        let server = ssh["server"] as! [String: Any]
        #expect(client["software_version"] as? String == "SSH-2.0-cli")
        #expect(client["hassh"] as? String == "abc123")
        #expect(server["software_version"] as? String == "SSH-2.0-srv")
        #expect(server["hassh"] as? String == "def456")
    }

    @Test("A flow becomes an event_type flow record with Zeek state")
    func flowRecord() throws {
        let flow = SwiftFlow.Flow(
            start: Date(timeIntervalSince1970: 1_700_000_000),
            uid: "Cflow1",
            originator: endpoint("10.0.0.2", 49152),
            responder: endpoint("93.184.216.34", 80),
            transport: .tcp, service: "http", duration: 0.6,
            originatorBytes: 100, responderBytes: 200,
            originatorPackets: 4, responderPackets: 3,
            originatorIPBytes: 460, responderIPBytes: 380,
            state: .finished, history: "ShADdFf",
            communityID: "1:example=")
        let object = try json(EveRecord(flow: flow))
        #expect(object["event_type"] as? String == "flow")
        #expect(object["community_id"] as? String == "1:example=")
        let nested = object["flow"] as! [String: Any]
        #expect(nested["pkts_toserver"] as? Int == 4)
        #expect(nested["pkts_toclient"] as? Int == 3)
        #expect(nested["bytes_toserver"] as? Int == 460)
        #expect(nested["state"] as? String == "SF")
        #expect(nested["history"] as? String == "ShADdFf")
    }

    @Test("A carved file becomes an event_type fileinfo record")
    func fileinfoRecord() throws {
        let event = FileEvent(
            file: FileObject(
                fuid: "Fabc", source: "HTTP", fromClient: false,
                mimeType: "application/pdf", totalBytes: 1234,
                md5: "deadbeef", sha256: "cafe1234"),
            uid: "Cfile1", time: time,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            transport: .tcp)
        let object = try json(EveRecord(file: event))
        #expect(object["event_type"] as? String == "fileinfo")
        let fileinfo = object["fileinfo"] as! [String: Any]
        #expect(fileinfo["fileid"] as? String == "Fabc")
        #expect(fileinfo["magic"] as? String == "application/pdf")
        #expect(fileinfo["size"] as? Int == 1234)
        #expect(fileinfo["sha256"] as? String == "cafe1234")
    }

    @Test("The renderer maps bus events and skips packets/weirds")
    func rendererDispatch() async throws {
        let frames: [[UInt8]] = [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.dnsResponseFrame(),
        ]
        var analyzers = AnalyzerRegistry()
        analyzers.register(HTTPConnectionAnalyzer.self)

        final class Sink: @unchecked Sendable { var lines: [String] = [] }
        let sink = Sink()
        let renderer = EveEventRenderer()
        var bus = FlowEventBus()
        bus.subscribe { event in
            sink.lines.append(contentsOf: (try? renderer.jsonLines(for: event)) ?? [])
        }

        let engine = FlowEngine(analyzers: analyzers)
        _ = try await engine.run(replay(frames), bus: bus)

        // One dns transaction + one flow; the per-packet events rendered
        // nothing.
        #expect(sink.lines.count == 2)
        #expect(sink.lines.contains { $0.contains("\"event_type\":\"dns\"") })
        #expect(sink.lines.contains { $0.contains("\"event_type\":\"flow\"") })
        // Both carry the same community ID (the same 5-tuple).
        let ids = sink.lines.compactMap { line -> String? in
            guard let range = line.range(of: "\"community_id\":\"") else { return nil }
            return String(line[range.upperBound...].prefix(while: { $0 != "\"" }))
        }
        #expect(ids.count == 2)
        #expect(Set(ids).count == 1)
    }

    @Test("EVE timestamps are deterministic UTC, DNS unanswered is type query, and fileinfo preserves seeded communityID")
    func eveTimestampDnsQueryAndSeededFileCommunityID() throws {
        let ts = EveRecord.timestamp(Date(timeIntervalSince1970: 1_700_000_000.123456))
        #expect(ts == "2023-11-14T22:13:20.123456+0000")

        let unansweredDNS = Transaction(
            type: "dns", transport: .udp,
            client: endpoint("10.0.0.2", 54321),
            server: endpoint("8.8.8.8", 53),
            start: .zero, latency: nil, status: .unanswered,
            query: "A example.com", response: nil,
            bytesOut: 71, bytesIn: 0,
            buffers: [.dnsQuery: Array("example.com".utf8)])
        let dnsObj = try json(try #require(EveRecord(transaction: unansweredDNS, time: time)))
        let dns = dnsObj["dns"] as! [String: Any]
        #expect(dns["type"] as? String == "query")

        let fileEvent = FileEvent(
            file: FileObject(
                fuid: "Fseeded", source: "HTTP", fromClient: false,
                mimeType: "application/pdf", totalBytes: 10, md5: "a", sha256: "b"),
            uid: "C1", communityID: "1:custom-seeded-id=", time: time,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            transport: .tcp)
        let fileObj = try json(EveRecord(file: fileEvent))
        #expect(fileObj["community_id"] as? String == "1:custom-seeded-id=")
    }
}
