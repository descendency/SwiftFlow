import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowEVE

/// Externally-supplied detection alerts rendered through the EVE renderer.
@Suite("EVE alerts")
struct EveAlertTests {
    private func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    private let time = CaptureTime(
        wallClock: Date(timeIntervalSince1970: 1_700_000_000), offset: .seconds(1))

    private func json(_ record: EveRecord) throws -> [String: Any] {
        let data = try JSONEncoder().encode(record)
        return try JSONSerialization.jsonObject(with: data) as! [String: Any]
    }

    private func httpTransaction() -> Transaction {
        var transaction = Transaction(
            type: "http", transport: .tcp,
            client: endpoint("10.0.0.2", 49152),
            server: endpoint("93.184.216.34", 80),
            start: .zero, latency: .milliseconds(50), status: .ok,
            query: "GET /malware.exe", response: "200 OK",
            bytesOut: 100, bytesIn: 2048, uid: "Chttp1")
        transaction.communityID = "1:stamped="
        return transaction
    }

    @Test("A transaction alert carries the Suricata envelope and alert object")
    func transactionAlert() throws {
        let alert = EveAlert(
            action: "allowed",
            signatureID: 2_019_401,
            rev: 3,
            signature: "ET MALWARE Win32 download",
            category: "A Network Trojan was detected",
            severity: 1)
        let record = EveRecord(alert: alert, transaction: httpTransaction(), time: time)
        let object = try json(record)

        #expect(object["event_type"] as? String == "alert")
        #expect(object["src_ip"] as? String == "10.0.0.2")
        #expect(object["src_port"] as? Int == 49152)
        #expect(object["dest_ip"] as? String == "93.184.216.34")
        #expect(object["dest_port"] as? Int == 80)
        #expect(object["proto"] as? String == "TCP")
        #expect(object["app_proto"] as? String == "http")
        // The transaction's stamped Community ID rides along, uncomputed.
        #expect(object["community_id"] as? String == "1:stamped=")

        let nested = object["alert"] as! [String: Any]
        #expect(nested["action"] as? String == "allowed")
        #expect(nested["gid"] as? Int == 1)
        #expect(nested["signature_id"] as? Int == 2_019_401)
        #expect(nested["rev"] as? Int == 3)
        #expect(nested["signature"] as? String == "ET MALWARE Win32 download")
        #expect(nested["category"] as? String == "A Network Trojan was detected")
        #expect(nested["severity"] as? Int == 1)
    }

    @Test("A packet-level alert takes an explicit envelope")
    func explicitEnvelopeAlert() throws {
        let alert = EveAlert(action: "blocked", signatureID: 100_001, severity: 2)
        let record = EveRecord(
            alert: alert,
            source: endpoint("192.0.2.1", 0),
            destination: endpoint("10.0.0.2", 0),
            transport: .icmp,
            at: Date(timeIntervalSince1970: 1_700_000_000))
        let object = try json(record)
        #expect(object["event_type"] as? String == "alert")
        #expect(object["proto"] as? String == "ICMP")
        #expect(object["src_port"] == nil)  // port 0 → omitted
        #expect(object["app_proto"] == nil)
        let nested = object["alert"] as! [String: Any]
        #expect(nested["action"] as? String == "blocked")
        #expect(nested["severity"] as? Int == 2)
        // Suricata omits unset optional fields rather than writing null.
        #expect(nested["signature"] == nil)
    }

    @Test("Alert defaults match Suricata conventions")
    func defaults() {
        let alert = EveAlert(signatureID: 42)
        #expect(alert.action == "allowed")
        #expect(alert.gid == 1)
        #expect(alert.rev == 1)
        #expect(alert.severity == 3)
    }

    @Test("The renderer's single-record entry point emits one JSON line")
    func jsonLine() throws {
        let renderer = EveEventRenderer()
        let record = EveRecord(
            alert: EveAlert(signatureID: 7, signature: "test rule"),
            transaction: httpTransaction(),
            time: time)
        let line = try renderer.jsonLine(for: record)
        #expect(line.hasPrefix("{"))
        #expect(line.contains("\"event_type\":\"alert\""))
        #expect(line.contains("\"signature\":\"test rule\""))
        #expect(!line.contains("\n"))
    }
}
