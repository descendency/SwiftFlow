import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

@Suite("Flow UID")
struct FlowUIDTests {
    @Test("A UID is 'C' plus 17 base62 characters")
    func format() {
        var rng = SeededRNG(seed: 1)
        let uid = FlowUID.generate(using: &rng)
        #expect(uid.hasPrefix("C"))
        #expect(uid.count == 18)
        let base62 = Set("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
        #expect(uid.dropFirst().allSatisfy { base62.contains($0) })
    }

    @Test("Successive UIDs differ")
    func distinct() {
        var rng = SeededRNG(seed: 42)
        #expect(FlowUID.generate(using: &rng) != FlowUID.generate(using: &rng))
    }
}

/// F3: the flow table — conn_state transitions, history, accounting, expiry,
/// Community ID stamping, and ICMP folding.
@Suite("Flow table")
struct FlowTableTests {
    private func ep(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    private func tcp(
        _ source: FlowEndpoint, _ destination: FlowEndpoint,
        syn: Bool = false, ack: Bool = false, fin: Bool = false, rst: Bool = false,
        payload: Int = 0, ip: Int = 64, at seconds: Double
    ) -> FlowPacket {
        FlowPacket(
            key: FlowKey(transport: .tcp, between: source, and: destination),
            source: source, destination: destination, transport: .tcp,
            ipBytes: ip, payloadBytes: payload,
            syn: syn, ack: ack, fin: fin, rst: rst,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    private func udp(
        _ source: FlowEndpoint, _ destination: FlowEndpoint, ip: Int = 72, at seconds: Double
    ) -> FlowPacket {
        FlowPacket(
            key: FlowKey(transport: .udp, between: source, and: destination),
            source: source, destination: destination, transport: .udp,
            ipBytes: ip, payloadBytes: 0,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    @Test("A full TCP handshake, data, and graceful close yields one SF record")
    func establishedAndClosed() {
        let c = ep("192.168.1.10", 50000)
        let s = ep("203.0.113.5", 80)
        var table = FlowTable()
        var records: [Flow] = []
        records += table.observe(tcp(c, s, syn: true, at: 0))
        records += table.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        records += table.observe(tcp(c, s, ack: true, at: 0.2))
        records += table.observe(tcp(c, s, ack: true, payload: 100, at: 0.3))
        records += table.observe(tcp(s, c, ack: true, payload: 200, at: 0.4))
        records += table.observe(tcp(c, s, ack: true, fin: true, at: 0.5))
        records += table.observe(tcp(s, c, ack: true, fin: true, at: 0.6))

        #expect(records.count == 1)
        let record = records[0]
        #expect(record.transport == .tcp)
        #expect(record.service == "http")
        #expect(record.originator == c)
        #expect(record.responder == s)
        #expect(record.originatorPackets == 4 && record.responderPackets == 3)
        #expect(record.originatorBytes == 100 && record.responderBytes == 200)
        #expect(record.state == .finished)
        #expect(record.history == "ShADdFf")
        #expect(abs(record.duration - 0.6) < 1e-6)
        #expect(record.uid.hasPrefix("C"))
        #expect(record.communityID?.hasPrefix("1:") == true)
    }

    @Test("A SYN with no reply is S0")
    func attemptNoReply() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 9999)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        let records = table.flush()
        #expect(records.count == 1)
        #expect(records[0].state == .attempted)
        #expect(records[0].history == "S")
    }

    @Test("A SYN answered by RST is REJ")
    func rejected() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        var records: [Flow] = []
        records += table.observe(tcp(c, s, syn: true, at: 0))
        records += table.observe(tcp(s, c, ack: true, rst: true, at: 0.1))
        #expect(records.count == 1)
        #expect(records[0].state == .rejected)
    }

    @Test("A reset after establishment is RSTO")
    func resetByOriginator() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        var records: [Flow] = []
        records += table.observe(tcp(c, s, syn: true, at: 0))
        records += table.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        records += table.observe(tcp(c, s, ack: true, at: 0.2))
        records += table.observe(tcp(c, s, rst: true, at: 0.3))
        #expect(records.count == 1)
        #expect(records[0].state == .resetByOriginator)
    }

    @Test("UDP with a reply is SF; without, S0")
    func udpFlows() {
        let c = ep("10.0.0.1", 34000), s = ep("10.0.0.2", 53)
        var table = FlowTable()
        _ = table.observe(udp(c, s, at: 0))
        _ = table.observe(udp(s, c, at: 0.05))
        var records = table.flush()
        #expect(records.count == 1)
        #expect(records[0].transport == .udp)
        #expect(records[0].service == "dns")
        #expect(records[0].state == .finished)

        var table2 = FlowTable()
        _ = table2.observe(udp(c, s, at: 0))
        records = table2.flush()
        #expect(records[0].state == .attempted)
    }

    @Test("Midstream traffic with no handshake is OTH")
    func midstream() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 443)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, ack: true, payload: 50, at: 0))
        _ = table.observe(tcp(s, c, ack: true, payload: 60, at: 0.1))
        let records = table.flush()
        #expect(records[0].state == .other)
        #expect(records[0].service == "ssl")
    }

    @Test("An idle flow is expired after the timeout")
    func timeout() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable(configuration: .init(inactivityTimeout: .seconds(30)))
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        // A packet for a different flow, 40 s later, triggers expiry.
        let d = ep("10.0.0.3", 40001)
        let due = table.observe(tcp(d, s, syn: true, at: 40))
        #expect(due.count == 1)
        #expect(due[0].originator.port == 40000)
        #expect(due[0].state == .attempted)
    }

    @Test("uid(for:) is stable per flow and noteService overrides the port guess")
    func uidAndService() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 8080)  // 8080 → http by port
        var table = FlowTable()
        let key = FlowKey(transport: .tcp, between: c, and: s)

        _ = table.observe(tcp(c, s, syn: true, at: 0))
        let uid = table.uid(for: key)
        #expect(uid != nil)

        // The same flow keeps its UID across packets.
        _ = table.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        #expect(table.uid(for: key) == uid)

        // Analyzer-derived service replaces the port heuristic.
        table.noteService("ssl", for: key)
        let records = table.flush()
        #expect(records.first?.service == "ssl")
        #expect(records.first?.uid == uid)
    }

    @Test("A connection keeps every service in the order of recognition")
    func services() throws {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 25)  // 25 → smtp by port
        let key = FlowKey(transport: .tcp, between: c, and: s)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        #expect(table.snapshot().first?.services == ["smtp"])
        for service in ["smtp", "smtp", "ssl", "smtp", "http2", "http", "ssl"] { table.noteService(service, for: key) }
        let flow = try #require(table.flush().first)
        #expect(flow.service == "smtp,ssl,http2,http" && flow.services == ["smtp", "ssl", "http2", "http"])
        #expect(table.closedWithGuess.isEmpty)

        // A closed flow tells whether only the port suggested its service.
        for (known, port) in [(false, UInt16(40001)), (true, 40002)] {
            let client = ep("10.0.0.1", port)
            _ = table.observe(tcp(client, s, syn: true, at: 1))
            if known { table.noteService("smtp", for: FlowKey(transport: .tcp, between: client, and: s)) }
            #expect(table.closedWithGuess.isEmpty)
        }
        let closed = table.expireIdle(at: Date(timeIntervalSince1970: 1_900_000_000))
        #expect(closed.map(\.service) == ["smtp", "smtp"])
        #expect(table.closedWithGuess == Set(closed.filter { $0.originator.port == 40001 }.map(\.uid)))
    }

    @Test("An ICMP echo exchange folds into one flow, type/code in the port slots")
    func icmpEchoFolds() throws {
        let requester = ep("10.0.0.2", 0)
        let responder = ep("192.0.2.1", 0)
        let key = FlowKey(transport: .icmp, between: requester, and: responder)

        var table = FlowTable()
        _ = table.observe(
            FlowPacket(
                key: key, source: requester, destination: responder,
                transport: .icmp, ipBytes: 50, payloadBytes: 8,
                timestamp: Date(timeIntervalSince1970: 0),
                icmpType: 8, icmpCode: 0))
        _ = table.observe(
            FlowPacket(
                key: key, source: responder, destination: requester,
                transport: .icmp, ipBytes: 50, payloadBytes: 8,
                timestamp: Date(timeIntervalSince1970: 0.01),
                icmpType: 0, icmpCode: 0))

        let records = table.flush()
        #expect(records.count == 1)  // both directions, one flow
        let record = try #require(records.first)
        #expect(record.transport == .icmp)
        #expect(record.originatorPackets == 1 && record.responderPackets == 1)
        #expect(record.state == .finished)  // reply seen
        // Zeek convention: type in the originator port column, code in the
        // responder's.
        #expect(record.reportedOriginatorPort == 8)
        #expect(record.reportedResponderPort == 0)
        #expect(record.icmpType == 8)
        // The ICMP-folded Community ID matches the spec vector.
        #expect(record.communityID == "1:T6rtkN+E4x5s/OaoWd1XvhANNDA=")
    }

    @Test("Wire-extracted ICMP echo request and reply share one table entry")
    func icmpFromWire() {
        var session = DecodedSession()
        var table = FlowTable()
        var records: [Flow] = []

        session.decode(PcapFixture.captured(PcapFixture.icmpFrame(type: 8, code: 0)))
        if let sample = session.flowPacket { records += table.observe(sample) }
        session.decode(
            PcapFixture.captured(
                PcapFixture.icmpFrame(
                    type: 0, code: 0,
                    source: (192, 0, 2, 1), destination: (10, 0, 0, 2))))
        if let sample = session.flowPacket { records += table.observe(sample) }

        #expect(table.activeFlowCount == 1)
        records += table.flush()
        #expect(records.count == 1)
        #expect(records[0].reportedOriginatorPort == 8)
    }

    @Test("A flow record encodes to JSON with neutral types")
    func codable() throws {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, syn: true, at: 1_700_000_000))
        let record = try #require(table.flush().first)
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(SwiftFlow.Flow.self, from: data)
        #expect(decoded == record)
    }

    @Test("A trailing final ACK after both FINs does not spawn a ghost OTH flow")
    func trailingAckDoesNotSpawnGhostFlow() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        _ = table.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        _ = table.observe(tcp(c, s, ack: true, fin: true, at: 0.2))
        let closed = table.observe(tcp(s, c, ack: true, fin: true, at: 0.3))
        #expect(closed.count == 1)
        #expect(table.activeFlowCount == 0)

        // Final ACK of the 4-way teardown is absorbed.
        let trailing = table.observe(tcp(c, s, ack: true, at: 0.35))
        #expect(trailing.isEmpty)
        #expect(table.activeFlowCount == 0)
        #expect(table.flowsCreated == 1)
        #expect(table.flush().isEmpty)
    }

    @Test("Closed flow UIDs expire after closeLinger rather than leaking")
    func closedUIDsExpire() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        let key = FlowKey(transport: .tcp, between: c, and: s)
        var table = FlowTable(configuration: .init(closeLinger: .seconds(2)))
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        _ = table.observe(tcp(s, c, ack: true, rst: true, at: 0.1))
        #expect(table.uid(for: key) != nil)  // retained within linger window

        _ = table.expireIdle(at: Date(timeIntervalSince1970: 10))
        #expect(table.uid(for: key) == nil)  // purged after linger
    }

    @Test("SYN-ACK first orients client/server consistently, and SYN+origRST is RSTOS0")
    func synAckFirstAndResetBeforeEstablished() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        _ = table.observe(tcp(s, c, syn: true, ack: true, at: 0))
        let synAckFlow = table.flush()
        #expect(synAckFlow.first?.originator == c)
        #expect(synAckFlow.first?.responder == s)

        var table2 = FlowTable()
        _ = table2.observe(tcp(c, s, syn: true, at: 0))
        let aborted = table2.observe(tcp(c, s, rst: true, at: 0.1))
        #expect(aborted.first?.state == .resetBeforeEstablished)
    }

    @Test("Out-of-order timestamps never produce negative flow duration and FIN+data records both")
    func nonNegativeDurationAndPayloadFinHistory() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 80)
        var table = FlowTable()
        _ = table.observe(tcp(c, s, syn: true, at: 10))
        _ = table.observe(tcp(s, c, syn: true, ack: true, at: 9))  // out-of-order timestamp
        _ = table.observe(tcp(c, s, ack: true, fin: true, payload: 20, at: 11))
        let closed = table.observe(tcp(s, c, ack: true, fin: true, payload: 30, at: 12))
        #expect(closed.count == 1)
        #expect(closed[0].duration == 2)
        #expect(closed[0].history == "ShDFdf")
    }

    @Test("Capacity bound evicts the least-recently-seen flow")
    func maxActiveFlowsEviction() {
        let s = ep("10.0.0.99", 53)
        var table = FlowTable(configuration: .init(maxActiveFlows: 2))
        _ = table.observe(udp(ep("10.0.0.1", 40001), s, at: 0))
        _ = table.observe(udp(ep("10.0.0.2", 40002), s, at: 1))
        let evicted = table.observe(udp(ep("10.0.0.3", 40003), s, at: 2))
        #expect(table.activeFlowCount == 2)
        #expect(evicted.count == 1)
        #expect(evicted[0].originator.port == 40001)
    }
}
