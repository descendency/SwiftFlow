import Foundation
import Testing

@testable import SwiftFlow

/// The periodic active-flow snapshot API — the primitive behind live
/// "flows" reporting (SwiftBeat's FlowTracker semantics on FlowTable).
@Suite("Flow snapshots")
struct FlowSnapshotTests {
    private func ep(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    private func udp(
        _ source: FlowEndpoint, _ destination: FlowEndpoint,
        payload: Int = 0, ip: Int = 72, at seconds: Double
    ) -> FlowPacket {
        FlowPacket(
            key: FlowKey(transport: .udp, between: source, and: destination),
            source: source, destination: destination, transport: .udp,
            ipBytes: ip, payloadBytes: payload,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    private func tcp(
        _ source: FlowEndpoint, _ destination: FlowEndpoint,
        syn: Bool = false, ack: Bool = false, fin: Bool = false,
        payload: Int = 0, at seconds: Double
    ) -> FlowPacket {
        FlowPacket(
            key: FlowKey(transport: .tcp, between: source, and: destination),
            source: source, destination: destination, transport: .tcp,
            ipBytes: 64, payloadBytes: payload,
            syn: syn, ack: ack, fin: fin,
            timestamp: Date(timeIntervalSince1970: seconds)
        )
    }

    @Test("A snapshot reports cumulative counts without closing the flow")
    func cumulativeWithoutClosing() {
        let c = ep("10.0.0.2", 54321), s = ep("8.8.8.8", 53)
        var table = FlowTable()
        _ = table.observe(udp(c, s, payload: 100, ip: 128, at: 0))
        _ = table.observe(udp(s, c, payload: 200, ip: 228, at: 1))

        let snapshot = table.snapshot()
        #expect(snapshot.count == 1)
        let active = snapshot[0]
        #expect(active.originator == c)
        #expect(active.responder == s)
        #expect(active.originatorPackets == 1 && active.responderPackets == 1)
        #expect(active.originatorBytes == 100 && active.responderBytes == 200)
        #expect(active.originatorIPBytes == 128 && active.responderIPBytes == 228)
        #expect(active.duration == 1)
        #expect(active.state == .finished)  // reply seen, so far
        #expect(active.communityID?.hasPrefix("1:") == true)

        // Nothing closed: the flow keeps accumulating and flushes once.
        #expect(table.activeFlowCount == 1)
        _ = table.observe(udp(c, s, payload: 50, at: 2))
        let final = table.flush()
        #expect(final.count == 1)
        #expect(final[0].originatorBytes == 150)
        #expect(final[0].uid == active.uid)  // same identity throughout
    }

    @Test("Snapshots keep the initiator's perspective in both directions")
    func initiatorPerspective() {
        let c = ep("192.168.1.10", 50000), s = ep("10.0.0.1", 80)
        var table = FlowTable()
        // The server's address sorts below the client's, so the canonical
        // key order differs from arrival order — the snapshot must still
        // report from the first sender's perspective.
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        _ = table.observe(tcp(s, c, syn: true, ack: true, at: 0.1))
        let active = table.snapshot()[0]
        #expect(active.originator == c)
        #expect(active.responder == s)
        #expect(active.history == "Sh")
        #expect(active.state == .established)
    }

    @Test("snapshotIfDue anchors on the first call and fires per interval")
    func periodicCadence() {
        let c = ep("10.0.0.2", 54321), s = ep("8.8.8.8", 53)
        var table = FlowTable()
        let interval = Duration.seconds(10)

        func packetAndSnapshot(at seconds: Double) -> [Flow]? {
            _ = table.observe(udp(c, s, payload: 10, at: seconds))
            return table.snapshotIfDue(
                at: Date(timeIntervalSince1970: seconds), every: interval)
        }

        #expect(packetAndSnapshot(at: 0) == nil)  // anchor, not due
        #expect(packetAndSnapshot(at: 5) == nil)  // half an interval

        let first = packetAndSnapshot(at: 10)  // due
        #expect(first?.count == 1)
        #expect(first?.first?.originatorPackets == 3)  // cumulative

        #expect(packetAndSnapshot(at: 12) == nil)  // cadence re-anchored at 10

        let second = packetAndSnapshot(at: 20)  // due again
        #expect(second?.count == 1)
        #expect(second?.first?.originatorPackets == 5)  // still cumulative
    }

    @Test("Expired flows leave the snapshot but were emitted as closed")
    func expiryExcludesFromSnapshot() {
        let c = ep("10.0.0.2", 54321), s = ep("8.8.8.8", 53)
        let d = ep("10.0.0.3", 40000)
        var table = FlowTable(configuration: .init(inactivityTimeout: .seconds(30)))
        _ = table.observe(udp(c, s, at: 0))

        // 40 s later a different flow's packet expires the first.
        let closed = table.observe(udp(d, s, at: 40))
        #expect(closed.count == 1)
        #expect(closed[0].originator == c)

        let snapshot = table.snapshot()
        #expect(snapshot.count == 1)
        #expect(snapshot[0].originator == d)
    }

    @Test("Snapshots are sorted by first-seen for stable rendering")
    func stableOrder() {
        let s = ep("8.8.8.8", 53)
        var table = FlowTable()
        _ = table.observe(udp(ep("10.0.0.9", 40009), s, at: 0))
        _ = table.observe(udp(ep("10.0.0.1", 40001), s, at: 1))
        _ = table.observe(udp(ep("10.0.0.5", 40005), s, at: 2))

        let snapshot = table.snapshot()
        #expect(snapshot.map { $0.originator.port } == [40009, 40001, 40005])
        // Repeated snapshots render identically.
        #expect(table.snapshot().map(\.uid) == snapshot.map(\.uid))
    }

    @Test("An analyzer-noted service appears in later snapshots")
    func serviceInSnapshot() {
        let c = ep("10.0.0.1", 40000), s = ep("10.0.0.2", 8081)  // no port guess
        var table = FlowTable()
        let key = FlowKey(transport: .tcp, between: c, and: s)
        _ = table.observe(tcp(c, s, syn: true, at: 0))
        #expect(table.snapshot()[0].service == nil)
        table.noteService("http", for: key)
        #expect(table.snapshot()[0].service == "http")
    }
}
