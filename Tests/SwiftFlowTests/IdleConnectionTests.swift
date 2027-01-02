import Foundation
import Testing

@testable import SwiftFlowCore

/// TCP connections that are silent for more than a minute.
@Suite("Idle connections")
struct IdleConnectionTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000)
    private let server = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 21)

    private func packet(
        fromClient: Bool, port: UInt16 = 40000, transport: TransportProtocol = .tcp, syn: Bool = false,
        ack: Bool = false, fin: Bool = false, at time: Double
    ) -> FlowPacket {
        let client = FlowEndpoint(address: client.address, port: port)
        return FlowPacket(
            key: FlowKey(transport: transport, between: client, and: server),
            source: fromClient ? client : server, destination: fromClient ? server : client,
            transport: transport, ipBytes: 60, payloadBytes: 0, syn: syn, ack: ack, fin: fin,
            timestamp: Date(timeIntervalSince1970: 1_700_000_000 + time))
    }

    private func open(_ table: inout FlowTable, port: UInt16 = 40000, at time: Double) {
        _ = table.observe(packet(fromClient: true, port: port, syn: true, at: time))
        _ = table.observe(packet(fromClient: false, port: port, syn: true, ack: true, at: time))
    }

    @Test("an established connection survives 5 minutes, and others 1")
    func patience() {
        var table = FlowTable()
        open(&table, at: 0)
        let uid = table.snapshot()[0].uid
        // A SYN without an answer, a half-closed connection, and UDP.
        _ = table.observe(packet(fromClient: true, port: 40001, syn: true, at: 1))
        open(&table, port: 40002, at: 2)
        _ = table.observe(packet(fromClient: true, port: 40002, fin: true, at: 3))
        _ = table.observe(packet(fromClient: true, port: 40003, transport: .udp, at: 4))
        let early = table.expireIdle(at: Date(timeIntervalSince1970: 1_700_000_100))
        #expect(early.map(\.originator.port) == [40001, 40002, 40003])
        #expect(table.activeFlowCount == 1)

        // It is found while it is quiet, and goes on.
        let key = FlowKey(transport: .tcp, between: client, and: server)
        #expect(table.uid(for: key) == uid)
        table.noteService("ftp", for: key)
        #expect(table.observe(packet(fromClient: true, ack: true, at: 250)).isEmpty)
        #expect(table.expireIdle(at: Date(timeIntervalSince1970: 1_700_000_540)).isEmpty)
        let last = table.expireIdle(at: Date(timeIntervalSince1970: 1_700_000_551))
        #expect(last.count == 1 && last[0].uid == uid && last[0].duration == 250 && last[0].service == "ftp")
        #expect(table.flowsCreated == 4)
    }

    @Test("quiet connections give way first when the table is full")
    func eviction() {
        var table = FlowTable(configuration: .init(maxActiveFlows: 2))
        open(&table, port: 1, at: 0)
        open(&table, port: 2, at: 90)
        let evicted = table.observe(packet(fromClient: true, port: 3, syn: true, at: 91))
        #expect(evicted.map(\.originator.port) == [1])
        #expect(table.activeFlowCount == 2)
    }

    @Test("the timeout can be set")
    func configuration() {
        var table = FlowTable(configuration: .init(inactivityTimeout: .seconds(60), establishedTimeout: .seconds(60)))
        open(&table, at: 0)
        #expect(table.expireIdle(at: Date(timeIntervalSince1970: 1_700_000_061)).count == 1)
    }

    @Test("the map keeps the order of use")
    func map() {
        var map = IdleMap<Int, Double>()
        for key in 0..<6 { map.upsert(key, hash: LRUMap<Int, Double>.hash(key), value: Double(key)) }
        // Values are times of use; even ones may be idle for 10, others for 3.
        func sweep(at now: Double) -> [Double] {
            map.removeIdle(
                longerThan: 3, patience: 10, disorder: 0, isPatient: { Int($0) % 2 == 0 }, idleTime: { now - $0 })
        }
        #expect(sweep(at: 7.5) == [1, 3])
        #expect(map.count == 4 && map.values == [5, 4, 2, 0])
        #expect(map.update(2, hash: LRUMap<Int, Double>.hash(2), { $0 = 8; return true }) == true)
        #expect(map.values == [8, 5, 4, 0])
        #expect(sweep(at: 10.5) == [0, 5])
        #expect(map.popLRU()?.key == 4 && map.popLRU()?.key == 2 && map.popLRU() == nil)
    }
}
