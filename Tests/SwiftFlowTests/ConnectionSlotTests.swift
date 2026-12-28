import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// The engine keeps what it knows about a connection under the slot the
/// reassembler gives it, so a slot must never mean two connections at once.
@Suite("Connection slots")
struct ConnectionSlotTests {
    @Test("A slot belongs to one connection from its opening to its close")
    func slotsAreExclusive() {
        var rng = SeededRNG(seed: 31)
        let limit = 6
        var reassembler = TCPReassembler(
            configuration: .init(idleTimeout: .seconds(5), maxActiveConnections: limit))
        let server = FlowEndpoint(address: IPAddress("192.0.2.1")!, port: 80)
        var owners: [Int: TCPConnectionID] = [:]
        var closed = 0
        func check(_ events: [SlottedStreamEvent]) {
            for event in events {
                let id = event.event.connection
                if case .opened = event.event {
                    #expect(owners[event.slot] == nil)
                    owners[event.slot] = id
                } else {
                    #expect(owners[event.slot] == id)
                }
                if case .closed = event.event {
                    owners[event.slot] = nil
                    closed += 1
                }
                #expect(event.slot <= limit)
            }
        }
        var now = Date(timeIntervalSince1970: 1_000)
        for _ in 0..<20_000 {
            now += .random(in: 0..<0.4, using: &rng)
            if Int.random(in: 0..<200, using: &rng) == 0 { now += 10 }
            let client = FlowEndpoint(
                address: IPAddress("10.0.0.1")!, port: .random(in: 5000..<5012, using: &rng))
            let fromClient = Bool.random(using: &rng)
            let kind = Int.random(in: 0..<12, using: &rng)
            let segment = TCPSegmentView(
                key: FlowKey(transport: .tcp, between: client, and: server),
                source: fromClient ? client : server, destination: fromClient ? server : client,
                sequence: .random(in: 0..<60, using: &rng), syn: kind == 0, ack: kind != 0,
                fin: kind == 1 || kind == 2, rst: kind == 3,
                payload: Data(repeating: 1, count: .random(in: 0..<20, using: &rng)))
            reassembler.observe(segment, hash: LRUMap<FlowKey, Bool>.hash(segment.key), at: now)
            let events = reassembler.takeEvents()
            check(events)
            reassembler.recycle(events)
        }
        #expect(owners.count == reassembler.activeConnectionCount)
        #expect(closed > 1_000)
        reassembler.closeAll()
        check(reassembler.takeEvents())
        #expect(owners.isEmpty)
    }

    @Test("The registry counts what it analyzes")
    func registryCounts() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        func id(_ port: UInt16) -> TCPConnectionID {
            TCPConnectionID(
                client: FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 5000),
                server: FlowEndpoint(address: IPAddress("192.0.2.1")!, port: port))
        }
        func counts() -> [Int] { [registry.activeConnectionCount, registry.pendingConnectionCount] }
        let request = Data("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)
        for port in [80, 8099, 8098, 8097] as [UInt16] { _ = registry.observe(.opened(id(port)), at: .zero) }
        #expect(counts() == [1, 3])
        _ = registry.observe(.data(id(8099), .clientToServer, request), at: .zero)
        #expect(counts() == [2, 2])
        _ = registry.observe(.data(id(8098), .clientToServer, Data(repeating: 0, count: 300)), at: .zero)
        #expect(counts() == [2, 1])
        _ = registry.observe(.gap(id(8097), .clientToServer, 10), at: .zero)
        #expect(counts() == [2, 0])
        _ = registry.observe(.opened(id(80)), at: .zero)  // again, without a close
        #expect(counts() == [2, 0])
        #expect(registry.observe(.closed(id(80), .finished), at: .zero).isEmpty)
        #expect(registry.observe(.closed(id(8099), .reset), at: .zero).count == 1)
        _ = registry.observe(.closed(id(8098), .reset), at: .zero)
        #expect(counts() == [0, 0])
        #expect(registry.observe(.data(id(80), .clientToServer, request), at: .zero).isEmpty)
    }
}
