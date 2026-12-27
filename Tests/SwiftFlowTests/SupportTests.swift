import Foundation
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore
@testable import SwiftFlowZeek

@Suite("Support types")
struct SupportTests {
    @Test("ByteQueue behaves like a Data prefix queue and releases what it consumed")
    func byteQueue() {
        var rng = SeededRNG(seed: 7)
        var queue = ByteQueue()
        var model: [UInt8] = []
        for step in 0..<5000 {
            let chunk = [UInt8](repeating: UInt8(truncatingIfNeeded: step), count: .random(in: 0..<300, using: &rng))
            queue.append(Data(chunk)[...])
            model += chunk
            let count = Int.random(in: 0...model.count, using: &rng)
            queue.removeFirst(count)
            model.removeFirst(count)
            #expect(queue.count == model.count)
            #expect(queue.unread.elementsEqual(model))
            // Consumed bytes are dropped, not just skipped.
            #expect(queue.unread.startIndex <= max(4096, queue.count + 1))
        }
        queue.removeAll()
        #expect(queue.isEmpty)
        queue.append(Data("ab\ncd".utf8))
        let removedLine = queue.removeLine()
        let removedPartialLine = queue.removeLine()
        #expect(removedLine)
        #expect(!removedPartialLine)
        #expect(queue.unread.elementsEqual("cd".utf8))
    }

    @Test("SweepClock survives late packets and recovers from a future one")
    func sweepClock() {
        var clock = SweepClock()
        func tick(_ now: Double) -> SweepClock.Tick { clock.tick(at: now, interval: 1, timeout: 60) }
        #expect(tick(0) == .due)
        #expect(tick(0.5) == .notDue)
        #expect(tick(1) == .due)
        #expect(tick(0.2) == .notDue)  // slightly late
        #expect(tick(-500) == .notDue)  // very late, once
        #expect(tick(2) == .due)
        #expect(tick(9_999) == .due)
        for index in 1..<SweepClock.rewindThreshold { #expect(tick(3 + Double(index) / 100) == .notDue) }
        #expect(tick(4) == .rewound)
        #expect(tick(5.5) == .due)
    }

    @Test("LRUMap mutates in place and keeps recency order")
    func lruMap() {
        var map = LRUMap<Int, [Int]>()
        for key in 0..<3 { map.upsert(key, value: [key]) }
        let updatedCount = map.update(0) { value -> Int in
            value.append(9)
            return value.count
        }
        #expect(updatedCount == 2)
        map.modify(1) { $0.append(8) }
        let missing = map.update(7) { _ in true }
        #expect(missing == nil)
        let stored = map.read(0) { $0 }
        #expect(stored == [0, 9])
        let oldest = map.popLRU()
        #expect(oldest?.value == [1, 8])  // modify did not touch
        #expect(map.values.sorted { $0.count > $1.count } == [[0, 9], [2]])
        map.updateAll { $0 = [] }
        let removed = map.removeAll { $0.isEmpty }
        #expect(removed.count == 2)
        #expect(map.isEmpty)
    }

    @Test("Zeek fields escape control characters and a literal dash")
    func zeekEscaping() {
        #expect(tsv("a\tb\u{1B}[0m\u{0}\\é") == "a\\x09b\\x1b[0m\\x00\\\\é")
        #expect(tsv("-") == "\\x2d")
        #expect(tsv(nil) == "-")
        #expect(tsv("a-b") == "a-b")
    }

    @Test("Equal addresses hash alike; different ones do not")
    func addressHashing() {
        let addresses = ["10.0.0.1", "10.0.0.2", "1.0.0.10", "::a00:1", "2001:db8::1", "2001:db8:1::"]
            .map { IPAddress($0)! }
        #expect(Set(addresses + addresses).count == addresses.count)
        #expect(Set(addresses.map(\.hashValue)).count == addresses.count)
    }

    @Test("JA4SSH windows count both directions")
    func ja4sshWindow() {
        let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 50000)
        let server = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 22)
        let key = FlowKey(transport: .tcp, between: client, and: server)
        var tracker = JA4SSHTracker(configuration: .init(windowPackets: 4))
        func packet(fromClient: Bool, payload: Int, syn: Bool = false) -> FlowPacket {
            FlowPacket(
                key: key, source: fromClient ? client : server,
                destination: fromClient ? server : client, transport: .tcp,
                ipBytes: 40 + payload, payloadBytes: payload, syn: syn, ack: !syn,
                timestamp: Date(timeIntervalSince1970: 0))
        }
        let result1 = tracker.observe(packet(fromClient: true, payload: 0, syn: true))
        #expect(result1 == nil)
        let result2 = tracker.observe(packet(fromClient: true, payload: 36))
        #expect(result2 == nil)
        let result3 = tracker.observe(packet(fromClient: false, payload: 52))
        #expect(result3 == nil)
        let result4 = tracker.observe(packet(fromClient: true, payload: 36))
        #expect(result4 == nil)
        let result5 = tracker.observe(packet(fromClient: false, payload: 0))
        #expect(result5 == "c36s52_c2s1_c0s1")
        let result6 = tracker.finish(key: key)
        #expect(result6 == ["c36s52_c2s1_c0s1"])
    }
}
