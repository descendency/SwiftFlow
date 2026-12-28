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

    @Test("Sweeps that stop early expire exactly what a full scan would", arguments: 0..<20)
    func removeIdleMatchesFullScan(seed: UInt64) {
        var random = SeededGenerator(state: seed)
        let timeout = 10.0
        var clock = SweepClock()
        var map = LRUMap<Int, (key: Int, last: Double)>()
        var model: [Int: Double] = [:]
        var time = 0.0
        var expiredTotal = 0
        for _ in 0..<20_000 {
            time += Double.random(in: 0...0.05, using: &random)
            var now = time
            switch Int.random(in: 0..<2_000, using: &random) {
            case 0: now += Double.random(in: 0...500, using: &random)  // one bad stamp
            case 1: time -= Double.random(in: 0...100, using: &random)  // the clock steps back
            case 2..<200: now -= Double.random(in: 0...3, using: &random)  // reordered
            case 200: now -= Double.random(in: 0...50, using: &random)  // very late
            default: break
            }
            let tick = clock.tick(at: now, interval: 1, timeout: timeout)
            if case .rewound = tick {
                map.updateAll { $0.last = min($0.last, now) }
                model = model.mapValues { min($0, now) }
            }
            if case .notDue = tick {} else {
                let disorder = clock.disorder(sweepingAt: now, horizon: timeout)
                let expired = map.removeIdle(longerThan: timeout, disorder: disorder) { now - $0.last }
                let expected = model.filter { now - $0.value > timeout }
                #expect(Set(expired.map(\.key)) == Set(expected.keys))
                for key in expected.keys { model[key] = nil }
                expiredTotal += expired.count
            }
            let key = Int.random(in: 0..<2_000, using: &random)
            let last = max(model[key] ?? now, now)
            model[key] = last
            map.upsert(key, value: (key, last))
        }
        #expect(map.count == model.count)
        #expect(expiredTotal > 1_000)
    }

    @Test("A sweep looks only at entries that may have expired")
    func removeIdleStopsEarly() {
        var clock = SweepClock()
        var map = LRUMap<Int, Double>()
        for index in 0..<1_000 {
            _ = clock.tick(at: Double(index) / 100, interval: 1, timeout: 5)
            map.upsert(index, value: Double(index) / 100)
        }
        var looked = 0
        func sweep(at now: Double) -> Int {
            let disorder = clock.disorder(sweepingAt: now, horizon: 5)
            looked = 0
            return map.removeIdle(longerThan: 5, disorder: disorder) {
                looked += 1
                return now - $0
            }.count
        }
        #expect(sweep(at: 10) == 500)
        #expect(looked <= 502)

        // One stamp from the future makes sweeps look at everything, but not
        // for good.
        _ = clock.tick(at: 10, interval: 1, timeout: 5)
        _ = clock.tick(at: 14, interval: 1, timeout: 5)
        _ = clock.tick(at: 10, interval: 1, timeout: 5)
        #expect(clock.disorder(sweepingAt: 14, horizon: 5) == 4)
        for now in stride(from: 15.0, through: 30, by: 1) {
            _ = clock.tick(at: now, interval: 1, timeout: 5)
            _ = clock.disorder(sweepingAt: now, horizon: 5)
        }
        #expect(clock.disorder(sweepingAt: 30, horizon: 5) == 0)
    }

    /// A key that collides with every eighth other one.
    private struct Colliding: Hashable, Sendable {
        let value: Int
        func hash(into hasher: inout Hasher) { hasher.combine(value % 8) }
    }

    @Test("LRUMap behaves like a list searched from the front")
    func lruModel() {
        var rng = SeededRNG(seed: 11)
        var map = LRUMap<Colliding, [Int]>()
        var model: [(key: Colliding, value: [Int])] = []  // most recent first
        var copies: [(map: LRUMap<Colliding, [Int]>, values: [[Int]])] = []
        for step in 0..<20_000 {
            let key = Colliding(value: .random(in: 0..<120, using: &rng))
            let hash = Bool.random(using: &rng) ? LRUMap<Colliding, [Int]>.hash(key) : nil
            let index = model.firstIndex { $0.key == key }
            switch Int.random(in: 0..<10, using: &rng) {
            case 0..<4:
                map.upsert(key, hash: hash, value: [step])
                if let index { model.remove(at: index) }
                model.insert((key, [step]), at: 0)
            case 4..<6:
                let found = map.update(key, hash: hash) { $0.append(step) } != nil
                #expect(found == (index != nil))
                if let index {
                    var entry = model.remove(at: index)
                    entry.value.append(step)
                    model.insert(entry, at: 0)
                }
            case 6:
                map.modify(key, hash: hash) { $0.append(-step) }
                if let index { model[index].value.append(-step) }
            case 7..<9:
                #expect(map.remove(key, hash: hash) == index.map { model.remove(at: $0).value })
            default:
                let last = map.popLRU()
                #expect(last?.key == model.last?.key && last?.value == model.last?.value)
                _ = model.popLast()
            }
            #expect(map.count == model.count && map.lruValue == model.last?.value)
            #expect(map.value(for: key, hash: hash) == model.first { $0.key == key }?.value)
            if step % 2_000 == 0 {
                copies.append((map, model.map(\.value)))
                #expect(map.removeAll { $0.count > 1 }.count == model.filter { $0.value.count > 1 }.count)
                model.removeAll { $0.value.count > 1 }
            }
        }
        #expect(map.values == model.map(\.value))
        // Copies keep what they had.
        for copy in copies { #expect(copy.map.values == copy.values) }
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

/// SplitMix64, so a failing run can be repeated.
private struct SeededGenerator: RandomNumberGenerator {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return z ^ (z >> 31)
    }
}
