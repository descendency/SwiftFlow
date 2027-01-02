/// Value-semantic O(1) LRU map keyed by `Key`.
///
/// Supports O(1) lookup, O(1) touch-to-most-recent, O(1) removal, and O(1)
/// eviction of the least-recently-used entry — eliminating linear scans under
/// high-connection-count floods.
///
/// Several of these are consulted for every packet, so this is a hash table of
/// its own rather than a dictionary of positions in an array: one lookup reads
/// one small slot and then the entry, and callers that use one key with
/// several maps can hash it once (``hash(_:)``).
struct LRUMap<Key: Hashable & Sendable, Value: Sendable>: Sendable {
    /// `nil` until something is stored, so an empty map costs nothing.
    private var storage: LRUStorage<Key, Value>?

    /// The hash that this map and every other one with the same key type uses.
    /// It is seeded per process, so traffic cannot be made to collide.
    static func hash(_ key: Key) -> UInt32 {
        UInt32(truncatingIfNeeded: key.hashValue)
    }

    var count: Int { storage?.count ?? 0 }
    var isEmpty: Bool { count == 0 }

    func contains(_ key: Key) -> Bool { find(key, nil) != nil }

    subscript(key: Key) -> Value? { value(for: key) }

    func value(for key: Key, hash: UInt32? = nil) -> Value? {
        find(key, hash).map { storage!.values[$0] }
    }

    /// Reads from the value for `key` without copying it or changing its place
    /// in the order.
    func read<Result>(_ key: Key, hash: UInt32? = nil, _ body: (Value) -> Result) -> Result? {
        find(key, hash).map { body(storage!.values[$0]) }
    }

    /// Mutates the value for `key` in place without changing its place in the
    /// order. Does nothing when `key` is absent.
    mutating func modify(_ key: Key, hash: UInt32? = nil, _ body: (inout Value) -> Void) {
        guard let index = find(key, hash) else { return }
        body(&unique().values[index])
    }

    /// Inserts or updates `key`, moving it to the most recently used place in
    /// O(1).
    mutating func upsert(_ key: Key, hash: UInt32? = nil, value: consuming Value) {
        let hash = hash ?? Self.hash(key)
        if let index = find(key, hash) {
            let storage = unique()
            storage.values[index] = value
            storage.moveToHead(index)
            return
        }
        if storage == nil { storage = LRUStorage(capacity: 8) }
        if storage!.count == storage!.capacity {
            storage = storage!.moved(isUnique: isKnownUniquelyReferenced(&storage), capacity: 2 * count)
        }
        unique().insert(key, hash, value)
    }

    /// Mutates the value for `key` in place and moves it to the most recently
    /// used place, or returns `nil` when `key` is absent. Unlike reading a
    /// value, changing it, and calling ``upsert(_:hash:value:)``, this looks it
    /// up once and never copies buffers the value owns.
    mutating func update<Result>(
        _ key: Key, hash: UInt32? = nil, _ body: (inout Value) -> Result
    ) -> Result? {
        guard let index = find(key, hash) else { return nil }
        let storage = unique()
        storage.moveToHead(index)
        return body(&storage.values[index])
    }

    /// Mutates every value in place, leaving the order unchanged.
    mutating func updateAll(_ body: (inout Value) -> Void) {
        guard !isEmpty else { return }
        let storage = unique()
        var index = storage.head
        while index >= 0 {
            body(&storage.values[Int(index)])
            index = storage.links[Int(index)].next
        }
    }

    /// Removes `key` and returns its value in O(1).
    @discardableResult
    mutating func remove(_ key: Key, hash: UInt32? = nil) -> Value? {
        guard let index = find(key, hash) else { return nil }
        return unique().remove(index).value
    }

    /// Removes and returns the least-recently-used `(key, value)` in O(1).
    mutating func popLRU() -> (key: Key, value: Value)? {
        guard !isEmpty else { return nil }
        let storage = unique()
        return storage.remove(Int(storage.tail))
    }

    /// Peeks at the least-recently-used value without removing it.
    var lruValue: Value? {
        guard let storage, storage.tail >= 0 else { return nil }
        return storage.values[Int(storage.tail)]
    }

    /// All currently stored values (MRU to LRU).
    var values: [Value] {
        guard let storage else { return [] }
        var out: [Value] = []
        out.reserveCapacity(count)
        var index = storage.head
        while index >= 0 {
            out.append(storage.values[Int(index)])
            index = storage.links[Int(index)].next
        }
        return out
    }

    /// Removes every entry matching `predicate` and returns their values,
    /// least recently used first.
    mutating func removeAll(where predicate: (Value) -> Bool) -> [Value] {
        guard !isEmpty else { return [] }
        let storage = unique()
        var removed: [Value] = []
        var index = storage.tail
        while index >= 0 {
            let current = Int(index)
            index = storage.links[current].previous
            if predicate(storage.values[current]) { removed.append(storage.remove(current).value) }
        }
        return removed
    }

    /// Removes every entry idle for longer than `timeout` seconds and returns
    /// their values, least recently used first. `idleTime` gives an entry's
    /// idle time in seconds.
    ///
    /// Gives the same result as scanning every entry, but stops at the first
    /// one recent enough that none after it can have timed out, so it costs
    /// time in proportion to what it removes and not to the size of the map.
    /// `disorder` is how much longer an entry can have been idle than one used
    /// before it (``SweepClock/disorder(sweepingAt:horizon:)``).
    mutating func removeIdle(
        longerThan timeout: Double, disorder: Double, idleTime: (Value) -> Double
    ) -> [Value] {
        removeIdleEntries(longerThan: timeout, disorder: disorder, idleTime: idleTime).map(\.value)
    }

    /// ``removeIdle(longerThan:disorder:idleTime:)`` with the keys.
    mutating func removeIdleEntries(
        longerThan timeout: Double, disorder: Double, idleTime: (Value) -> Double
    ) -> [(key: Key, value: Value)] {
        guard !isEmpty else { return [] }
        let storage = unique()
        // A millisecond covers rounding between time representations.
        let stop = timeout - disorder - 0.001
        var removed: [(key: Key, value: Value)] = []
        var index = storage.tail
        while index >= 0 {
            let current = Int(index)
            let idle = idleTime(storage.values[current])
            if idle <= stop { break }
            index = storage.links[current].previous
            if idle > timeout { removed.append(storage.remove(current)) }
        }
        return removed
    }

    mutating func removeAll() {
        storage = nil
    }

    @inline(__always)
    private func find(_ key: Key, _ hash: UInt32?) -> Int? {
        guard let storage, storage.count > 0 else { return nil }
        return storage.find(key, hash ?? Self.hash(key))
    }

    /// The storage, first copied if another map shares it.
    @inline(__always)
    private mutating func unique() -> LRUStorage<Key, Value> {
        if !isKnownUniquelyReferenced(&storage) {
            storage = storage!.moved(isUnique: false, capacity: storage!.capacity)
        }
        return storage!
    }
}

/// The memory behind an ``LRUMap``: entries in arrays of fixed capacity, linked
/// in order of use, and an open-addressing table that finds them.
///
/// `@unchecked Sendable` is sound because a map changes its storage only when
/// no other map refers to it.
private final class LRUStorage<Key: Hashable, Value>: @unchecked Sendable {
    /// Neighbors in order of use, -1 for none. A free entry uses `next` to
    /// link to the next free one.
    struct Links {
        var previous: Int32  // toward the most recently used
        var next: Int32  // toward the least recently used
        var hash: UInt32
    }

    let capacity: Int
    let keys: UnsafeMutablePointer<Key>
    let values: UnsafeMutablePointer<Value>
    let links: UnsafeMutablePointer<Links>
    /// Linear probing, at most half full. A slot holds an entry's hash in its
    /// high half and its index plus one in the low half; zero is empty.
    private let slots: UnsafeMutablePointer<UInt64>
    private let mask: Int
    private(set) var count = 0
    private(set) var head: Int32 = -1
    private(set) var tail: Int32 = -1
    private var firstFree: Int32 = -1
    /// Entries from here on have never been used.
    private var firstUnused = 0

    init(capacity: Int) {
        precondition(capacity > 0 && capacity <= Int(Int32.max) / 4)
        var slotCount = 16
        while slotCount < 2 * capacity { slotCount *= 2 }
        self.capacity = capacity
        keys = .allocate(capacity: capacity)
        values = .allocate(capacity: capacity)
        links = .allocate(capacity: capacity)
        slots = .allocate(capacity: slotCount)
        slots.initialize(repeating: 0, count: slotCount)
        mask = slotCount - 1
    }

    deinit {
        var index = Int(head)
        while index >= 0 {
            (keys + index).deinitialize(count: 1)
            (values + index).deinitialize(count: 1)
            index = Int(links[index].next)
        }
        keys.deallocate()
        values.deallocate()
        links.deallocate()
        slots.deallocate()
    }

    /// The same entries in new storage. Takes them out of this one if it is
    /// unique, and copies them if not.
    func moved(isUnique: Bool, capacity: Int) -> LRUStorage {
        let result = LRUStorage(capacity: capacity)
        var index = Int(tail)
        while index >= 0 {
            let link = links[index]
            if isUnique {
                result.insert((keys + index).move(), link.hash, (values + index).move())
            } else {
                result.insert(keys[index], link.hash, values[index])
            }
            index = Int(link.previous)
        }
        if isUnique {
            head = -1  // nothing left to deinitialize
            tail = -1
            count = 0
        }
        return result
    }

    @inline(__always)
    func find(_ key: Key, _ hash: UInt32) -> Int? {
        var position = Int(hash) & mask
        while true {
            let slot = slots[position]
            if slot == 0 { return nil }
            if UInt32(truncatingIfNeeded: slot >> 32) == hash {
                let index = Int(slot & 0xFFFF_FFFF) - 1
                if keys[index] == key { return index }
            }
            position = (position + 1) & mask
        }
    }

    /// Adds a key that is not there yet. There must be room.
    func insert(_ key: consuming Key, _ hash: UInt32, _ value: consuming Value) {
        let index: Int
        if firstFree >= 0 {
            index = Int(firstFree)
            firstFree = links[index].next
        } else {
            index = firstUnused
            firstUnused += 1
        }
        (keys + index).initialize(to: key)
        (values + index).initialize(to: value)
        links[index] = Links(previous: -1, next: head, hash: hash)
        if head >= 0 { links[Int(head)].previous = Int32(index) } else { tail = Int32(index) }
        head = Int32(index)
        count += 1

        var position = Int(hash) & mask
        while slots[position] != 0 { position = (position + 1) & mask }
        slots[position] = UInt64(hash) << 32 | UInt64(index + 1)
    }

    @inline(__always)
    func moveToHead(_ index: Int) {
        guard head != index else { return }
        let link = links[index]
        links[Int(link.previous)].next = link.next
        if link.next >= 0 { links[Int(link.next)].previous = link.previous } else { tail = link.previous }
        links[index].previous = -1
        links[index].next = head
        links[Int(head)].previous = Int32(index)
        head = Int32(index)
    }

    func remove(_ index: Int) -> (key: Key, value: Value) {
        let link = links[index]
        if link.previous >= 0 { links[Int(link.previous)].next = link.next } else { head = link.next }
        if link.next >= 0 { links[Int(link.next)].previous = link.previous } else { tail = link.previous }
        links[index].next = firstFree
        firstFree = Int32(index)
        count -= 1

        var hole = Int(link.hash) & mask
        while slots[hole] & 0xFFFF_FFFF != UInt64(index + 1) { hole = (hole + 1) & mask }
        // Close the hole, so that a search never stops short of an entry: move
        // back each later one that may be found from the hole on.
        var position = (hole + 1) & mask
        while slots[position] != 0 {
            let home = Int(slots[position] >> 32) & mask
            if (position - home) & mask >= (position - hole) & mask {
                slots[hole] = slots[position]
                hole = position
            }
            position = (position + 1) & mask
        }
        slots[hole] = 0
        return ((keys + index).move(), (values + index).move())
    }
}
