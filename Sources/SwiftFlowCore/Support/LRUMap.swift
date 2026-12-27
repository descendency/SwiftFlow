/// Value-semantic O(1) doubly-linked-list LRU map keyed by `Key`.
///
/// Supports O(1) lookup, O(1) touch-to-most-recent, O(1) removal, and O(1)
/// eviction of the least-recently-used entry — eliminating linear scans under
/// high-connection-count floods.
struct LRUMap<Key: Hashable & Sendable, Value: Sendable>: Sendable {
    private struct Node: Sendable {
        var key: Key?
        var value: Value?
        var prev: Int?  // toward head (most recently used)
        var next: Int?  // toward tail (least recently used)
    }

    private var nodes: [Node] = []
    private var freeList: [Int] = []
    private var indexByKey: [Key: Int] = [:]
    private var head: Int?  // MRU
    private var tail: Int?  // LRU

    var count: Int { indexByKey.count }
    var isEmpty: Bool { indexByKey.isEmpty }

    func contains(_ key: Key) -> Bool { indexByKey[key] != nil }

    subscript(key: Key) -> Value? {
        get { indexByKey[key].flatMap { nodes[$0].value } }
    }

    /// Reads from the value for `key` without copying it or changing its place
    /// in the order.
    func read<Result>(_ key: Key, _ body: (Value) -> Result) -> Result? {
        guard let idx = indexByKey[key] else { return nil }
        return body(nodes[idx].value!)
    }

    /// Mutates the value for `key` in place without changing its place in the
    /// order. Does nothing when `key` is absent.
    mutating func modify(_ key: Key, _ body: (inout Value) -> Void) {
        guard let idx = indexByKey[key] else { return }
        body(&nodes[idx].value!)
    }

    /// Inserts or updates `key`, moving it to the MRU head in O(1).
    mutating func upsert(_ key: Key, value: Value) {
        if let idx = indexByKey[key] {
            nodes[idx].value = value
            moveToHead(idx)
            return
        }
        let idx: Int
        if let reused = freeList.popLast() {
            idx = reused
            nodes[idx] = Node(key: key, value: value, prev: nil, next: head)
        } else {
            idx = nodes.count
            nodes.append(Node(key: key, value: value, prev: nil, next: head))
        }
        if let oldHead = head {
            nodes[oldHead].prev = idx
        } else {
            tail = idx
        }
        head = idx
        indexByKey[key] = idx
    }

    /// Mutates the value for `key` in place and moves it to the MRU head, or
    /// returns `nil` when `key` is absent. Unlike reading a value, changing
    /// it, and calling ``upsert(_:value:)``, this hashes once and never copies
    /// buffers the value owns.
    mutating func update<Result>(
        _ key: Key, _ body: (inout Value) -> Result
    ) -> Result? {
        guard let idx = indexByKey[key] else { return nil }
        moveToHead(idx)
        return body(&nodes[idx].value!)
    }

    /// Mutates every value in place, leaving the order unchanged.
    mutating func updateAll(_ body: (inout Value) -> Void) {
        for idx in nodes.indices where nodes[idx].key != nil {
            body(&nodes[idx].value!)
        }
    }

    /// Removes `key` and returns its value in O(1).
    @discardableResult
    mutating func remove(_ key: Key) -> Value? {
        guard let idx = indexByKey.removeValue(forKey: key) else { return nil }
        return unlinkAndFree(idx)
    }

    /// Removes and returns the least-recently-used `(key, value)` in O(1).
    mutating func popLRU() -> (key: Key, value: Value)? {
        guard let idx = tail, let key = nodes[idx].key else { return nil }
        indexByKey.removeValue(forKey: key)
        guard let value = unlinkAndFree(idx) else { return nil }
        return (key, value)
    }

    /// Peeks at the least-recently-used value without removing it.
    var lruValue: Value? {
        tail.flatMap { nodes[$0].value }
    }

    /// All currently stored values (MRU to LRU).
    var values: [Value] {
        var out: [Value] = []
        out.reserveCapacity(count)
        var cur = head
        while let idx = cur {
            if let v = nodes[idx].value { out.append(v) }
            cur = nodes[idx].next
        }
        return out
    }

    /// Removes every entry matching `predicate` and returns their values.
    mutating func removeAll(where predicate: (Value) -> Bool) -> [Value] {
        var removed: [Value] = []
        var cur = tail
        while let idx = cur {
            let prev = nodes[idx].prev
            if let val = nodes[idx].value, predicate(val), let key = nodes[idx].key {
                indexByKey.removeValue(forKey: key)
                if let v = unlinkAndFree(idx) {
                    removed.append(v)
                }
            }
            cur = prev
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
        // A millisecond covers rounding between time representations.
        let stop = timeout - disorder - 0.001
        var removed: [Value] = []
        var cur = tail
        while let idx = cur {
            let idle = idleTime(nodes[idx].value!)
            if idle <= stop { break }
            cur = nodes[idx].prev
            if idle > timeout {
                indexByKey.removeValue(forKey: nodes[idx].key!)
                removed.append(unlinkAndFree(idx)!)
            }
        }
        return removed
    }

    mutating func removeAll() {
        nodes.removeAll()
        freeList.removeAll()
        indexByKey.removeAll()
        head = nil
        tail = nil
    }

    private mutating func moveToHead(_ idx: Int) {
        guard head != idx else { return }
        let p = nodes[idx].prev
        let n = nodes[idx].next
        if let p { nodes[p].next = n }
        if let n { nodes[n].prev = p } else { tail = p }
        nodes[idx].prev = nil
        nodes[idx].next = head
        if let oldHead = head { nodes[oldHead].prev = idx }
        head = idx
    }

    private mutating func unlinkAndFree(_ idx: Int) -> Value? {
        let val = nodes[idx].value
        let p = nodes[idx].prev
        let n = nodes[idx].next
        if let p { nodes[p].next = n } else { head = n }
        if let n { nodes[n].prev = p } else { tail = p }
        nodes[idx] = Node(key: nil, value: nil, prev: nil, next: nil)
        freeList.append(idx)
        return val
    }
}
