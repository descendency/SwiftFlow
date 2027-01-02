/// Connections by key, in order of use, of which some may stay idle longer than
/// the others.
///
/// A sweep of an ``LRUMap`` stops at the first entry that is recent enough, so
/// one entry with a longer timeout would hide every expired one after it. Here
/// such an entry moves to a second map when the shorter timeout has passed, and
/// back when it is used again. A used connection is always in the first map, so
/// this costs nothing for each packet.
struct IdleMap<Key: Hashable & Sendable, Value: Sendable>: Sendable {
    private var recent = LRUMap<Key, Value>()
    /// Entries past the shorter timeout.
    private var quiet = LRUMap<Key, Value>()

    var count: Int { recent.count + quiet.count }

    func read<Result>(_ key: Key, hash: UInt32, _ body: (Value) -> Result) -> Result? {
        recent.read(key, hash: hash, body) ?? (quiet.isEmpty ? nil : quiet.read(key, hash: hash, body))
    }

    /// Changes a value without changing its place.
    mutating func modify(_ key: Key, hash: UInt32? = nil, _ body: (inout Value) -> Void) {
        let hash = hash ?? LRUMap<Key, Value>.hash(key)
        recent.modify(key, hash: hash, body)
        // Only one of the maps has the key.
        if !quiet.isEmpty { quiet.modify(key, hash: hash, body) }
    }

    /// Changes a value and makes it the most recently used.
    mutating func update<Result>(_ key: Key, hash: UInt32, _ body: (inout Value) -> Result) -> Result? {
        if let result = recent.update(key, hash: hash, body) { return result }
        guard !quiet.isEmpty, let value = quiet.remove(key, hash: hash) else { return nil }
        recent.upsert(key, hash: hash, value: value)
        return recent.update(key, hash: hash, body)
    }

    mutating func upsert(_ key: Key, hash: UInt32, value: consuming Value) {
        if !quiet.isEmpty { quiet.remove(key, hash: hash) }
        recent.upsert(key, hash: hash, value: value)
    }

    @discardableResult
    mutating func remove(_ key: Key, hash: UInt32) -> Value? {
        recent.remove(key, hash: hash) ?? (quiet.isEmpty ? nil : quiet.remove(key, hash: hash))
    }

    mutating func popLRU() -> (key: Key, value: Value)? { quiet.popLRU() ?? recent.popLRU() }

    mutating func updateAll(_ body: (inout Value) -> Void) {
        recent.updateAll(body)
        quiet.updateAll(body)
    }

    /// All values, most recently used first.
    var values: [Value] { quiet.isEmpty ? recent.values : recent.values + quiet.values }

    mutating func removeAll() {
        recent.removeAll()
        quiet.removeAll()
    }

    /// Removes the entries that were idle for more than `timeout` seconds, or
    /// more than `patience` if `isPatient` is true for them, and returns their
    /// values. See ``LRUMap/removeIdle(longerThan:disorder:idleTime:)``.
    mutating func removeIdle(
        longerThan timeout: Double, patience: Double, disorder: Double,
        isPatient: (Value) -> Bool, idleTime: (Value) -> Double
    ) -> [Value] {
        var removed = quiet.removeIdle(longerThan: patience, disorder: disorder, idleTime: idleTime)
        for (key, value) in recent.removeIdleEntries(longerThan: timeout, disorder: disorder, idleTime: idleTime) {
            if isPatient(value), idleTime(value) <= patience {
                quiet.upsert(key, value: value)
            } else {
                removed.append(value)
            }
        }
        return removed
    }
}
