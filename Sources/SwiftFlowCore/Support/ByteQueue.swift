import Foundation

/// A first-in, first-out byte buffer for stream parsers.
///
/// Appending to a `Data` and calling `removeFirst` looks like a queue but
/// never releases what was consumed: only `startIndex` moves, so a long-lived
/// connection holds every byte it ever carried. This type tracks a read
/// position instead and drops the consumed prefix once it outweighs what is
/// left, keeping memory proportional to unread data at amortized O(1) cost
/// per byte.
struct ByteQueue: Sendable {
    private var storage = Data()
    private var consumed = 0
    /// `storage` is still the delivery it came in, which may be a small part
    /// of a packet it keeps alive.
    private var isBorrowed = false

    /// Consumed bytes tolerated before the storage is compacted.
    private static let compactionThreshold = 4096

    var count: Int { storage.count - consumed }
    var isEmpty: Bool { count == 0 }

    /// The unread bytes, sharing this queue's storage. Its indices do not
    /// start at zero.
    var unread: Data { storage[(storage.startIndex + consumed)...] }

    mutating func append(_ data: Data) {
        if storage.isEmpty {
            // Most deliveries are consumed whole, so there is nothing to copy.
            storage = data
            isBorrowed = true
        } else {
            storage.append(data)
            isBorrowed = false
        }
    }

    mutating func removeFirst(_ count: Int) {
        consumed += min(count, self.count)
        if consumed == storage.count {
            storage = Data()
            consumed = 0
        } else if isBorrowed || consumed >= Self.compactionThreshold, consumed > storage.count / 2 {
            storage = Data(unread)
            consumed = 0
            isBorrowed = false
        }
    }

    /// Drops the line at the front, terminator included. Returns `false`,
    /// dropping nothing, when its line feed has not arrived yet.
    ///
    /// Text-protocol framers return `nil` both for an incomplete line and for
    /// one they do not recognize. The second kind must be skipped, or it
    /// blocks everything behind it.
    mutating func removeLine() -> Bool {
        let bytes = unread
        guard let lineFeed = bytes.firstIndex(of: 0x0A) else { return false }
        removeFirst(lineFeed - bytes.startIndex + 1)
        return true
    }

    /// Takes the bytes through the next line feed, `nil` if there is none.
    mutating func takeLine() -> Data? {
        let line = unread.withUnsafeBytes { bytes -> Data? in
            // Messages have many lines, so the search has to be fast.
            guard let base = bytes.baseAddress, let end = memchr(base, 0x0A, bytes.count) else { return nil }
            return Data(bytes: base, count: UnsafeRawPointer(end) - base + 1)
        }
        if let line { removeFirst(line.count) }
        return line
    }

    mutating func removeAll() {
        storage = Data()
        consumed = 0
    }
}
