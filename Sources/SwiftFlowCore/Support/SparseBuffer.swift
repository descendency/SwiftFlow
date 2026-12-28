import Foundation

/// Bytes of a message that arrive out of order, stored as the ranges received.
///
/// Memory follows what actually arrived. Sizing a buffer by a length or offset
/// read off the wire would let a few bytes claim the whole limit.
struct SparseBuffer: Sendable {
    private struct Chunk: Sendable {
        var offset: Int
        var bytes: [UInt8]
        var end: Int { offset + bytes.count }
    }

    /// Ascending, with at least one missing byte between neighbors.
    private var chunks: [Chunk] = []

    /// Bytes held.
    private(set) var count = 0

    /// The bytes received without a hole from offset zero.
    var prefix: [UInt8] {
        guard let first = chunks.first, first.offset == 0 else { return [] }
        return first.bytes
    }

    /// Adds `data` at `offset`. Bytes already present keep their value, as in a
    /// receiver that has consumed them.
    mutating func insert(_ data: Data, at offset: Int) {
        guard !data.isEmpty, offset >= 0 else { return }
        if let last = chunks.last, last.end == offset {
            chunks[chunks.count - 1].bytes.append(contentsOf: data)
            count += data.count
            return
        }
        let end = offset + data.count
        // The chunks that overlap or touch the new range become one with it.
        let first = chunks.firstIndex { $0.end >= offset } ?? chunks.count
        let last = chunks[first...].firstIndex { $0.offset > end } ?? chunks.count
        var merged = Chunk(offset: offset, bytes: Array(data))
        for old in chunks[first..<last] {
            count -= old.bytes.count
            if old.offset < merged.offset {
                merged.bytes.insert(
                    contentsOf: old.bytes.prefix(merged.offset - old.offset), at: 0)
                merged.offset = old.offset
            }
            if old.end > merged.end {
                merged.bytes.append(contentsOf: old.bytes.suffix(old.end - merged.end))
            }
            merged.bytes.replaceSubrange(
                (old.offset - merged.offset)..<(old.end - merged.offset), with: old.bytes)
        }
        count += merged.bytes.count
        chunks.replaceSubrange(first..<last, with: CollectionOfOne(merged))
    }

    mutating func removeAll() {
        chunks = []
        count = 0
    }
}

extension Data {
    /// Whether these bytes begin with `prefix`. Runs for every delivery on a
    /// connection whose protocol is not yet known, so it avoids iterators.
    func hasPrefix(_ prefix: StaticString) -> Bool {
        let length = prefix.utf8CodeUnitCount
        guard count >= length else { return false }
        return withUnsafeBytes { memcmp($0.baseAddress!, prefix.utf8Start, length) == 0 }
    }
}
