import Foundation

/// Policy controlling which bytes win when two out-of-order TCP segments cover
/// overlapping sequence numbers.
public enum TCPOverlapPolicy: Sendable, Hashable {
    /// Earlier-arriving bytes win (RFC 5722 / Zeek conservative default against
    /// IDS overlap evasion).
    case firstWins
    /// Later-arriving bytes overwrite earlier overlapping buffered bytes
    /// (Linux-style reassembly modeling).
    case lastWins
}

/// What one direction's reassembly produced from a single segment.
enum StreamOutput {
    /// Ordered, new (non-duplicate) bytes ready for the consumer.
    case data(Data)
    /// The reassembler gave up on a gap of this many bytes.
    case gap(Int)
    /// The direction reached its FIN; no more data will follow.
    case finished
}

/// Reassembles one direction of a TCP connection into an ordered byte stream.
///
/// Handles in-order segments, out-of-order segments (maintained as disjoint
/// sorted slices with exact byte accounting), retransmissions and partial
/// overlaps under the configured ``TCPOverlapPolicy``, 2³² sequence wraparound
/// via ``TCPSeq``, and bounded out-of-order buffering (abandoning the earliest
/// gap and reporting it when exceeded).
struct TCPStream: Sendable {
    /// Sequence number of the next in-order byte we expect to deliver.
    /// nil until the baseline is established.
    private(set) var nextSeq: UInt32?
    /// Out-of-order segments, strictly disjoint and sorted by sequence number.
    private var buffered: [(seq: UInt32, data: Data)] = []
    private var bufferedBytes = 0
    /// Sequence position just past the last data byte, once a FIN is seen.
    /// The direction finishes when `nextSeq` reaches it.
    private var finSeq: UInt32?
    private(set) var finished = false
    /// Whether any data arrived, delivered or not.
    private var carriedData = false
    /// Ranges a snapshot length cut out of segments received out of order,
    /// as start → end. Nothing will ever fill them.
    private var truncated: [UInt32: UInt32] = [:]
    private static let maxTruncatedRanges = 4096

    /// Processes one segment, passing each output it produced to `emit`.
    mutating func process(
        seq: UInt32,
        syn: Bool,
        fin: Bool,
        payload: Data,
        truncatedBytes: Int = 0,
        maxBuffer: Int,
        overlapPolicy: TCPOverlapPolicy = .firstWins,
        emit: (StreamOutput) -> Void
    ) {
        guard !finished else { return }

        var dataSeq = syn ? seq &+ 1 : seq
        // A server can answer a repeated SYN with a new sequence number (SYN
        // cookies); the last one before any data is the one in use.
        if nextSeq == nil || (syn && !carriedData) { nextSeq = dataSeq }

        var data = payload
        let wireEnd = dataSeq &+ UInt32(truncatingIfNeeded: data.count + truncatedBytes)
        if data.count + truncatedBytes > 0 { carriedData = true }
        // A FIN before data already delivered is outside the window, so the
        // peer ignores it too. Believing it would hide everything after it.
        if fin, let next = nextSeq, TCPSeq.ge(wireEnd, next) {
            let candidate = wireEnd
            if let existing = finSeq {
                if TCPSeq.lt(candidate, existing) { finSeq = candidate }
            } else {
                finSeq = candidate
            }
        }

        // Trim bytes we've already delivered (retransmission / overlap).
        if !data.isEmpty, let expected = nextSeq, TCPSeq.lt(dataSeq, expected) {
            let overlap = TCPSeq.distance(from: dataSeq, to: expected)
            if overlap >= data.count {
                data = Data()
            } else {
                data = Data(data.dropFirst(overlap))
                dataSeq = expected
            }
        }

        if !data.isEmpty, let expected = nextSeq {
            let end = dataSeq &+ UInt32(data.count)
            if dataSeq == expected {
                // A hole filler may also cover bytes that arrived earlier.
                // Resolve those conflicts before emitting the contiguous run.
                if overlapPolicy == .firstWins, let first = buffered.first, TCPSeq.lt(first.seq, end) {
                    insertUncovered(from: dataSeq, to: end, data: data)
                    release(toFit: .max, emit: emit)
                } else {
                    if overlapPolicy == .lastWins, !buffered.isEmpty {
                        replaceBuffered(from: dataSeq, to: end, with: nil)
                    }
                    emit(.data(data))
                    nextSeq = end
                }
                skipTruncated(upTo: wireEnd, emit: emit)
                release(toFit: .max, emit: emit)
            } else {
                if truncatedBytes > 0 { noteTruncated(from: end, to: wireEnd) }
                switch overlapPolicy {
                case .firstWins:
                    insertUncovered(from: dataSeq, to: end, data: data)
                case .lastWins:
                    replaceBuffered(from: dataSeq, to: end, with: data)
                }
                release(toFit: maxBuffer, emit: emit)
            }
        }

        if truncatedBytes > 0 || !truncated.isEmpty {
            if data.isEmpty, truncatedBytes > 0, let expected = nextSeq {
                let start = dataSeq &+ UInt32(truncatingIfNeeded: payload.count)
                if TCPSeq.le(start, expected) {
                    skipTruncated(upTo: wireEnd, emit: emit)
                    release(toFit: .max, emit: emit)
                } else {
                    noteTruncated(from: start, to: wireEnd)
                }
            }
            while let next = nextSeq, let end = truncated.removeValue(forKey: next) {
                skipTruncated(upTo: end, emit: emit)
                release(toFit: .max, emit: emit)
            }
        }

        if let finSeq, let next = nextSeq, TCPSeq.ge(next, finSeq) {
            finished = true
            emit(.finished)
        }
    }

    private mutating func noteTruncated(from start: UInt32, to end: UInt32) {
        if truncated.count >= Self.maxTruncatedRanges, let next = nextSeq {
            truncated = truncated.filter { TCPSeq.ge($0.key, next) }
        }
        guard truncated.count < Self.maxTruncatedRanges else { return }
        truncated[start] = end
    }

    /// Reports bytes a snapshot length removed as missing, and moves past
    /// them. Stops short of buffered bytes, which a retransmission may have
    /// captured.
    private mutating func skipTruncated(upTo end: UInt32, emit: (StreamOutput) -> Void) {
        guard let next = nextSeq else { return }
        var limit = end
        if let first = buffered.first, TCPSeq.lt(first.seq, limit) { limit = first.seq }
        guard TCPSeq.gt(limit, next) else { return }
        emit(.gap(TCPSeq.distance(from: next, to: limit)))
        nextSeq = limit
    }

    /// Whether something waits for bytes before it.
    var isWaiting: Bool { !buffered.isEmpty }

    /// The receiver has everything before `number`. What is missing of it was
    /// not captured and will not be sent again, so nothing waits for it.
    mutating func noteAcknowledged(_ number: UInt32, emit: (StreamOutput) -> Void) {
        guard !finished, let first = buffered.first, TCPSeq.ge(number, first.seq) else { return }
        release(toFit: .max, acknowledged: number, emit: emit)
        if let finSeq, let next = nextSeq, TCPSeq.ge(next, finSeq) {
            finished = true
            emit(.finished)
        }
    }

    /// Delivers everything still buffered, reporting each gap, including one
    /// just before the FIN — for when the connection ends and the missing
    /// bytes can no longer arrive.
    mutating func drain(emit: (StreamOutput) -> Void) {
        release(toFit: -1, emit: emit)
        reportLostEnd(emit: emit)
    }

    private mutating func reportLostEnd(emit: (StreamOutput) -> Void) {
        // A FIN past the last byte delivered proves that the end was lost,
        // even though no later data shows a hole.
        if let finSeq, let next = nextSeq, TCPSeq.lt(next, finSeq) {
            emit(.gap(TCPSeq.distance(from: next, to: finSeq)))
            nextSeq = finSeq
        }
    }

    /// Delivers buffered segments that are contiguous with `nextSeq`, trimming
    /// any overlap against the advancing frontier. At a gap it stops once at
    /// most `limit` bytes remain buffered; above that, or if the receiver has
    /// acknowledged the missing bytes, it reports the gap and continues past it.
    private mutating func release(
        toFit limit: Int, acknowledged: UInt32? = nil, emit: (StreamOutput) -> Void
    ) {
        guard !buffered.isEmpty, var expected = nextSeq else { return }
        var delivered = 0
        while delivered < buffered.count {
            let segment = buffered[delivered]
            if TCPSeq.gt(segment.seq, expected) {
                guard bufferedBytes > limit || acknowledged.map({ TCPSeq.le(segment.seq, $0) }) == true else { break }
                emit(.gap(TCPSeq.distance(from: expected, to: segment.seq)))
                expected = segment.seq
            }
            let end = segment.seq &+ UInt32(segment.data.count)
            if TCPSeq.gt(end, expected) {
                let overlap = TCPSeq.distance(from: segment.seq, to: expected)
                emit(.data(overlap == 0 ? segment.data : Data(segment.data.dropFirst(overlap))))
                expected = end
            }
            bufferedBytes -= segment.data.count
            delivered += 1
        }
        nextSeq = expected
        buffered.removeFirst(delivered)
    }

    /// The buffered segments sharing at least one byte with `[start, end)`.
    /// When there are none, the range is empty and marks where a segment
    /// covering those bytes belongs.
    private func overlapping(from start: UInt32, to end: UInt32) -> Range<Int> {
        // Segments are disjoint and sorted, so their ends are sorted too.
        // Most arrivals extend the buffer, so check the last one first.
        if let last = buffered.last, TCPSeq.le(last.seq &+ UInt32(last.data.count), start) {
            return buffered.count..<buffered.count
        }
        var low = 0
        var high = buffered.count
        while low < high {
            let mid = (low + high) / 2
            if TCPSeq.le(buffered[mid].seq &+ UInt32(buffered[mid].data.count), start) {
                low = mid + 1
            } else {
                high = mid
            }
        }
        var upper = low
        while upper < buffered.count, TCPSeq.lt(buffered[upper].seq, end) { upper += 1 }
        return low..<upper
    }

    /// Keeps all already-buffered bytes untouched, inserting only the
    /// uncovered sub-ranges of `[start, end)`.
    private mutating func insertUncovered(from start: UInt32, to end: UInt32, data: Data) {
        let range = overlapping(from: start, to: end)
        guard !range.isEmpty else {
            buffered.insert((seq: start, data: data), at: range.lowerBound)
            bufferedBytes += data.count
            return
        }

        var merged: [(seq: UInt32, data: Data)] = []
        merged.reserveCapacity(range.count * 2 + 1)
        var cursor = start
        func uncovered(upTo limit: UInt32) -> (seq: UInt32, data: Data)? {
            guard TCPSeq.lt(cursor, limit) else { return nil }
            let offset = TCPSeq.distance(from: start, to: cursor)
            let length = TCPSeq.distance(from: cursor, to: limit)
            return (seq: cursor, data: Data(data.dropFirst(offset).prefix(length)))
        }
        for existing in buffered[range] {
            if let piece = uncovered(upTo: existing.seq) {
                merged.append(piece)
                bufferedBytes += piece.data.count
            }
            merged.append(existing)
            cursor = existing.seq &+ UInt32(existing.data.count)
        }
        if let piece = uncovered(upTo: end) {
            merged.append(piece)
            bufferedBytes += piece.data.count
        }
        if merged.count != range.count { buffered.replaceSubrange(range, with: merged) }
    }

    /// Removes any buffered bytes covered by `[start, end)`, putting `data`
    /// (when given) in their place.
    private mutating func replaceBuffered(from start: UInt32, to end: UInt32, with data: Data?) {
        let range = overlapping(from: start, to: end)
        var replacement: [(seq: UInt32, data: Data)] = []
        for existing in buffered[range] { bufferedBytes -= existing.data.count }
        if let first = buffered[range].first, TCPSeq.lt(first.seq, start) {
            let length = TCPSeq.distance(from: first.seq, to: start)
            replacement.append((seq: first.seq, data: Data(first.data.prefix(length))))
        }
        if let data { replacement.append((seq: start, data: data)) }
        if let last = buffered[range].last {
            let lastEnd = last.seq &+ UInt32(last.data.count)
            if TCPSeq.gt(lastEnd, end) {
                let skip = TCPSeq.distance(from: last.seq, to: end)
                replacement.append((seq: end, data: Data(last.data.dropFirst(skip))))
            }
        }
        for segment in replacement { bufferedBytes += segment.data.count }
        buffered.replaceSubrange(range, with: replacement)
    }
}
