import Foundation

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
/// Handles the cases that matter in practice: in-order segments, out-of-order
/// segments (buffered until the gap fills), pure retransmissions and partial
/// overlaps (trimmed to only new bytes, so earlier data wins — the
/// conservative choice against overlap evasion), and a bounded out-of-order
/// buffer (when exceeded, the earliest gap is abandoned and reported so the
/// consumer knows bytes were lost).
///
/// Baseline: a SYN sets the initial sequence number (data starts at SYN+1).
/// For a capture that missed the handshake, the first segment seen
/// establishes the baseline instead. All comparisons run in sequence space
/// (``TCPSeq``), so streams crossing the 2³² wraparound reassemble correctly.
struct TCPStream {
    /// Sequence number of the next in-order byte we expect to deliver.
    /// nil until the baseline is established.
    private(set) var nextSeq: UInt32?
    /// Out-of-order segments, kept sorted by sequence number. Overlaps
    /// between buffered segments are trimmed on delivery, not on insert, so
    /// `bufferedBytes` may slightly over-count duplicates — that only nudges
    /// the cap heuristic, never correctness.
    private var buffered: [(seq: UInt32, data: Data)] = []
    private var bufferedBytes = 0
    /// Sequence position just past the last data byte, once a FIN is seen.
    /// The direction finishes when `nextSeq` reaches it.
    private var finSeq: UInt32?
    private(set) var finished = false

    /// Processes one segment, returning any outputs it produced.
    mutating func process(
        seq: UInt32,
        syn: Bool,
        fin: Bool,
        payload: Data,
        maxBuffer: Int
    ) -> [StreamOutput] {
        guard !finished else { return [] }
        var out: [StreamOutput] = []

        if nextSeq == nil {
            nextSeq = syn ? seq &+ 1 : seq
        }

        var dataSeq = syn ? seq &+ 1 : seq
        var data = payload

        if fin {
            let candidate = dataSeq &+ UInt32(data.count)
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
            if dataSeq == expected {
                out.append(.data(data))
                nextSeq = expected &+ UInt32(data.count)
                out.append(contentsOf: drain())
            } else if TCPSeq.gt(dataSeq, expected) {
                insert(seq: dataSeq, data: data)
                out.append(contentsOf: enforceCap(maxBuffer))
            }
        }

        if let finSeq, let next = nextSeq, TCPSeq.ge(next, finSeq) {
            finished = true
            out.append(.finished)
        }
        return out
    }

    /// Delivers buffered segments that have become contiguous with `nextSeq`,
    /// trimming any overlap against the advancing frontier.
    private mutating func drain() -> [StreamOutput] {
        var out: [StreamOutput] = []
        while let first = buffered.first, let expected = nextSeq {
            guard TCPSeq.le(first.seq, expected) else { break }  // gap remains
            let end = first.seq &+ UInt32(first.data.count)
            if TCPSeq.gt(end, expected) {
                let overlap = TCPSeq.distance(from: first.seq, to: expected)
                out.append(.data(Data(first.data.dropFirst(overlap))))
                nextSeq = end
            }
            bufferedBytes -= first.data.count
            buffered.removeFirst()
        }
        return out
    }

    /// Abandons the earliest gap(s) until the buffer is under the cap,
    /// reporting each abandoned gap's size.
    private mutating func enforceCap(_ maxBuffer: Int) -> [StreamOutput] {
        var out: [StreamOutput] = []
        while bufferedBytes > maxBuffer,
            let first = buffered.first,
            let expected = nextSeq
        {
            let gap = TCPSeq.distance(from: expected, to: first.seq)
            if gap > 0 {
                out.append(.gap(gap))
            }
            nextSeq = first.seq
            out.append(contentsOf: drain())
        }
        return out
    }

    private mutating func insert(seq: UInt32, data: Data) {
        let newEnd = seq &+ UInt32(data.count)
        var index = buffered.count
        for i in buffered.indices {
            let existing = buffered[i]
            let existingEnd = existing.seq &+ UInt32(existing.data.count)
            // Ignore retransmitted out-of-order segments already covered by
            // a buffered segment so duplicates don't inflate `bufferedBytes`.
            if TCPSeq.le(existing.seq, seq) && TCPSeq.ge(existingEnd, newEnd) {
                return
            }
            if index == buffered.count && TCPSeq.lt(seq, existing.seq) {
                index = i
                break
            }
        }
        buffered.insert((seq: seq, data: data), at: index)
        bufferedBytes += data.count
    }
}
