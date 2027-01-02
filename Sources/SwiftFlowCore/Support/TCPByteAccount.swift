/// The bytes of one TCP direction according to its sequence numbers.
///
/// A repeated byte counts once. A byte that was sent but never captured still
/// counts, and is also reported as missing.
struct TCPByteAccount: Sendable {
    /// Sequence number of the first data byte.
    private var start: UInt32?
    /// Just past the highest data byte seen.
    private var end: UInt32 = 0
    private var size = 0
    /// Ranges below `end` that have not been seen, in order.
    private var holes: [(start: UInt32, end: UInt32)] = []
    /// Bytes of holes that are no longer kept.
    private var abandoned = 0
    /// Where the FIN places the end of the data.
    private var finish: UInt32?
    /// Highest number that the peer acknowledged.
    private var acknowledged: UInt32?

    /// A jump beyond any window is not a gap but a forged or damaged number.
    private static let furthest = 1 << 30
    private static let maxHoles = 1024

    /// Records a segment of this direction, except a RST.
    mutating func note(sequence: UInt32, payloadCount: Int, syn: Bool, fin: Bool) {
        let first = syn ? sequence &+ 1 : sequence
        if start == nil || (syn && size == 0) {
            start = first
            end = first
        }
        if payloadCount > 0 {
            let last = first &+ UInt32(truncatingIfNeeded: payloadCount)
            let known = end
            if TCPSeq.gt(last, end) {
                let advance = TCPSeq.distance(from: end, to: last)
                guard advance - payloadCount < Self.furthest else { return }
                if TCPSeq.gt(first, end) { add((end, first)) }
                size += advance
                end = last
            }
            if !holes.isEmpty, TCPSeq.lt(first, known) {
                fill(from: first, to: TCPSeq.lt(last, known) ? last : known)
            }
        }
        if fin { finish = first &+ UInt32(truncatingIfNeeded: payloadCount) }
    }

    /// Records an acknowledgment from the other side.
    mutating func noteAcknowledgment(_ number: UInt32) {
        guard let known = acknowledged else {
            acknowledged = number
            return
        }
        if TCPSeq.gt(number, known), TCPSeq.distance(from: known, to: number) < Self.furthest {
            acknowledged = number
        }
    }

    private mutating func add(_ hole: (start: UInt32, end: UInt32)) {
        if holes.count == Self.maxHoles {
            abandoned += TCPSeq.distance(from: holes[0].start, to: holes[0].end)
            holes.removeFirst()
        }
        holes.append(hole)
    }

    private mutating func fill(from first: UInt32, to last: UInt32) {
        guard let index = holes.firstIndex(where: { TCPSeq.gt($0.end, first) }) else { return }
        var place = index
        while place < holes.count, TCPSeq.lt(holes[place].start, last) {
            let hole = holes[place]
            var rest: [(start: UInt32, end: UInt32)] = []
            if TCPSeq.lt(hole.start, first) { rest.append((hole.start, first)) }
            if TCPSeq.gt(hole.end, last) { rest.append((last, hole.end)) }
            holes.replaceSubrange(place...place, with: rest)
            place += rest.count
        }
    }

    /// Whether the other side acknowledged the FIN, or never acknowledges
    /// anything that this can see.
    var isFinishSettled: Bool {
        guard let finish, let acknowledged else { return true }
        return TCPSeq.gt(acknowledged, finish)
    }

    /// Whether any segment with a sequence number arrived.
    var isUsed: Bool { start != nil }

    /// The bytes sent, and how many of them were never captured.
    var totals: (sent: Int, missing: Int) {
        guard start != nil else { return (0, 0) }
        var tail = 0
        // The FIN gives the exact end. Without it, an acknowledgment proves
        // that bytes arrived after the last captured ones.
        if let last = finish ?? acknowledged, TCPSeq.gt(last, end) {
            let distance = TCPSeq.distance(from: end, to: last)
            if distance < Self.furthest { tail = distance }
        }
        let missing = holes.reduce(abandoned + tail) {
            $0 + TCPSeq.distance(from: $1.start, to: $1.end)
        }
        return (size + tail, missing)
    }
}
