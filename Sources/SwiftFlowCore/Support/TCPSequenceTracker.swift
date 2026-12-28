/// The sequence-number facts of one TCP connection that decide where one
/// connection ends and the next one on the same 4-tuple begins.
///
/// ``FlowTable`` and ``TCPReassembler`` each keep one per connection and feed
/// it the same packets, so a flow record and its reassembled stream always
/// split on the same packet.
struct TCPSequenceTracker: Sendable {
    private struct Half: Sendable {
        /// First data byte according to a SYN seen in this direction.
        var synStart: UInt32?
        /// First sequence number seen, SYN or not.
        var origin: UInt32?
        /// Just past the highest data byte seen.
        var end: UInt32?
    }

    /// How far before a mid-stream origin a SYN may start and still belong to
    /// the same connection, having been captured late.
    private static let lateSYNWindow: UInt32 = 1 << 20
    /// How far behind the final sequence a segment may end and still count as
    /// a repeat of delivered data.
    private static let stragglerWindow: UInt32 = 1 << 24

    /// Indexed by whether the segment's source is the flow key's `a` side.
    private var fromA = Half()
    private var fromB = Half()

    /// Whether this segment is the SYN of a *new* connection reusing the
    /// tracked connection's 4-tuple.
    func startsNewConnection(
        fromA isFromA: Bool, sequence: UInt32, syn: Bool, ack: Bool, rst: Bool
    ) -> Bool {
        guard syn, !rst else { return false }
        let half = isFromA ? fromA : fromB
        guard let origin = half.origin else { return false }
        let start = sequence &+ 1
        if let known = half.synStart {
            guard start != known else { return false }  // retransmitted SYN
            // A server may answer a repeated SYN with a fresh sequence number
            // (SYN cookies), so a SYN-ACK only counts once data has flowed.
            return !ack || half.end != known
        }
        return !ack && origin &- start > Self.lateSYNWindow
    }

    /// Whether a segment arriving just after this connection closed belongs
    /// to it (a late ACK, FIN, RST, or retransmission) rather than to a new
    /// connection. Data past the final sequence is new: the close may have
    /// been a forged RST.
    func isStraggler(
        fromA isFromA: Bool, sequence: UInt32, payloadCount: Int,
        syn: Bool, ack: Bool, rst: Bool
    ) -> Bool {
        if rst { return true }
        let half = isFromA ? fromA : fromB
        if syn {
            guard let known = half.synStart else { return ack }
            return sequence &+ 1 == known
        }
        guard payloadCount > 0 else { return true }
        guard let end = half.end else { return false }
        return end &- (sequence &+ UInt32(truncatingIfNeeded: payloadCount)) <= Self.stragglerWindow
    }

    /// Whether a FIN lies before data its side already sent, which the peer
    /// ignores as out of window.
    func isStaleFIN(fromA isFromA: Bool, sequence: UInt32, payloadCount: Int, syn: Bool) -> Bool {
        guard let known = (isFromA ? fromA : fromB).end else { return false }
        let end = (syn ? sequence &+ 1 : sequence) &+ UInt32(truncatingIfNeeded: payloadCount)
        return TCPSeq.lt(end, known)
    }

    /// Records a segment of the tracked connection.
    mutating func note(fromA isFromA: Bool, sequence: UInt32, payloadCount: Int, syn: Bool) {
        if isFromA {
            Self.note(&fromA, sequence, payloadCount, syn)
        } else {
            Self.note(&fromB, sequence, payloadCount, syn)
        }
    }

    private static func note(_ half: inout Half, _ sequence: UInt32, _ count: Int, _ syn: Bool) {
        let start = syn ? sequence &+ 1 : sequence
        let end = start &+ UInt32(truncatingIfNeeded: count)
        if syn, let known = half.synStart, start != known, half.end == known {
            // A repeated SYN was answered with a new sequence number before
            // any data flowed; that one is in use now.
            half = Half(synStart: start, origin: start, end: end)
            return
        }
        if syn, half.synStart == nil { half.synStart = start }
        if half.origin == nil { half.origin = start }
        // An empty segment sends nothing, whatever sequence number it claims.
        if let known = half.end, count == 0 || !TCPSeq.gt(end, known) { return }
        half.end = end
    }
}
