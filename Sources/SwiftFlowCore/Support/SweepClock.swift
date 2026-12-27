/// Decides when a stateful table's periodic idle sweep is due, from packet
/// timestamps (as seconds on whatever axis the table uses).
///
/// Packet timestamps are not trustworthy: one packet stamped far in the
/// future would leave "time since the last sweep" negative for the rest of
/// the capture and silently disable expiry. The clock therefore moves back
/// after a run of consecutive timestamps far behind it, the same rule
/// SwiftPacket's reassembler applies. A few late packets never move it.
struct SweepClock: Sendable {
    enum Tick {
        case notDue
        case due
        /// The clock moved back to the current time. Entries stamped later
        /// than it must be clamped to it before sweeping, or they would never
        /// look idle.
        case rewound
    }

    /// How many far-behind timestamps in a row move the clock back.
    static let rewindThreshold = 16

    /// The clock's current time; `nil` until the first tick.
    private(set) var latest: Double?
    private var lastSweep = 0.0
    private var timesBehind = 0

    /// Notes the current time; `interval` is the sweep cadence and `timeout`
    /// the idle timeout, both in seconds.
    mutating func tick(at now: Double, interval: Double, timeout: Double) -> Tick {
        guard let latest else {
            self.latest = now
            lastSweep = now
            return .due
        }
        if now >= latest {
            self.latest = now
            timesBehind = 0
            guard now - lastSweep >= interval else { return .notDue }
            lastSweep = now
            return .due
        }
        guard latest - now > timeout else {
            timesBehind = 0
            return .notDue
        }
        timesBehind += 1
        guard timesBehind >= Self.rewindThreshold else { return .notDue }
        self.latest = now
        lastSweep = now
        timesBehind = 0
        return .rewound
    }

    /// Records a sweep driven from outside (an explicit `expireIdle` call).
    mutating func noteSweep(at now: Double) {
        latest = max(latest ?? now, now)
        lastSweep = now
        timesBehind = 0
    }
}
