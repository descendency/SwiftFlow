import Foundation

/// One instant on a capture's two clocks: the packet's wall-clock time (for
/// log timestamps) and its monotonic offset from the start of the capture
/// (for latency math and replay determinism).
///
/// SwiftBeat threaded `origin`/`offset` bookkeeping by hand through its
/// engine and found it fiddly and easy to get subtly wrong — so SwiftFlow
/// makes the pair one explicit value that consumers never re-derive (design
/// principle: two clocks, made explicit).
public struct CaptureTime: Sendable, Equatable, Codable {
    /// The packet's wall-clock capture time.
    public let wallClock: Date
    /// Monotonic offset from the first packet of the capture.
    public let offset: Duration

    public init(wallClock: Date, offset: Duration) {
        self.wallClock = wallClock
        self.offset = offset
    }
}

/// Derives ``CaptureTime`` values from packet timestamps: the first packet
/// observed anchors the capture origin, and every later timestamp yields
/// both clocks at once.
///
/// A pure value type driven by the timestamps fed to it — replaying a pcap
/// recorded last year produces the same offsets it produced live.
public struct CaptureClock: Sendable {
    /// The wall-clock time of the first packet, once one has been observed.
    public private(set) var origin: Date?
    /// The latest wall-clock time seen. One packet stamped far in the future
    /// does not pin it: it moves back once a run of packets is far behind.
    public private(set) var latest: Date?
    /// Exact integer nanosecond timestamp of the first packet (when driven via
    /// ``note(nanoseconds:)``).
    public private(set) var originNanoseconds: Int64?
    /// Exact integer nanosecond timestamp of the most recent packet.
    public private(set) var latestNanoseconds: Int64?
    private var timesBehind = 0

    public init() {}

    /// Observes a packet timestamp, anchoring the origin on the first call,
    /// and returns both clocks for it.
    public mutating func note(_ timestamp: Date) -> CaptureTime {
        let anchor = origin ?? timestamp
        origin = anchor
        if advances(behindBy: latest.map { $0.timeIntervalSince(timestamp) }) {
            latest = timestamp
        }
        return CaptureTime(
            wallClock: timestamp,
            offset: .seconds(timestamp.timeIntervalSince(anchor)))
    }

    /// Observes an exact nanosecond Unix-epoch timestamp (matching
    /// SwiftPacket 0.4's `CaptureInfo.timestampNanoseconds`), avoiding
    /// `Date`/`Double` ~120 ns rounding loss in offset and duration math.
    public mutating func note(nanoseconds: Int64) -> CaptureTime {
        let wall = Self.date(fromNanoseconds: nanoseconds)
        let anchor = originNanoseconds ?? nanoseconds
        originNanoseconds = anchor
        if origin == nil { origin = wall }
        if advances(
            behindBy: latestNanoseconds.map { Double($0 &- nanoseconds) / 1e9 })
        {
            latestNanoseconds = nanoseconds
            latest = wall
        }
        return CaptureTime(
            wallClock: wall,
            offset: .nanoseconds(nanoseconds &- anchor))
    }

    /// Whether a timestamp this many seconds behind the latest one replaces it.
    private mutating func advances(behindBy seconds: Double?) -> Bool {
        guard let seconds, seconds > 60 else {
            timesBehind = 0
            return (seconds ?? -1) < 0
        }
        timesBehind += 1
        guard timesBehind >= SweepClock.rewindThreshold else { return false }
        timesBehind = 0
        return true
    }

    /// The capture time of the most recent packet — the natural stamp for
    /// end-of-capture flushes. Falls back to the current wall clock when no
    /// packet was ever observed.
    public var end: CaptureTime {
        if let originNanoseconds, let latestNanoseconds, let latest {
            return CaptureTime(
                wallClock: latest,
                offset: .nanoseconds(latestNanoseconds &- originNanoseconds))
        }
        guard let origin, let latest else {
            let now = Date()
            return CaptureTime(wallClock: now, offset: .zero)
        }
        return CaptureTime(
            wallClock: latest,
            offset: .seconds(latest.timeIntervalSince(origin)))
    }

    /// Time spanned by the capture so far.
    public var duration: Duration {
        if let originNanoseconds, let latestNanoseconds {
            return .nanoseconds(latestNanoseconds &- originNanoseconds)
        }
        guard let origin, let latest else { return .zero }
        return .seconds(latest.timeIntervalSince(origin))
    }

    private static func date(fromNanoseconds nanoseconds: Int64) -> Date {
        let nsPerSec: Int64 = 1_000_000_000
        let refOffset: Int64 = 978_307_200
        var seconds = nanoseconds / nsPerSec
        var nanos = nanoseconds % nsPerSec
        if nanos < 0 {
            seconds -= 1
            nanos += nsPerSec
        }
        let interval = Double(seconds - refOffset) + Double(nanos) / 1e9
        return Date(timeIntervalSinceReferenceDate: interval)
    }
}
