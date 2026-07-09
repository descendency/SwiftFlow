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
    /// The wall-clock time of the most recent packet.
    public private(set) var latest: Date?

    public init() {}

    /// Observes a packet timestamp, anchoring the origin on the first call,
    /// and returns both clocks for it.
    public mutating func note(_ timestamp: Date) -> CaptureTime {
        let anchor = origin ?? timestamp
        origin = anchor
        if let latest = latest, timestamp > latest {
            self.latest = timestamp
        } else if latest == nil {
            latest = timestamp
        }
        return CaptureTime(
            wallClock: timestamp,
            offset: .seconds(timestamp.timeIntervalSince(anchor)))
    }

    /// The capture time of the most recent packet — the natural stamp for
    /// end-of-capture flushes. Falls back to the current wall clock when no
    /// packet was ever observed.
    public var end: CaptureTime {
        guard let origin, let latest else {
            let now = Date()
            return CaptureTime(wallClock: now, offset: .zero)
        }
        return CaptureTime(
            wallClock: latest,
            offset: .seconds(latest.timeIntervalSince(origin)))
    }

    /// Seconds spanned by the capture so far.
    public var duration: Duration {
        guard let origin, let latest else { return .zero }
        return .seconds(latest.timeIntervalSince(origin))
    }
}
