import Foundation

/// One tapped connection's reassembled-stream digest: a bounded byte
/// preview, full byte/gap accounting per direction, and how the connection
/// ended. The record behind "show me the first N bytes of each stream"
/// tooling.
public struct TCPConnectionStream: Sendable, Equatable {
    /// One direction's tapped state.
    public struct DirectionState: Sendable, Equatable {
        /// The first bytes of the ordered stream, capped at the tap's
        /// `previewBytes` (empty when previews are disabled).
        public internal(set) var preview = Data()
        /// Every reassembled byte seen, preview cap or not.
        public internal(set) var byteCount = 0
        /// Gaps the reassembler gave up on (capture loss).
        public internal(set) var gapCount = 0
        /// Total bytes those gaps swallowed.
        public internal(set) var gapBytes = 0

        /// The preview as printable ASCII, non-printable bytes rendered as
        /// `.` — the conventional "eyeball the stream" form
        /// (`GET / HTTP/1.1..` and the like).
        public var previewText: String {
            String(
                String.UnicodeScalarView(
                    preview.map { byte in
                        (0x20...0x7E).contains(byte) ? UnicodeScalar(byte) : "."
                    }))
        }
    }

    public let id: TCPConnectionID
    public internal(set) var clientToServer = DirectionState()
    public internal(set) var serverToClient = DirectionState()
    /// How the connection ended; `nil` while it is still open.
    public internal(set) var closeReason: StreamCloseReason?

    public init(id: TCPConnectionID) {
        self.id = id
    }

    /// The tapped state for one direction.
    public subscript(direction: StreamDirection) -> DirectionState {
        switch direction {
        case .clientToServer: clientToServer
        case .serverToClient: serverToClient
        }
    }
}

/// Taps the reassembler's event stream into per-connection
/// ``TCPConnectionStream`` digests — the raw-bytes counterpart of the
/// analyzer registry, for consumers that want the reassembled streams
/// themselves (byte previews, stream dumps) rather than parsed
/// transactions.
///
/// Feed it every ``TCPStreamEvent``; a connection's digest is returned from
/// ``observe(_:)`` when that connection closes. The tap's lifecycle mirrors
/// the reassembler's exactly (`opened` → `closed`), so its active set is
/// bounded by the reassembler's own idle expiry and connection teardown,
/// and each direction retains at most `previewBytes` of stream data — the
/// accounting fields keep counting past the cap.
///
/// ```swift
/// var tap = TCPStreamTap(previewBytes: 64)
/// for event in reassembler.observe(segment, at: timestamp) {
///     if let stream = tap.observe(event) {
///         print(stream.id, stream.clientToServer.previewText)
///     }
/// }
/// ```
public struct TCPStreamTap: Sendable {
    /// Bytes of ordered stream retained per direction; 0 disables previews
    /// (accounting still runs).
    public let previewBytes: Int

    private struct Entry: Sendable {
        let sequence: UInt64
        var stream: TCPConnectionStream
    }

    private var active: [TCPConnectionID: Entry] = [:]
    private var nextSequence: UInt64 = 0

    public init(previewBytes: Int = 64) {
        self.previewBytes = max(0, previewBytes)
    }

    /// Connections currently open under the tap.
    public var activeStreamCount: Int { active.count }

    /// The open connections' digests, in the order they opened.
    public var activeStreams: [TCPConnectionStream] {
        active.values.sorted { $0.sequence < $1.sequence }.map(\.stream)
    }

    /// The digest of one open connection, or `nil` once it closed (its
    /// final state was returned from ``observe(_:)``).
    public func stream(for id: TCPConnectionID) -> TCPConnectionStream? {
        active[id]?.stream
    }

    /// Feeds one reassembler event. Returns the connection's finished
    /// digest when this event closed it; `nil` otherwise.
    @discardableResult
    public mutating func observe(_ event: TCPStreamEvent) -> TCPConnectionStream? {
        switch event {
        case .opened(let id):
            ensure(id)
            return nil

        case .data(let id, let direction, let data):
            ensure(id)
            let cap = previewBytes
            update(id, direction) { state in
                state.byteCount += data.count
                if cap > 0, state.preview.count < cap {
                    state.preview.append(data.prefix(cap - state.preview.count))
                }
            }
            return nil

        case .gap(let id, let direction, let length):
            ensure(id)
            update(id, direction) { state in
                state.gapCount += 1
                state.gapBytes += length
            }
            return nil

        case .closed(let id, let reason):
            guard var entry = active.removeValue(forKey: id) else { return nil }
            entry.stream.closeReason = reason
            return entry.stream
        }
    }

    /// Removes and returns every still-open digest (end of capture, when
    /// the reassembler itself wasn't flushed), in open order, with no close
    /// reason. Flushing the *reassembler* instead delivers the same streams
    /// through ``observe(_:)`` as `.captureEnded` closures.
    public mutating func flush() -> [TCPConnectionStream] {
        let remaining = activeStreams
        active.removeAll()
        return remaining
    }

    /// Creates the digest for a connection on first sight (normally its
    /// `opened` event, but a mid-stream tap attach is tolerated).
    private mutating func ensure(_ id: TCPConnectionID) {
        if active[id] == nil {
            active[id] = Entry(sequence: nextSequence, stream: TCPConnectionStream(id: id))
            nextSequence &+= 1
        }
    }

    private mutating func update(
        _ id: TCPConnectionID,
        _ direction: StreamDirection,
        _ mutate: (inout TCPConnectionStream.DirectionState) -> Void
    ) {
        guard var entry = active[id] else { return }
        switch direction {
        case .clientToServer: mutate(&entry.stream.clientToServer)
        case .serverToClient: mutate(&entry.stream.serverToClient)
        }
        active[id] = entry
    }
}
