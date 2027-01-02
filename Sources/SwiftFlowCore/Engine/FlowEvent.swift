import Foundation

/// One decoded packet's header facts — the per-packet view published on the
/// event bus for consumers that inspect every packet (detection prefilters,
/// packet loggers). Neutral: no capture-stack types.
public struct PacketSummary: Sendable {
    /// The packet's capture time on both clocks.
    public let time: CaptureTime
    public let source: FlowEndpoint
    public let destination: FlowEndpoint
    public let transport: TransportProtocol
    /// IPv4 TTL or IPv6 hop limit.
    public let ttl: UInt8?
    /// TCP flag bits; nil for other transports.
    public let tcpFlags: TCPFlagSet?
    /// ICMP message type/code; nil for other transports.
    public let icmpType: UInt8?
    public let icmpCode: UInt8?
    /// On-wire frame length.
    public let byteCount: Int
    /// The L4 payload (TCP/UDP segment data or ICMP message body).
    public let payload: Data
    /// Whether the side that opened the flow sent the packet. `nil` outside a
    /// ``FlowEngine``.
    public var isFromInitiator: Bool?

    public init(
        time: CaptureTime,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        transport: TransportProtocol,
        ttl: UInt8?,
        tcpFlags: TCPFlagSet?,
        icmpType: UInt8?,
        icmpCode: UInt8?,
        byteCount: Int,
        payload: Data
    ) {
        self.time = time
        self.source = source
        self.destination = destination
        self.transport = transport
        self.ttl = ttl
        self.tcpFlags = tcpFlags
        self.icmpType = icmpType
        self.icmpCode = icmpCode
        self.byteCount = byteCount
        self.payload = payload
    }
}

/// A carved file published as its own event: the file plus the flow UID and
/// capture time file-centric sinks (files.log, EVE fileinfo) need to link it
/// back to its connection. The same ``FileObject`` also rides on its
/// transaction.
public struct FileEvent: Sendable, Equatable, Codable {
    public let file: FileObject
    /// The owning flow's UID.
    public let uid: String?
    /// The owning flow's Community ID v1 hash (matching the flow table's
    /// seed), when stamped by `FlowEngine`.
    public let communityID: String?
    /// When the carrying transaction completed.
    public let time: CaptureTime
    /// The transaction's 5-tuple, for sinks that render endpoints.
    public let client: FlowEndpoint
    public let server: FlowEndpoint
    public let transport: TransportProtocol

    public init(
        file: FileObject,
        uid: String?,
        communityID: String? = nil,
        time: CaptureTime,
        client: FlowEndpoint,
        server: FlowEndpoint,
        transport: TransportProtocol
    ) {
        self.file = file
        self.uid = uid
        self.communityID = communityID
        self.time = time
        self.client = client
        self.server = server
        self.transport = transport
    }
}

/// A typed observation published on the analysis bus — SwiftFlow's neutral
/// surface (plan §5). Producers (``FlowEngine``) emit these; sinks (log
/// renderers, detection engines) subscribe. What sees traffic is decoupled
/// from what decides to do about it, and none of the cases carry
/// capture-stack types.
public enum FlowEvent: Sendable {
    /// One captured packet, decoded for header/payload inspection.
    case packet(PacketSummary)
    /// A completed or expired flow (with `conn_state`, history, accounting,
    /// Community ID).
    case flow(Flow)
    /// A periodic report of every flow still active — cumulative records
    /// (same shape as `.flow`, same UIDs) taken on the engine's
    /// `activeFlowInterval` cadence. The final `.flow` event still follows
    /// when each flow closes. Never published unless the interval is set.
    case activeFlows([Flow], CaptureTime)
    /// One raw reassembled-stream delivery (`opened` / ordered `data` /
    /// `gap` / `closed`) — the byte-level feed for sinks that want stream
    /// contents rather than parsed transactions (previews, stream dumps;
    /// pipe these into a `TCPStreamTap`). Published only when the engine's
    /// `streamEvents` flag is on.
    case stream(TCPStreamEvent, CaptureTime)
    /// A completed app-layer transaction, stamped with its flow UID, plus
    /// the capture time it completed.
    case transaction(Transaction, CaptureTime)
    /// A carved file, republished from its transaction for file-centric
    /// sinks.
    case file(FileEvent)
    /// A protocol anomaly (bad checksum, malformed header, reassembly gap).
    case weird(Weird)
    /// A flow that a router or probe reported with NetFlow or IPFIX, or a
    /// packet that a switch sampled with sFlow.
    case exportedFlow(ExportedFlow, CaptureTime)
    /// Counters that a switch sent with sFlow.
    case exportedCounters(ExportedCounters, CaptureTime)
    /// A tunnel was seen for the first time, or it ended.
    case tunnel(TunnelEvent)
}

/// A minimal publish/subscribe bus. Handlers run synchronously in
/// subscription order within the analysis task; the bus itself is a value
/// type, so a configured copy can be handed to the engine.
public struct FlowEventBus: Sendable {
    private var handlers: [@Sendable (FlowEvent) -> Void] = []

    public init() {}

    public mutating func subscribe(_ handler: @escaping @Sendable (FlowEvent) -> Void) {
        handlers.append(handler)
    }

    public func publish(_ event: FlowEvent) {
        for handler in handlers { handler(event) }
    }

    public var subscriberCount: Int { handlers.count }
}
