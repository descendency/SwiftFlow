import Foundation

/// A protocol anomaly that isn't attributable to a normal event: a malformed
/// header, a bad checksum, a reassembly gap. The neutral counterpart of a
/// Zeek `weird.log` entry; renderers decide how to spell it.
///
/// Weirds are computed *inside* `DecodedSession` and the reassembler (no
/// extra decode pass), a lesson from SwiftBeat Phase 29, which paid for a
/// separate `packetWeirds` decode of every packet.
public struct Weird: Sendable, Equatable, Codable {
    /// Well-known anomaly names, Zeek-style. A plain `String` so analyzers
    /// can mint new names without a source change here.
    public enum Name {
        public static let decodeFailure = "decode_failure"
        public static let badIPChecksum = "bad_IP_checksum"
        public static let badTCPChecksum = "bad_TCP_checksum"
        public static let badUDPChecksum = "bad_UDP_checksum"
        public static let badICMPChecksum = "bad_ICMP_checksum"
        public static let badSCTPChecksum = "bad_SCTP_checksum"
        public static let badVRRPChecksum = "bad_VRRP_checksum"
        public static let httpFramingAnomaly = "http_framing_anomaly"
        public static let contentGap = "content_gap"
        /// Messages or records of a flow exporter never arrived.
        public static let flowExportGap = "flow_export_gap"
        /// Flow records came before the template that explains them.
        public static let flowExportWithoutTemplate = "flow_export_without_template"
        public static let malformedFlowExport = "malformed_flow_export"
        /// A packet was in more tunnels than are opened, or a connection went
        /// through more proxies.
        public static let tunnelDepth = "exceeded_tunnel_max_depth"
    }

    public var timestamp: Date
    /// The anomaly name (`bad_IP_checksum`, `decode_failure`, `content_gap`, …).
    public var name: String
    /// Optional extra context (the decoder's reason, the gap size, …).
    public var detail: String?
    /// The offending packet's source, when an IP layer decoded.
    public var source: FlowEndpoint?
    /// The offending packet's destination, when an IP layer decoded.
    public var destination: FlowEndpoint?
    /// The owning flow's UID, when a flow table has stamped one.
    public var uid: String?

    public init(
        timestamp: Date,
        name: String,
        detail: String? = nil,
        source: FlowEndpoint? = nil,
        destination: FlowEndpoint? = nil,
        uid: String? = nil
    ) {
        self.timestamp = timestamp
        self.name = name
        self.detail = detail
        self.source = source
        self.destination = destination
        self.uid = uid
    }
}
