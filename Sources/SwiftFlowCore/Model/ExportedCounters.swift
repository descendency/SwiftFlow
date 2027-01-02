import Foundation

/// The counters of an interface, or of another part of a device, that an agent
/// sent with sFlow. They count from a time that only the device knows, so two
/// reports give the traffic between them.
public struct ExportedCounters: Sendable, Equatable, Codable {
    /// The counters of RFC 2233.
    public struct Interface: Sendable, Equatable, Codable {
        public var index: UInt32
        public var name: String?
        /// The number of the IANA registry, such as 6 for Ethernet.
        public var type: UInt32
        /// Bits per second.
        public var speed: UInt64
        /// `full`, `half`, `in` or `out`.
        public var duplex: String?
        public var isEnabled: Bool
        public var isUp: Bool
        public var isPromiscuous: Bool
        public var inBytes: UInt64
        public var inUnicast: UInt32
        public var inMulticast: UInt32
        public var inBroadcast: UInt32
        public var inDiscards: UInt32
        public var inErrors: UInt32
        public var inUnknownProtocols: UInt32
        public var outBytes: UInt64
        public var outUnicast: UInt32
        public var outMulticast: UInt32
        public var outBroadcast: UInt32
        public var outDiscards: UInt32
        public var outErrors: UInt32
    }

    /// The device that sent the counters, and who got them.
    public var exporter: FlowEndpoint
    public var collector: FlowEndpoint
    /// The address by which the device names itself.
    public var agent: String
    public var subAgent: UInt32
    /// `interface`, `vlan`, `entity` or a number.
    public var sourceType: String
    public var sourceIndex: UInt32
    /// How long the device has been running.
    public var uptimeSeconds: Double
    public var interface: Interface?
    /// Other counters, such as those of Ethernet, a VLAN or the processor.
    public var details: ProtocolDetails?
    /// The flow that carried the counters.
    public var uid: String?
}
