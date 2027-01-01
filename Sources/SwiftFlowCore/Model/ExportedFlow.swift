import Foundation

/// A flow that a router or probe measured and sent to a collector with
/// NetFlow or IPFIX. The traffic itself need not be in the capture.
public struct ExportedFlow: Sendable, Equatable, Codable {
    /// `netflow` or `ipfix`.
    public var format: String
    /// 5, 9 or 10.
    public var version: UInt16
    /// The device that sent the record, and who got it.
    public var exporter: FlowEndpoint
    public var collector: FlowEndpoint
    /// The part of the exporter that measured the flow: the observation domain
    /// of IPFIX, the source ID of NetFlow 9, or the engine of NetFlow 5.
    public var domain: UInt32

    public var source: FlowEndpoint
    public var destination: FlowEndpoint
    public var transport: TransportProtocol
    public var typeOfService: UInt8?
    /// The TCP flags of all packets together.
    public var tcpFlags: TCPFlagSet?
    /// As the exporter counted them. With ``samplingInterval`` it has seen only
    /// a part of the packets.
    public var packets: UInt64?
    public var bytes: UInt64?
    /// The counters of the other direction, if one record describes both.
    public var reversePackets: UInt64?
    public var reverseBytes: UInt64?
    public var reverseTCPFlags: TCPFlagSet?
    public var start: Date?
    public var end: Date?
    /// Why the exporter ended the record: `idle`, `active`, `end`, `forced` or
    /// `resources`.
    public var endReason: String?
    /// Numbers of the interfaces, and their names if the exporter told them.
    public var input: UInt32?
    public var output: UInt32?
    public var inputName: String?
    public var outputName: String?
    public var application: String?
    /// One of this many packets was measured.
    public var samplingInterval: UInt32?
    /// What else the record says, by the names of the IANA registry.
    public var details: ProtocolDetails?
    /// The flow that carried the record.
    public var uid: String?
}
