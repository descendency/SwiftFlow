import Foundation

/// The flow-accounting facts from one packet — the input `FlowTable`
/// consumes. Extracted from the wire by `DecodedSession/flowPacket` (one
/// decode, shared with every other consumer), or built directly in tests.
public struct FlowPacket: Sendable {
    public let key: FlowKey
    /// The packet's actual source endpoint (pre-canonicalization), used to
    /// attribute it to the originator or responder direction.
    public let source: FlowEndpoint
    public let destination: FlowEndpoint
    public let transport: TransportProtocol
    /// On-wire frame length.
    public let ipBytes: Int
    /// L4 payload length (accurate for TCP/UDP/ICMP).
    public let payloadBytes: Int
    public let syn: Bool
    public let ack: Bool
    public let fin: Bool
    public let rst: Bool
    public let timestamp: Date
    /// ICMP message type/code (nil otherwise). Both directions of an ICMP
    /// exchange fold into one flow keyed by addresses alone; type/code travel
    /// separately so records can report them Zeek-style.
    public let icmpType: UInt8?
    public let icmpCode: UInt8?

    public init(
        key: FlowKey,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        transport: TransportProtocol,
        ipBytes: Int,
        payloadBytes: Int,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        timestamp: Date,
        icmpType: UInt8? = nil,
        icmpCode: UInt8? = nil
    ) {
        self.key = key
        self.source = source
        self.destination = destination
        self.transport = transport
        self.ipBytes = ipBytes
        self.payloadBytes = payloadBytes
        self.syn = syn
        self.ack = ack
        self.fin = fin
        self.rst = rst
        self.timestamp = timestamp
        self.icmpType = icmpType
        self.icmpCode = icmpCode
    }
}
