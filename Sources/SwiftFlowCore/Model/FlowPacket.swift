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
    /// Length of the IP packet, without link-layer headers or padding.
    public let datagramBytes: Int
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
    /// FoxIO JA4T TCP SYN fingerprint (client SYN only; nil otherwise).
    public let ja4t: String?
    /// FoxIO JA4TS TCP SYN-ACK fingerprint (server SYN-ACK only; nil otherwise).
    public let ja4ts: String?
    /// 802.1Q / 802.1ad VLAN IDs seen on the packet, outermost first.
    public let vlanIDs: [UInt16]
    /// Outer tunnel encapsulation metadata when the packet was tunneled.
    public let tunnel: TunnelInfo?
    /// TCP sequence number. Lets the flow table tell a retransmission from a
    /// new connection on the same 4-tuple; without it (`nil`), only a SYN
    /// after a close starts a new flow.
    public let sequence: UInt32?
    /// TCP acknowledgment number, `nil` without the ACK flag. It shows that
    /// bytes arrived which the capture lacks.
    public let acknowledgment: UInt32?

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
        icmpCode: UInt8? = nil,
        ja4t: String? = nil,
        ja4ts: String? = nil,
        vlanIDs: [UInt16] = [],
        tunnel: TunnelInfo? = nil,
        sequence: UInt32? = nil,
        datagramBytes: Int? = nil,
        acknowledgment: UInt32? = nil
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
        self.ja4t = ja4t
        self.ja4ts = ja4ts
        self.vlanIDs = vlanIDs
        self.tunnel = tunnel
        self.sequence = sequence
        self.acknowledgment = acknowledgment
        self.datagramBytes = datagramBytes ?? ipBytes
    }
}
