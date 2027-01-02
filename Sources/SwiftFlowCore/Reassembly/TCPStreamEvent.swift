import Foundation

/// The reassembly-relevant facts from one TCP packet — the input
/// ``TCPReassembler`` consumes. Extracted from the wire by
/// `DecodedSession/tcpSegment` (one decode, shared with every other
/// consumer), or built directly in tests.
public struct TCPSegmentView: Sendable {
    public let key: FlowKey
    public let source: FlowEndpoint
    public let destination: FlowEndpoint
    public let sequence: UInt32
    public let syn: Bool
    public let ack: Bool
    public let fin: Bool
    public let rst: Bool
    /// The next byte that the sender expects from the other side. `nil` if
    /// the segment acknowledges nothing, or nobody looked.
    public let acknowledgment: UInt32?
    public let payload: Data
    /// Payload bytes the segment carried on the wire that a snapshot length
    /// kept out of ``payload``.
    public let truncatedBytes: Int
    /// On-wire size, for accounting.
    public let bytes: Int

    /// The payload length on the wire, which is what sequence numbers count.
    var wireCount: Int { payload.count + truncatedBytes }

    public init(
        key: FlowKey,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        sequence: UInt32,
        syn: Bool = false,
        ack: Bool = false,
        fin: Bool = false,
        rst: Bool = false,
        payload: Data = Data(),
        truncatedBytes: Int = 0,
        bytes: Int = 0,
        acknowledgment: UInt32? = nil
    ) {
        self.key = key
        self.source = source
        self.destination = destination
        self.sequence = sequence
        self.syn = syn
        self.ack = ack
        self.fin = fin
        self.rst = rst
        self.payload = payload
        self.truncatedBytes = truncatedBytes
        self.bytes = bytes
        self.acknowledgment = ack ? acknowledgment : nil
    }
}

/// Identifies one TCP connection by its client and server endpoints. The
/// client is the side that sent the SYN (or, for a capture that missed the
/// handshake, the first side we saw send a segment).
public struct TCPConnectionID: Hashable, Sendable, CustomStringConvertible {
    public let client: FlowEndpoint
    public let server: FlowEndpoint

    public init(client: FlowEndpoint, server: FlowEndpoint) {
        self.client = client
        self.server = server
    }

    public func hash(into hasher: inout Hasher) {
        if client.address.isIPv6 || server.address.isIPv6 {
            hasher.combine(client.address.high)
            hasher.combine(client.address.low)
            hasher.combine(server.address.high)
            hasher.combine(server.address.low)
        } else {
            hasher.combine(client.address.low << 32 | server.address.low)
        }
        hasher.combine(UInt32(client.port) << 16 | UInt32(server.port))
    }

    public var description: String {
        "\(client) → \(server)"
    }
}

/// Which half of a connection a reassembled byte range belongs to.
public enum StreamDirection: String, Codable, Sendable {
    case clientToServer
    case serverToClient
}

/// Why a connection ended.
public enum StreamCloseReason: String, Codable, Sendable {
    /// Both directions closed cleanly with FIN.
    case finished
    /// A RST abruptly terminated the connection.
    case reset
    /// No packets for longer than the idle timeout.
    case timedOut
    /// Still open when the capture ended.
    case captureEnded
}

/// The reassembler's output: an ordered stream of lifecycle and data events —
/// the `opened`/`data`/`gap`/`closed` shape protocol analyzers consume
/// (design principle: event model, not delivery model). `.data` payloads form
/// a contiguous byte stream per direction.
public enum TCPStreamEvent: Sendable {
    /// A new connection was seen.
    case opened(TCPConnectionID)
    /// Ordered, de-duplicated bytes for one direction.
    case data(TCPConnectionID, StreamDirection, Data)
    /// A gap the reassembler gave up on (capture loss); `Int` bytes are
    /// missing before the data that follows.
    case gap(TCPConnectionID, StreamDirection, Int)
    /// The connection ended.
    case closed(TCPConnectionID, StreamCloseReason)
}
