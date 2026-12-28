import Foundation

/// An IP protocol number (the IPv4 `protocol` / IPv6 `next header` field) as
/// SwiftFlow's neutral transport tag. Mirrors the IANA registry for the
/// handful of names monitoring output uses; everything else renders as its
/// bare number.
public struct TransportProtocol: RawRepresentable, Hashable, Sendable, Codable {
    public let rawValue: UInt8
    public init(rawValue: UInt8) { self.rawValue = rawValue }

    public static let icmp = TransportProtocol(rawValue: 1)
    public static let igmp = TransportProtocol(rawValue: 2)
    public static let tcp = TransportProtocol(rawValue: 6)
    public static let udp = TransportProtocol(rawValue: 17)
    public static let gre = TransportProtocol(rawValue: 47)
    public static let esp = TransportProtocol(rawValue: 50)
    public static let ah = TransportProtocol(rawValue: 51)
    public static let icmpv6 = TransportProtocol(rawValue: 58)
    public static let ospf = TransportProtocol(rawValue: 89)
    public static let sctp = TransportProtocol(rawValue: 132)
    public static let udpLite = TransportProtocol(rawValue: 136)

    /// Whether this protocol carries meaningful TCP/UDP-style port numbers.
    public var carriesPorts: Bool {
        switch self {
        case .tcp, .udp, .sctp, .udpLite: return true
        default: return false
        }
    }

    /// Whether this is ICMP for either IP version.
    public var isICMP: Bool { self == .icmp || self == .icmpv6 }

    /// The lowercase IANA-style keyword (`"tcp"`, `"udp"`, `"icmp"`, …), or
    /// `"proto-N"` for numbers this library does not name — the label that
    /// appears in the `proto` column of monitoring logs.
    public var name: String {
        switch self {
        case .icmp: return "icmp"
        case .igmp: return "igmp"
        case .tcp: return "tcp"
        case .udp: return "udp"
        case .gre: return "gre"
        case .esp: return "esp"
        case .ah: return "ah"
        case .icmpv6: return "icmpv6"
        case .ospf: return "ospf"
        case .sctp: return "sctp"
        case .udpLite: return "udplite"
        default: return "proto-\(rawValue)"
        }
    }
}

extension TransportProtocol: CustomStringConvertible {
    public var description: String { name }
}

/// One side of a conversation: an IP address and (when the transport has one)
/// a port. `port == 0` means "no port" (ICMP, GRE, and other non-TCP/UDP
/// traffic).
public struct FlowEndpoint: Hashable, Comparable, Sendable, Codable, CustomStringConvertible {
    public let address: IPAddress
    public let port: UInt16

    public init(address: IPAddress, port: UInt16 = 0) {
        self.address = address
        self.port = port
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(address)
        hasher.combine(port)
    }

    public var description: String {
        port == 0 ? address.description : "\(address):\(port)"
    }

    /// Orders endpoints by (address, port) — the canonicalization rule shared
    /// with Community ID, so a flow key's `a` side is also the hash's first
    /// endpoint.
    public static func < (lhs: FlowEndpoint, rhs: FlowEndpoint) -> Bool {
        if lhs.address != rhs.address { return lhs.address < rhs.address }
        return lhs.port < rhs.port
    }
}

/// Identifies a bidirectional flow: the transport plus the two endpoints in
/// canonical (sorted) order, so both directions of a conversation hash to the
/// same key. This is the neutral 5-tuple every stateful table in SwiftFlow is
/// keyed by.
public struct FlowKey: Hashable, Sendable, CustomStringConvertible {
    public let transport: TransportProtocol
    /// The lower endpoint in canonical order.
    public let a: FlowEndpoint
    /// The higher endpoint in canonical order.
    public let b: FlowEndpoint

    public init(transport: TransportProtocol, between x: FlowEndpoint, and y: FlowEndpoint) {
        self.transport = transport
        if x <= y {
            self.a = x
            self.b = y
        } else {
            self.a = y
            self.b = x
        }
    }

    /// Every packet hashes its key more than once, so the fields go in as few
    /// whole words as hold them.
    public func hash(into hasher: inout Hasher) {
        let ports = UInt64(a.port) << 24 | UInt64(b.port) << 8 | UInt64(transport.rawValue)
        if a.address.isIPv6 || b.address.isIPv6 {
            hasher.combine(a.address.high)
            hasher.combine(a.address.low)
            hasher.combine(b.address.high)
            hasher.combine(b.address.low)
        } else {
            hasher.combine(a.address.low << 32 | b.address.low)
        }
        hasher.combine(ports)
    }

    public var description: String {
        "\(transport) \(a) ↔ \(b)"
    }
}
