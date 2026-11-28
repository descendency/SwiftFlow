import Foundation
import SwiftPacket

/// The TCP flag bits of one segment, as a neutral option set.
public struct TCPFlagSet: OptionSet, Hashable, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let fin = TCPFlagSet(rawValue: 1 << 0)
    public static let syn = TCPFlagSet(rawValue: 1 << 1)
    public static let rst = TCPFlagSet(rawValue: 1 << 2)
    public static let psh = TCPFlagSet(rawValue: 1 << 3)
    public static let ack = TCPFlagSet(rawValue: 1 << 4)
    public static let urg = TCPFlagSet(rawValue: 1 << 5)
    public static let ece = TCPFlagSet(rawValue: 1 << 6)
    public static let cwr = TCPFlagSet(rawValue: 1 << 7)
    public static let ns = TCPFlagSet(rawValue: 1 << 8)
}

/// The transport-layer facts of one packet: ports, payload, and (for TCP)
/// the flag bits. One of `DecodedSession`'s shared views.
public struct TransportView: Sendable {
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    /// TCP flag bits; `nil` for UDP and other transports.
    public let flags: TCPFlagSet?
    public let payload: Data
}

/// Decodes a `CapturedPacket` **once** and hands out typed views to every
/// consumer — the flow key, transport ports/flags/payload, TTL, reassembly
/// segment, flow-accounting sample, and protocol anomalies all come from the
/// same single decode.
///
/// This is SwiftFlow's central primitive, born from SwiftBeat's standing
/// performance ceiling: its analysis loop decoded each packet 4–5 times
/// because every accessor (`connectionPacket`, `packetInspection`,
/// `packetWeirds`, `TCPSegment`, …) called `captured.decoded(...)`
/// independently — a cost *and* a latent chance for the views to disagree.
///
/// A session is a reusable buffer: create one per pipeline (or task) and call
/// ``decode(_:)`` per packet. The backing `DecodedStack`'s storage is reused
/// across packets, so the hot Ethernet/IP/transport path makes no per-packet
/// allocation beyond the layers' own payload slices.
///
/// ```swift
/// var session = DecodedSession()
/// for try await captured in source.packets() {
///     session.decode(captured)
///     if let sample = session.flowPacket { flows.observe(sample) }
///     if let segment = session.tcpSegment { events += reassembler.observe(segment, at: ts) }
///     weirds += session.weirds
/// }
/// ```
///
/// Not `Sendable` by design — a session is one task's scratch state, the same
/// single-serial-task discipline SwiftBeat's collectors follow.
public struct DecodedSession {
    private let decoder: StackDecoder
    private var stack = DecodedStack()
    /// The packet the current views describe; `nil` before the first decode.
    public private(set) var captured: CapturedPacket?

    /// Creates a reusable session. Decode packets into it with ``decode(_:)``.
    public init(registry: DecoderRegistry = .standard) {
        self.decoder = StackDecoder(registry: registry)
    }

    /// Creates a session and decodes `captured` immediately — the one-shot
    /// convenience form.
    public init(decoding captured: CapturedPacket, registry: DecoderRegistry = .standard) {
        self.init(registry: registry)
        decode(captured)
    }

    /// Decodes `captured`, replacing every view of the previous packet. The
    /// stack's storage is reused, so this makes no per-packet allocation on
    /// the fast path.
    public mutating func decode(_ captured: CapturedPacket) {
        self.captured = captured
        decoder.decode(captured, into: &stack)
    }

    // MARK: - Capture metadata

    /// The packet's capture timestamp.
    public var timestamp: Date? { captured?.info.timestamp }

    /// On-wire byte count of the captured packet.
    public var byteCount: Int { captured?.data.count ?? 0 }

    // MARK: - Layer views (typed slots, no boxing)

    public var ethernet: Ethernet? { stack.ethernet }
    /// The IPv4 layer (populated directly into its typed slot, including for
    /// `LinkType.raw` defragmented datagrams and tunneled inner headers).
    public var ipv4: IPv4? { stack.ipv4 }
    /// The IPv6 layer (see ``ipv4``).
    public var ipv6: IPv6? { stack.ipv6 }
    public var tcp: TCP? { stack.tcp }
    public var udp: UDP? { stack.udp }
    public var icmpv4: ICMPv4? { stack.icmpv4 }
    public var icmpv6: ICMPv6? { stack.icmpv6 }
    public var arp: ARP? { stack.arp }
    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    public var payload: Payload? { stack.payload }
    /// A decode failure, if one stopped the chain.
    public var decodeFailure: DecodeFailure? { stack.decodeFailure }
    /// Layers without a fast slot (VLAN, DNS, tunnels, …), decoded through
    /// the registry fallback, outermost first.
    public var overflow: [any Layer] { stack.overflow }
    /// The layer types decoded, outermost first.
    public var layerTypes: [LayerType] { stack.layerTypes }
    /// A compact one-line summary, e.g. `"Ethernet | IPv4 | TCP"`.
    public var summary: String { stack.summary }

    /// The first boxed overflow layer of the requested type.
    private func boxedLayer<L: Layer>(_ type: L.Type) -> L? {
        for candidate in stack.overflow {
            if let match = candidate as? L { return match }
        }
        return nil
    }

    /// A layer of the requested type from wherever it decoded: the fast slots
    /// first, then the boxed overflow (e.g. `session.layer(DNS.self)`).
    public func layer<L: Layer>(_ type: L.Type) -> L? {
        switch L.layerType.id {
        case LayerType.ethernet.id:
            if let match = stack.ethernet as? L { return match }
        case LayerType.ipv4.id:
            if let match = stack.ipv4 as? L { return match }
        case LayerType.ipv6.id:
            if let match = stack.ipv6 as? L { return match }
        case LayerType.tcp.id:
            if let match = stack.tcp as? L { return match }
        case LayerType.udp.id:
            if let match = stack.udp as? L { return match }
        case LayerType.icmpv4.id:
            if let match = stack.icmpv4 as? L { return match }
        case LayerType.icmpv6.id:
            if let match = stack.icmpv6 as? L { return match }
        case LayerType.arp.id:
            if let match = stack.arp as? L { return match }
        case LayerType.payload.id:
            if let match = stack.payload as? L { return match }
        default:
            break
        }
        return boxedLayer(L.self)
    }

    // MARK: - Network views

    /// The IP protocol number from whichever IP layer is present — walking
    /// past IPv6 extension headers and preferring the innermost IP header in
    /// tunneled packets (e.g. 6in4, IP-in-IP).
    public var ipProtocol: IPProtocol? { stack.ipProtocol }

    /// IPv4 TTL or IPv6 hop limit (matching the innermost IP layer when
    /// tunneled).
    public var ttl: UInt8? {
        if let network = stack.networkFlow {
            if network.source.kind == .ipv6 { return stack.ipv6?.hopLimit }
            if network.source.kind == .ipv4 { return stack.ipv4?.ttl }
        }
        return stack.ipv4?.ttl ?? stack.ipv6?.hopLimit
    }

    /// The packet's source IP as SwiftFlow's neutral address type (preferring
    /// the innermost IP layer in tunnels).
    public var sourceAddress: IPAddress? {
        if let network = stack.networkFlow {
            return IPAddress(bytes: network.source.bytes)
        }
        if let ip = stack.ipv4 { return .v4(ip.sourceAddress.octets) }
        if let ip = stack.ipv6 { return .v6(ip.sourceAddress.bytes) }
        return nil
    }

    /// The packet's destination IP as SwiftFlow's neutral address type
    /// (preferring the innermost IP layer in tunnels).
    public var destinationAddress: IPAddress? {
        if let network = stack.networkFlow {
            return IPAddress(bytes: network.destination.bytes)
        }
        if let ip = stack.ipv4 { return .v4(ip.destinationAddress.octets) }
        if let ip = stack.ipv6 { return .v6(ip.destinationAddress.bytes) }
        return nil
    }

    // MARK: - Transport views

    /// Ports, flags, and payload of the TCP, UDP, or SCTP layer; `nil`
    /// otherwise.
    public var transport: TransportView? {
        if let tcp = stack.tcp {
            return TransportView(
                sourcePort: tcp.sourcePort,
                destinationPort: tcp.destinationPort,
                flags: tcpFlags,
                payload: tcp.payload)
        }
        if let udp = stack.udp {
            return TransportView(
                sourcePort: udp.sourcePort,
                destinationPort: udp.destinationPort,
                flags: nil,
                payload: udp.payload)
        }
        if let sctp = boxedLayer(SCTP.self) {
            return TransportView(
                sourcePort: sctp.sourcePort,
                destinationPort: sctp.destinationPort,
                flags: nil,
                payload: sctp.layerContents)
        }
        return nil
    }

    /// The L4 payload: TCP/UDP segment data, an ICMP message body, or SCTP
    /// payload.
    public var transportPayload: Data? {
        stack.tcp?.payload ?? stack.udp?.payload
            ?? stack.icmpv4?.payload ?? stack.icmpv6?.payload
            ?? boxedLayer(SCTP.self)?.layerContents
    }

    /// The TCP flag bits, or `nil` without a TCP layer.
    public var tcpFlags: TCPFlagSet? {
        guard let tcp = stack.tcp else { return nil }
        var flags: TCPFlagSet = []
        if tcp.fin { flags.insert(.fin) }
        if tcp.syn { flags.insert(.syn) }
        if tcp.rst { flags.insert(.rst) }
        if tcp.psh { flags.insert(.psh) }
        if tcp.ack { flags.insert(.ack) }
        if tcp.urg { flags.insert(.urg) }
        if tcp.ece { flags.insert(.ece) }
        if tcp.cwr { flags.insert(.cwr) }
        if tcp.ns { flags.insert(.ns) }
        return flags
    }

    // MARK: - Flow views (the shared 5-tuple, extracted exactly once)

    /// The packet's source endpoint: IP plus transport port (0 when the
    /// transport has none, so ICMP folds to one flow per address pair).
    public var sourceEndpoint: FlowEndpoint? {
        guard let sourceAddress else { return nil }
        return FlowEndpoint(address: sourceAddress, port: transport?.sourcePort ?? 0)
    }

    /// The packet's destination endpoint (see ``sourceEndpoint``).
    public var destinationEndpoint: FlowEndpoint? {
        guard let destinationAddress else { return nil }
        return FlowEndpoint(address: destinationAddress, port: transport?.destinationPort ?? 0)
    }

    /// The canonical bidirectional 5-tuple, or `nil` for non-IP traffic.
    /// Both directions of a conversation produce equal keys.
    public var flowKey: FlowKey? {
        guard let ipProtocol, let source = sourceEndpoint, let destination = destinationEndpoint
        else { return nil }
        return FlowKey(
            transport: TransportProtocol(rawValue: ipProtocol.rawValue),
            between: source, and: destination)
    }

    /// The flow-accounting sample for `FlowTable`, or `nil` for non-IP
    /// traffic (ARP and friends, which flow accounting ignores).
    public var flowPacket: FlowPacket? {
        guard let captured, let ipProtocol,
            let source = sourceEndpoint, let destination = destinationEndpoint
        else { return nil }

        let transport = TransportProtocol(rawValue: ipProtocol.rawValue)
        let flags = tcpFlags ?? []
        let icmp = stack.icmpv4.map { (type: $0.type, code: $0.code) }
            ?? stack.icmpv6.map { (type: $0.type, code: $0.code) }
        return FlowPacket(
            key: FlowKey(transport: transport, between: source, and: destination),
            source: source,
            destination: destination,
            transport: transport,
            ipBytes: captured.data.count,
            payloadBytes: transportPayload?.count ?? 0,
            syn: flags.contains(.syn),
            ack: flags.contains(.ack),
            fin: flags.contains(.fin),
            rst: flags.contains(.rst),
            timestamp: captured.info.timestamp,
            icmpType: icmp?.type,
            icmpCode: icmp?.code)
    }

    /// The per-packet header summary published on the event bus, or `nil`
    /// for non-IP traffic — one more view served by the single decode.
    public func packetSummary(at time: CaptureTime) -> PacketSummary? {
        guard let ipProtocol, let source = sourceEndpoint, let destination = destinationEndpoint
        else { return nil }
        let icmp = stack.icmpv4.map { (type: $0.type, code: $0.code) }
            ?? stack.icmpv6.map { (type: $0.type, code: $0.code) }
        return PacketSummary(
            time: time,
            source: source,
            destination: destination,
            transport: TransportProtocol(rawValue: ipProtocol.rawValue),
            ttl: ttl,
            tcpFlags: tcpFlags,
            icmpType: icmp?.type,
            icmpCode: icmp?.code,
            byteCount: byteCount,
            payload: transportPayload ?? Data())
    }

    /// The reassembly-relevant facts of a TCP packet, or `nil` when there is
    /// no TCP layer (or no IP layer to key it by).
    public var tcpSegment: TCPSegmentView? {
        guard let tcp = stack.tcp,
            let sourceAddr = sourceAddress, let destAddr = destinationAddress
        else { return nil }
        let source = FlowEndpoint(address: sourceAddr, port: tcp.sourcePort)
        let destination = FlowEndpoint(address: destAddr, port: tcp.destinationPort)
        return TCPSegmentView(
            key: FlowKey(transport: .tcp, between: source, and: destination),
            source: source,
            destination: destination,
            sequence: tcp.sequenceNumber,
            syn: tcp.syn,
            ack: tcp.ack,
            fin: tcp.fin,
            rst: tcp.rst,
            payload: tcp.payload,
            bytes: byteCount)
    }

    // MARK: - Anomalies

    /// Per-packet protocol anomalies: a decode failure (malformed or
    /// truncated header) and bad IPv4/TCP/UDP checksums. Empty for a clean
    /// packet. Computed from the already-decoded stack — no second decode.
    public var weirds: [Weird] {
        let timestamp = captured?.info.timestamp ?? Date(timeIntervalSince1970: 0)
        let source = sourceEndpoint
        let destination = destinationEndpoint
        var weirds: [Weird] = []

        func note(_ name: String, _ detail: String? = nil) {
            weirds.append(
                Weird(
                    timestamp: timestamp, name: name, detail: detail,
                    source: source, destination: destination))
        }

        // A layer the decoder gave up on — malformed or truncated bytes.
        if let failure = stack.decodeFailure {
            note(Weird.Name.decodeFailure, failure.reason)
        }

        if let ipv4, !ipv4.isChecksumValid {
            note(Weird.Name.badIPChecksum, String(format: "0x%04x", ipv4.headerChecksum))
        }

        // Transport checksums, paired with the innermost enclosing IP header.
        // (UDP-over-IPv4's zero "not computed" checksum is treated as valid
        // by SwiftPacket per RFC 768; UDP-over-IPv6 rejects zero per RFC 8200.)
        if isTransportChecksumValid == false {
            if let tcp = stack.tcp {
                note(Weird.Name.badTCPChecksum, String(format: "0x%04x", tcp.checksum))
            } else if let udp = stack.udp {
                note(Weird.Name.badUDPChecksum, String(format: "0x%04x", udp.checksum))
            } else if let icmp = stack.icmpv4 {
                note(Weird.Name.badICMPChecksum, String(format: "0x%04x", icmp.checksum))
            } else if let icmp6 = stack.icmpv6 {
                note(Weird.Name.badICMPChecksum, String(format: "0x%04x", icmp6.checksum))
            } else if let sctp = boxedLayer(SCTP.self) {
                note(Weird.Name.badSCTPChecksum, String(format: "0x%08x", sctp.checksum))
            }
        }

        return weirds
    }

    /// Whether the transport checksum (TCP, UDP, ICMPv4, ICMPv6, or SCTP
    /// CRC-32C) is correct, pairing the decoded transport with its innermost
    /// enclosing IP addresses; `nil` when there is no checksummed transport
    /// over a recognized IP layer.
    public var isTransportChecksumValid: Bool? {
        if let valid = stack.isTransportChecksumValid {
            return valid
        }
        if let sctp = boxedLayer(SCTP.self) {
            return sctp.isChecksumValid
        }
        return nil
    }
}
