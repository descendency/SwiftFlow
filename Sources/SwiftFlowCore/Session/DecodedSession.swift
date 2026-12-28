import Foundation
import SwiftPacketCore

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
    private var storage = StackStorage()
    /// The decoded layers of the current packet. The stack is over a kilobyte,
    /// and calling a method of it, or of a struct that contains it, copies all
    /// of it. So it is kept outside this struct, and what runs for every packet
    /// reads its stored properties only.
    private var stack: UnsafeMutablePointer<DecodedStack> { storage.stack }
    /// The packet the current views describe when decoded from an owned
    /// ``CapturedPacket``; `nil` before the first decode or during a zero-copy
    /// ``decode(_:)-borrowed`` borrow.
    public private(set) var captured: CapturedPacket?
    private var currentByteCount = 0
    /// Bytes of the packet the capture's snapshot length cut off.
    private var truncatedByteCount = 0
    /// True while `stack` aliases a ``BorrowedPacketView`` buffer; escaping
    /// payload slices are copied when materialized.
    private var isBorrowed = false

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
        self.currentByteCount = max(captured.data.count, captured.info.originalLength)
        self.truncatedByteCount = currentByteCount - captured.data.count
        self.isBorrowed = false
        makeUnique()
        decoder.decode(captured, into: &stack.pointee)
    }

    /// Zero-copy decode of a borrowed ``BorrowedPacketView`` (from
    /// `PacketSource.forEachBorrowedPacket` or `CaptureFileReader.forEachBorrowedPacket`).
    ///
    /// Views that escape the callback (`packetSummary(at:)`, `tcpSegment`,
    /// `quicSample`, `dtlsSample`) copy their payload bytes automatically;
    /// callers reading raw layer `Data` slices directly must not retain them
    /// past the borrow callback. Call ``reset()`` before leaving the callback
    /// if the session itself outlives the borrow.
    public mutating func decode(_ view: borrowing BorrowedPacketView) {
        self.captured = nil
        self.currentByteCount = max(view.count, view.info.originalLength)
        self.truncatedByteCount = currentByteCount - view.count
        self.isBorrowed = true
        makeUnique()
        decoder.decode(view, into: &stack.pointee)
    }

    /// Clears the underlying stack so no borrowed buffer slices remain
    /// referenced between callbacks.
    public mutating func reset() {
        captured = nil
        currentByteCount = 0
        truncatedByteCount = 0
        isBorrowed = false
        makeUnique()
        stack.pointee.reset()
    }

    /// Leaves the current packet to any copy of this session, which still
    /// describes it.
    private mutating func makeUnique() {
        if !isKnownUniquelyReferenced(&storage) { storage = StackStorage() }
    }

    /// Copies `data` when the current stack aliases a borrowed receive buffer
    /// so returned value types never retain dangling slices.
    internal func ownedData(_ data: Data) -> Data {
        isBorrowed && !data.isEmpty ? Data(data) : data
    }

    /// Payload bytes the IP header declares that a snapshot length kept out of
    /// the capture. Zero for complete packets, whatever their header claims.
    private var truncatedPayloadBytes: Int {
        guard truncatedByteCount > 0 else { return 0 }
        let declared: Int
        if let ip = stack.pointee.ipv4 {
            // Offloaded segments can carry a zero length.
            guard ip.totalLength > 0 else { return truncatedByteCount }
            declared = ip.totalLength - ip.headerLength - ip.payload.count
        } else if let ip = stack.pointee.ipv6 {
            guard ip.payloadLength > 0 else { return truncatedByteCount }
            declared = ip.payloadLength - ip.payload.count
        } else {
            return 0
        }
        return min(max(0, declared), truncatedByteCount)
    }

    /// Whether the packet is one fragment of a larger IP datagram.
    private var isFragment: Bool {
        if let ip = stack.pointee.ipv4 { return ip.moreFragments || ip.fragmentOffset > 0 }
        return stack.pointee.ipv6 != nil && stack.pointee.layerTypes.contains(.ipv6Fragment)
    }

    // MARK: - Capture metadata

    /// Exact capture timestamp in nanoseconds since the Unix epoch
    /// (SwiftPacket 0.4's lossless `CaptureInfo.timestampNanoseconds`).
    public var timestampNanoseconds: Int64? {
        stack.pointee.captureInfo?.timestampNanoseconds ?? captured?.info.timestampNanoseconds
    }

    /// The packet's capture timestamp as a Foundation `Date`.
    public var timestamp: Date? {
        stack.pointee.captureInfo?.timestamp ?? captured?.info.timestamp
    }

    /// On-wire byte count of the packet, which exceeds the captured bytes when
    /// a snapshot length truncated it.
    public var byteCount: Int { currentByteCount }

    // MARK: - Layer views (typed slots, no boxing)

    public var ethernet: Ethernet? { stack.pointee.ethernet }
    /// Outermost 802.1Q / 802.1ad VLAN tag (non-boxing fast slot).
    public var vlan: Dot1Q? { stack.pointee.vlan }
    /// Inner 802.1Q VLAN tag for Q-in-Q frames (non-boxing fast slot).
    public var innerVLAN: Dot1Q? { stack.pointee.innerVLAN }
    /// All decoded 802.1Q / 802.1ad VLAN tags, outermost first.
    public var vlans: [Dot1Q] { stack.pointee.vlans }
    /// Linux cooked capture v1 (`DLT_LINUX_SLL`) fast slot.
    public var linuxSLL: LinuxSLL? { stack.pointee.linuxSLL }
    /// Linux cooked capture v2 (`DLT_LINUX_SLL2`) fast slot.
    public var linuxSLL2: LinuxSLL2? { stack.pointee.linuxSLL2 }
    /// The IPv4 layer (populated directly into its typed slot, including for
    /// `LinkType.raw` defragmented datagrams and tunneled inner headers).
    public var ipv4: IPv4? { stack.pointee.ipv4 }
    /// The IPv6 layer (see ``ipv4``).
    public var ipv6: IPv6? { stack.pointee.ipv6 }
    /// Outermost tunnel IPv4 header when an encapsulated inner IP packet was
    /// decoded (GRE, VXLAN, Geneve, L2TP, GTPv1, IP-in-IP, 6in4, etc.).
    public var outerIPv4: IPv4? { stack.pointee.outerIPv4 }
    /// Outermost tunnel IPv6 header when an encapsulated inner IP packet was
    /// decoded.
    public var outerIPv6: IPv6? { stack.pointee.outerIPv6 }
    /// Whether an outer tunnel IP header was decoded alongside an inner IP packet.
    public var isTunneled: Bool {
        stack.pointee.outerIPv4 != nil || stack.pointee.outerIPv6 != nil
    }
    public var tcp: TCP? { stack.pointee.tcp }
    public var udp: UDP? { stack.pointee.udp }
    public var icmpv4: ICMPv4? { stack.pointee.icmpv4 }
    public var icmpv6: ICMPv6? { stack.pointee.icmpv6 }
    public var arp: ARP? { stack.pointee.arp }
    /// The trailing opaque payload, if the packet ended in undecoded bytes.
    public var payload: Payload? { stack.pointee.payload }
    /// A decode failure, if one stopped the chain.
    public var decodeFailure: DecodeFailure? { stack.pointee.decodeFailure }
    /// The layer type whose decoder failed, if a failure stopped the chain.
    public var failedLayerType: LayerType? { stack.pointee.failedLayerType }
    /// The innermost (highest) decoded layer type, if any.
    public var topLayerType: LayerType? { stack.pointee.layerTypes.last }
    /// Layers without a fast slot (DNS, QUIC, DTLS, tunnels, …), decoded
    /// through the registry fallback, outermost first.
    public var overflow: [any Layer] { stack.pointee.overflow }
    /// The layer types decoded, outermost first.
    public var layerTypes: [LayerType] { stack.pointee.layerTypes }
    /// A compact one-line summary, e.g. `"Ethernet | IPv4 | TCP"`.
    public var summary: String { stack.pointee.summary }

    /// A layer of the requested type from wherever it decoded: the fast slots
    /// first, then the boxed overflow (e.g. `session.layer(DNS.self)`).
    public func layer<L: Layer>(_ type: L.Type) -> L? {
        stack.pointee.layer(L.self)
    }

    /// Whether the packet has any layer without a slot. Most have none, and
    /// need not look for one.
    var hasOverflowLayers: Bool { !stack.pointee.overflow.isEmpty }

    /// ``layer(_:)`` for a type that has no slot.
    func overflowLayer<L: Layer>(_ type: L.Type) -> L? {
        for candidate in stack.pointee.overflow where Swift.type(of: candidate) == L.self {
            return candidate as? L
        }
        return nil
    }

    // MARK: - Network views

    /// The IP protocol number from whichever IP layer is present — walking
    /// past IPv6 extension headers and preferring the innermost IP header in
    /// tunneled packets (e.g. 6in4, IP-in-IP).
    public var ipProtocol: IPProtocol? { stack.pointee.ipProtocol }

    /// IPv4 TTL or IPv6 hop limit (matching the innermost IP layer when
    /// tunneled).
    public var ttl: UInt8? { stack.pointee.ipTTL }

    /// IPv4 TTL or IPv6 hop limit of the outer tunnel IP header, if tunneled.
    public var outerTTL: UInt8? { stack.pointee.outerIPTTL }

    /// The packet's source IP as SwiftFlow's neutral address type (preferring
    /// the innermost IP layer in tunnels).
    public var sourceAddress: IPAddress? { addresses?.source }

    /// The packet's destination IP as SwiftFlow's neutral address type
    /// (preferring the innermost IP layer in tunnels).
    public var destinationAddress: IPAddress? { addresses?.destination }

    /// Both addresses of the innermost IP layer. The stack keeps only that one
    /// in its two slots; an outer header moves to its own.
    private var addresses: (source: IPAddress, destination: IPAddress)? {
        if let source = stack.pointee.ipv4?.sourceAddress, let destination = stack.pointee.ipv4?.destinationAddress {
            return (IPAddress(source), IPAddress(destination))
        }
        if let source = stack.pointee.ipv6?.sourceAddress, let destination = stack.pointee.ipv6?.destinationAddress {
            return (IPAddress(source), IPAddress(destination))
        }
        return nil
    }

    /// The outer tunnel source IP address, if the packet is tunneled.
    public var outerSourceAddress: IPAddress? {
        (stack.pointee.outerIPv4?.sourceAddress).map { IPAddress($0) }
            ?? (stack.pointee.outerIPv6?.sourceAddress).map { IPAddress($0) }
    }

    /// The outer tunnel destination IP address, if the packet is tunneled.
    public var outerDestinationAddress: IPAddress? {
        (stack.pointee.outerIPv4?.destinationAddress).map { IPAddress($0) }
            ?? (stack.pointee.outerIPv6?.destinationAddress).map { IPAddress($0) }
    }

    /// Outer tunnel encapsulation metadata (`VXLAN`, `GRE`, `Geneve`, `GTPv1`,
    /// `L2TP`, `EtherIP`, `ERSPAN`, `6in4`, `4in6`, `IP-in-IP`, `IPv6-in-IPv6`),
    /// or `nil` when the packet is not tunneled.
    public var tunnelInfo: TunnelInfo? {
        guard isTunneled,
            let outerSrc = outerSourceAddress,
            let outerDst = outerDestinationAddress
        else { return nil }

        let encapsulation: String
        if stack.pointee.layerTypes.contains(.vxlan) {
            encapsulation = "VXLAN"
        } else if stack.pointee.layerTypes.contains(.gre) {
            encapsulation = "GRE"
        } else if stack.pointee.layerTypes.contains(.geneve) {
            encapsulation = "Geneve"
        } else if stack.pointee.layerTypes.contains(.gtpv1) {
            encapsulation = "GTPv1"
        } else if stack.pointee.layerTypes.contains(.l2tp) {
            encapsulation = "L2TP"
        } else if stack.pointee.layerTypes.contains(.etherIP) {
            encapsulation = "EtherIP"
        } else if stack.pointee.layerTypes.contains(.erspan) {
            encapsulation = "ERSPAN"
        } else if outerIPv4 != nil && ipv6 != nil {
            encapsulation = "6in4"
        } else if outerIPv6 != nil && ipv4 != nil {
            encapsulation = "4in6"
        } else if outerIPv6 != nil && ipv6 != nil {
            encapsulation = "IPv6-in-IPv6"
        } else {
            encapsulation = "IP-in-IP"
        }

        return TunnelInfo(
            encapsulation: encapsulation,
            outerOriginator: outerSrc,
            outerResponder: outerDst,
            outerTTL: outerTTL)
    }

    // MARK: - Transport views

    /// Ports, flags, and payload of the TCP, UDP, SCTP, or UDP-Lite layer;
    /// `nil` otherwise.
    public var transport: TransportView? {
        if let tcp = stack.pointee.tcp {
            return TransportView(
                sourcePort: tcp.sourcePort,
                destinationPort: tcp.destinationPort,
                flags: tcpFlags,
                payload: tcp.payload)
        }
        if let udp = stack.pointee.udp {
            return TransportView(
                sourcePort: udp.sourcePort,
                destinationPort: udp.destinationPort,
                flags: nil,
                payload: udp.payload)
        }
        if let sctp = stack.pointee.layer(SCTP.self) {
            return TransportView(
                sourcePort: sctp.sourcePort,
                destinationPort: sctp.destinationPort,
                flags: nil,
                payload: sctp.layerContents)
        }
        if let udpLite = stack.pointee.layer(UDPLite.self) {
            return TransportView(
                sourcePort: udpLite.sourcePort,
                destinationPort: udpLite.destinationPort,
                flags: nil,
                payload: udpLite.payload)
        }
        return nil
    }

    /// ``transport``'s ports alone; zero without a transport that has them.
    private var transportPorts: (source: UInt16, destination: UInt16) {
        if let source = stack.pointee.tcp?.sourcePort, let destination = stack.pointee.tcp?.destinationPort {
            return (source, destination)
        }
        if let source = stack.pointee.udp?.sourcePort, let destination = stack.pointee.udp?.destinationPort {
            return (source, destination)
        }
        // SCTP and UDP-Lite have no slot of their own.
        guard !stack.pointee.overflow.isEmpty, let transport else { return (0, 0) }
        return (transport.sourcePort, transport.destinationPort)
    }

    /// The L4 payload: TCP/UDP/UDP-Lite segment data, an ICMP message body,
    /// or SCTP payload.
    public var transportPayload: Data? {
        if let payload = stack.pointee.tcp?.payload { return payload }
        if let payload = stack.pointee.udp?.payload { return payload }
        return stack.pointee.transportPayload
    }

    /// The TCP flag bits, or `nil` without a TCP layer.
    public var tcpFlags: TCPFlagSet? {
        guard let tcp = stack.pointee.tcp else { return nil }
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

    /// FoxIO JA4T TCP client fingerprint when this packet is a TCP SYN
    /// (SYN set, ACK clear); `nil` otherwise.
    public var ja4t: String? {
        guard let tcp = stack.pointee.tcp, tcp.syn, !tcp.ack else { return nil }
        return tcp.ja4t
    }

    /// FoxIO JA4TS TCP server fingerprint when this packet is a TCP SYN-ACK
    /// (both SYN and ACK set); `nil` otherwise.
    public var ja4ts: String? {
        guard let tcp = stack.pointee.tcp, tcp.syn, tcp.ack else { return nil }
        return tcp.ja4ts
    }

    // MARK: - Flow views (the shared 5-tuple, extracted exactly once)

    /// The packet's source endpoint: IP plus transport port (0 when the
    /// transport has none, so ICMP folds to one flow per address pair).
    public var sourceEndpoint: FlowEndpoint? {
        guard let sourceAddress else { return nil }
        return FlowEndpoint(address: sourceAddress, port: transportPorts.source)
    }

    /// The packet's destination endpoint (see ``sourceEndpoint``).
    public var destinationEndpoint: FlowEndpoint? {
        guard let destinationAddress else { return nil }
        return FlowEndpoint(address: destinationAddress, port: transportPorts.destination)
    }

    /// The canonical bidirectional 5-tuple, or `nil` for non-IP traffic.
    /// Both directions of a conversation produce equal keys.
    public var flowKey: FlowKey? { identity?.key }

    /// The packet's 5-tuple in every form the per-packet views need.
    /// ``FlowEngine`` computes it once per packet and passes it to each view.
    struct Identity {
        let transport: TransportProtocol
        let source: FlowEndpoint
        let destination: FlowEndpoint
        let key: FlowKey
    }

    /// The current packet's ``Identity``, or `nil` for non-IP traffic.
    var identity: Identity? {
        guard let addresses else { return nil }
        let ports = transportPorts
        let source = FlowEndpoint(address: addresses.source, port: ports.source)
        let destination = FlowEndpoint(address: addresses.destination, port: ports.destination)
        // IPv4 names an authentication header here, not the transport in it.
        let transport: TransportProtocol
        if stack.pointee.tcp != nil {
            transport = .tcp
        } else if stack.pointee.udp != nil {
            transport = .udp
        } else if let ipProtocol {
            transport = TransportProtocol(rawValue: ipProtocol.rawValue)
        } else {
            return nil
        }
        return Identity(
            transport: transport, source: source, destination: destination,
            key: FlowKey(transport: transport, between: source, and: destination))
    }

    /// The flow-accounting sample for `FlowTable`, or `nil` for non-IP
    /// traffic (ARP and friends, which flow accounting ignores).
    public var flowPacket: FlowPacket? { identity.flatMap(flowPacket(for:)) }

    func flowPacket(for identity: Identity) -> FlowPacket? {
        guard let timestamp else { return nil }
        let flags = tcpFlags ?? []
        let icmp = stack.pointee.icmpv4.map { (type: $0.type, code: $0.code) }
            ?? stack.pointee.icmpv6.map { (type: $0.type, code: $0.code) }
        return FlowPacket(
            key: identity.key,
            source: identity.source,
            destination: identity.destination,
            transport: identity.transport,
            ipBytes: byteCount,
            payloadBytes: transportPayload.map { $0.count + truncatedPayloadBytes } ?? 0,
            syn: flags.contains(.syn),
            ack: flags.contains(.ack),
            fin: flags.contains(.fin),
            rst: flags.contains(.rst),
            timestamp: timestamp,
            icmpType: icmp?.type,
            icmpCode: icmp?.code,
            ja4t: ja4t,
            ja4ts: ja4ts,
            vlanIDs: stack.pointee.vlan == nil ? [] : vlans.map(\.vlanID),
            tunnel: isTunneled ? tunnelInfo : nil,
            sequence: stack.pointee.tcp?.sequenceNumber)
    }

    /// The per-packet header summary published on the event bus, or `nil`
    /// for non-IP traffic — one more view served by the single decode.
    public func packetSummary(at time: CaptureTime) -> PacketSummary? {
        identity.map { packetSummary(for: $0, at: time) }
    }

    func packetSummary(for identity: Identity, at time: CaptureTime) -> PacketSummary {
        let icmp = stack.pointee.icmpv4.map { (type: $0.type, code: $0.code) }
            ?? stack.pointee.icmpv6.map { (type: $0.type, code: $0.code) }
        return PacketSummary(
            time: time,
            source: identity.source,
            destination: identity.destination,
            transport: identity.transport,
            ttl: ttl,
            tcpFlags: tcpFlags,
            icmpType: icmp?.type,
            icmpCode: icmp?.code,
            byteCount: byteCount,
            payload: ownedData(transportPayload ?? Data()))
    }

    /// The reassembly-relevant facts of a TCP packet, or `nil` when there is
    /// no TCP layer (or no IP layer to key it by).
    public var tcpSegment: TCPSegmentView? { identity.flatMap(tcpSegment(for:)) }

    func tcpSegment(for identity: Identity) -> TCPSegmentView? {
        guard let tcp = stack.pointee.tcp else { return nil }
        return TCPSegmentView(
            key: identity.key,
            source: identity.source,
            destination: identity.destination,
            sequence: tcp.sequenceNumber,
            syn: tcp.syn,
            ack: tcp.ack,
            fin: tcp.fin,
            rst: tcp.rst,
            payload: ownedData(tcp.payload),
            truncatedBytes: truncatedPayloadBytes,
            bytes: byteCount)
    }

    // MARK: - Anomalies

    /// Per-packet protocol anomalies: a decode failure (malformed or
    /// truncated header) and bad IPv4/outer-IPv4/TCP/UDP/ICMP/SCTP/UDPLite/VRRP
    /// checksums. Empty for a clean packet. Computed from the already-decoded
    /// stack — no second decode.
    public var weirds: [Weird] {
        let timestamp = self.timestamp ?? Date(timeIntervalSince1970: 0)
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
        if let failure = stack.pointee.decodeFailure {
            let detail: String
            if let failedLayer = failure.failedLayerType {
                detail = "\(failedLayer.name): \(failure.reason)"
            } else {
                detail = failure.reason
            }
            note(Weird.Name.decodeFailure, detail)
        }

        if let outer = stack.pointee.outerIPv4, !outer.isChecksumValid {
            note(Weird.Name.badIPChecksum, String(format: "outer 0x%04x", outer.headerChecksum))
        }

        if let ipv4, !ipv4.isChecksumValid {
            note(Weird.Name.badIPChecksum, String(format: "0x%04x", ipv4.headerChecksum))
        }

        // Transport checksums, paired with the innermost enclosing IP header.
        // (UDP-over-IPv4's zero "not computed" checksum is treated as valid
        // by SwiftPacket per RFC 768; UDP-over-IPv6 rejects zero per RFC 8200.)
        // It covers the whole datagram, so it cannot be checked from a part.
        if truncatedPayloadBytes == 0, !isFragment, isTransportChecksumValid == false {
            if let tcp = stack.pointee.tcp {
                note(Weird.Name.badTCPChecksum, String(format: "0x%04x", tcp.checksum))
            } else if let udp = stack.pointee.udp {
                note(Weird.Name.badUDPChecksum, String(format: "0x%04x", udp.checksum))
            } else if let icmp = stack.pointee.icmpv4 {
                note(Weird.Name.badICMPChecksum, String(format: "0x%04x", icmp.checksum))
            } else if let icmp6 = stack.pointee.icmpv6 {
                note(Weird.Name.badICMPChecksum, String(format: "0x%04x", icmp6.checksum))
            } else if let sctp = stack.pointee.layer(SCTP.self) {
                note(Weird.Name.badSCTPChecksum, String(format: "0x%08x", sctp.checksum))
            } else if let udpLite = stack.pointee.layer(UDPLite.self) {
                note(Weird.Name.badUDPChecksum, String(format: "0x%04x", udpLite.checksum))
            } else if let vrrp = stack.pointee.layer(VRRP.self) {
                note(Weird.Name.badVRRPChecksum, String(format: "0x%04x", vrrp.checksum))
            }
        }

        return weirds
    }

    /// Whether the transport checksum (TCP, UDP, UDP-Lite, ICMPv4, ICMPv6,
    /// VRRP, or SCTP CRC-32C) is correct, pairing the decoded transport with
    /// its innermost enclosing IP addresses; `nil` when there is no checksummed
    /// transport over a recognized IP layer.
    public var isTransportChecksumValid: Bool? {
        stack.pointee.isTransportChecksumValid
    }
}

/// A `DecodedStack` with an address of its own.
private final class StackStorage {
    let stack: UnsafeMutablePointer<DecodedStack>

    init() {
        stack = .allocate(capacity: 1)
        stack.initialize(to: DecodedStack())
    }

    deinit {
        stack.deinitialize(count: 1)
        stack.deallocate()
    }
}

extension IPAddress {
    init(_ address: IPv4Address) { self.init(ipv4: address.rawValue) }
    init(_ address: IPv6Address) { self.init(ipv6High: address.high, low: address.low) }
}
