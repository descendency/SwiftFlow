import Foundation

/// Zeek's `conn_state` vocabulary — the one-token summary of how a
/// connection's handshake and teardown went. Raw values are the exact
/// `conn.log` spellings so renderers emit them verbatim.
public enum ConnState: String, Sendable, Codable, Hashable, CaseIterable {
    /// Connection attempt seen, no reply (or a UDP flow with no response).
    case attempted = "S0"
    /// Established, not closed.
    case established = "S1"
    /// Established; only the originator closed its side.
    case closedByOriginator = "S2"
    /// Established; only the responder closed its side.
    case closedByResponder = "S3"
    /// Normal establishment and termination (or a UDP flow with a reply).
    case finished = "SF"
    /// Connection attempt rejected (SYN answered by RST).
    case rejected = "REJ"
    /// Connection reset by the originator.
    case resetByOriginator = "RSTO"
    /// Originator sent a SYN and then a RST without ever seeing a SYN-ACK.
    case resetBeforeEstablished = "RSTOS0"
    /// Connection reset by the responder.
    case resetByResponder = "RSTR"
    /// Originator sent a SYN and later a FIN, but the responder never
    /// answered with a SYN-ACK ("half-open" close).
    case halfOpenClose = "SH"
    /// The responder sent a SYN-ACK and later a FIN, and the originator nothing.
    case halfOpenCloseByResponder = "SHR"
    /// The responder sent a SYN-ACK and then a RST, and the originator nothing.
    case resetWithoutOriginator = "RSTRH"
    /// No handshake seen — midstream traffic.
    case other = "OTH"
}

/// Outer-header provenance for a tunneled flow (VXLAN, GRE, Geneve, GTPv1,
/// L2TP, Teredo, EtherIP, ERSPAN, 6in4, 4in6, IP-in-IP). Neutral value type with no
/// SwiftPacket dependency.
public struct TunnelInfo: Sendable, Equatable, Codable, Hashable {
    /// Encapsulation protocol name (e.g. `"VXLAN"`, `"GRE"`, `"6in4"`, `"IP-in-IP"`).
    public let encapsulation: String
    /// Outer tunnel source IP seen on the first packet of the inner flow.
    public let outerOriginator: IPAddress
    /// Outer tunnel destination IP seen on the first packet of the inner flow.
    public let outerResponder: IPAddress
    /// Outer IPv4 TTL or IPv6 hop limit, if present.
    public let outerTTL: UInt8?

    public init(
        encapsulation: String,
        outerOriginator: IPAddress,
        outerResponder: IPAddress,
        outerTTL: UInt8? = nil
    ) {
        self.encapsulation = encapsulation
        self.outerOriginator = outerOriginator
        self.outerResponder = outerResponder
        self.outerTTL = outerTTL
    }
}

/// One completed (closed, expired, or flushed) bidirectional connection —
/// SwiftFlow's neutral counterpart of a Zeek `conn.log` record. Carries no
/// SwiftPacket types, so consumers of flow events never import the capture
/// stack.
public struct Flow: Sendable, Equatable, Codable {
    /// When the flow's first packet was seen.
    public let start: Date
    /// A stable Zeek-style identifier (`C` + 17 base62 characters) shared by
    /// every record derived from this connection.
    public let uid: String
    /// The side that sent the first packet we saw (the SYN, typically).
    public let originator: FlowEndpoint
    public let responder: FlowEndpoint
    public let transport: TransportProtocol
    /// The application protocol (`http`, `ssl`, `dns`, …): analyzer-derived
    /// when available, otherwise a port heuristic. A connection that changes
    /// its protocol or carries another inside has all of them in the order in
    /// which they were recognized, as in `smtp,ssl`. See ``services``.
    public let service: String?
    /// Seconds between the first and last packet.
    public let duration: TimeInterval

    /// L4 payload bytes of the originator's packets, with retransmissions.
    public let originatorBytes: Int
    public let responderBytes: Int
    public let originatorPackets: Int
    public let responderPackets: Int
    /// On-wire frame bytes, per direction.
    public let originatorIPBytes: Int
    public let responderIPBytes: Int
    /// Bytes of the IP packets, per direction, without link-layer headers or
    /// padding. Nil in records that were stored by older versions.
    public let originatorDatagramBytes: Int?
    public let responderDatagramBytes: Int?

    /// Payload bytes per direction according to the TCP sequence numbers: a
    /// retransmitted byte counts once, and a byte missing from the capture
    /// still counts. Zeek's `orig_bytes` and `resp_bytes`. Nil for other
    /// transports, and in records that were stored by older versions.
    public let originatorStreamBytes: Int?
    public let responderStreamBytes: Int?
    /// Payload bytes of both directions that were sent but never captured.
    /// Zeek's `missed_bytes`.
    public let missedBytes: Int?

    public let state: ConnState
    /// The Zeek history string (one letter per first-seen packet kind:
    /// `S` SYN, `H` SYN-ACK, `A` ACK, `D` data, `F` FIN, `R` RST — uppercase
    /// from the originator, lowercase from the responder).
    public let history: String
    /// The Community ID v1 flow hash, for cross-tool correlation.
    public let communityID: String?

    /// ICMP message type/code from the flow's first packet; nil for other
    /// transports. Zeek convention reports these in the port columns — see
    /// ``reportedOriginatorPort`` / ``reportedResponderPort``.
    public let icmpType: UInt8?
    public let icmpCode: UInt8?

    /// FoxIO JA4T TCP client SYN fingerprint, if a SYN was observed.
    public let ja4t: String?
    /// FoxIO JA4TS TCP server SYN-ACK fingerprint, if a SYN-ACK was observed.
    public let ja4ts: String?
    /// FoxIO JA4SSH sliding-window fingerprints collected for SSH flows.
    public let ja4ssh: [String]
    /// 802.1Q / 802.1ad VLAN IDs seen on the flow, outermost first.
    public let vlanIDs: [UInt16]
    /// Outer tunnel header provenance, if the flow was encapsulated.
    public let tunnel: TunnelInfo?

    /// What analyzers learned about the whole connection, such as the error
    /// that closed it. The names start with the protocol, as in `quic.close`.
    /// `nil` if there is nothing.
    public var details: ProtocolDetails?

    /// The UIDs of the tunnels that the flow's packets were directly in, in the
    /// order in which they were seen. Zeek's `tunnel_parents`. `nil` if there
    /// was none. Each is that of another flow, or of a ``TunnelEvent`` for a
    /// tunnel between two hosts without ports.
    public var tunnelParents: [String]?

    /// The most recent JA4SSH window fingerprint, if any.
    public var latestJA4SSH: String? { ja4ssh.last }

    /// The originator port as monitoring logs report it: the real port for
    /// port-bearing transports, the ICMP message *type* for ICMP.
    public var reportedOriginatorPort: UInt16 {
        icmpType.map(UInt16.init) ?? originator.port
    }

    /// The responder port as monitoring logs report it: the real port for
    /// port-bearing transports, the ICMP message *code* for ICMP.
    public var reportedResponderPort: UInt16 {
        icmpCode.map(UInt16.init) ?? responder.port
    }

    /// The names in ``service``.
    public var services: [String] { service?.split(separator: ",").map(String.init) ?? [] }

    /// `list` with `name` at its end, unless it has it.
    static func services(_ list: String?, adding name: String) -> String {
        guard let list, list != name else { return name }
        return list.split(separator: ",").contains { $0 == name } ? list : list + "," + name
    }

    func withService(_ newService: String) -> Flow {
        var flow = Flow(
            start: start,
            uid: uid,
            originator: originator,
            responder: responder,
            transport: transport,
            service: newService,
            duration: duration,
            originatorBytes: originatorBytes,
            responderBytes: responderBytes,
            originatorPackets: originatorPackets,
            responderPackets: responderPackets,
            originatorIPBytes: originatorIPBytes,
            responderIPBytes: responderIPBytes,
            state: state,
            history: history,
            communityID: communityID,
            icmpType: icmpType,
            icmpCode: icmpCode,
            ja4t: ja4t,
            ja4ts: ja4ts,
            ja4ssh: ja4ssh,
            vlanIDs: vlanIDs,
            tunnel: tunnel,
            originatorDatagramBytes: originatorDatagramBytes,
            responderDatagramBytes: responderDatagramBytes,
            originatorStreamBytes: originatorStreamBytes,
            responderStreamBytes: responderStreamBytes,
            missedBytes: missedBytes
        )
        (flow.details, flow.tunnelParents) = (details, tunnelParents)
        return flow
    }

    func withJA4SSH(_ fingerprints: [String]) -> Flow {
        var flow = Flow(
            start: start,
            uid: uid,
            originator: originator,
            responder: responder,
            transport: transport,
            service: service,
            duration: duration,
            originatorBytes: originatorBytes,
            responderBytes: responderBytes,
            originatorPackets: originatorPackets,
            responderPackets: responderPackets,
            originatorIPBytes: originatorIPBytes,
            responderIPBytes: responderIPBytes,
            state: state,
            history: history,
            communityID: communityID,
            icmpType: icmpType,
            icmpCode: icmpCode,
            ja4t: ja4t,
            ja4ts: ja4ts,
            ja4ssh: fingerprints,
            vlanIDs: vlanIDs,
            tunnel: tunnel,
            originatorDatagramBytes: originatorDatagramBytes,
            responderDatagramBytes: responderDatagramBytes,
            originatorStreamBytes: originatorStreamBytes,
            responderStreamBytes: responderStreamBytes,
            missedBytes: missedBytes
        )
        (flow.details, flow.tunnelParents) = (details, tunnelParents)
        return flow
    }

    public init(
        start: Date,
        uid: String,
        originator: FlowEndpoint,
        responder: FlowEndpoint,
        transport: TransportProtocol,
        service: String?,
        duration: TimeInterval,
        originatorBytes: Int,
        responderBytes: Int,
        originatorPackets: Int,
        responderPackets: Int,
        originatorIPBytes: Int,
        responderIPBytes: Int,
        state: ConnState,
        history: String,
        communityID: String? = nil,
        icmpType: UInt8? = nil,
        icmpCode: UInt8? = nil,
        ja4t: String? = nil,
        ja4ts: String? = nil,
        ja4ssh: [String] = [],
        vlanIDs: [UInt16] = [],
        tunnel: TunnelInfo? = nil,
        originatorDatagramBytes: Int? = nil,
        responderDatagramBytes: Int? = nil,
        originatorStreamBytes: Int? = nil,
        responderStreamBytes: Int? = nil,
        missedBytes: Int? = nil
    ) {
        self.start = start
        self.uid = uid
        self.originator = originator
        self.responder = responder
        self.transport = transport
        self.service = service
        self.duration = duration
        self.originatorBytes = originatorBytes
        self.responderBytes = responderBytes
        self.originatorPackets = originatorPackets
        self.responderPackets = responderPackets
        self.originatorIPBytes = originatorIPBytes
        self.responderIPBytes = responderIPBytes
        self.state = state
        self.history = history
        self.communityID = communityID
        self.icmpType = icmpType
        self.icmpCode = icmpCode
        self.ja4t = ja4t
        self.ja4ts = ja4ts
        self.ja4ssh = ja4ssh
        self.vlanIDs = vlanIDs
        self.tunnel = tunnel
        self.originatorDatagramBytes = originatorDatagramBytes
        self.responderDatagramBytes = responderDatagramBytes
        self.originatorStreamBytes = originatorStreamBytes
        self.responderStreamBytes = responderStreamBytes
        self.missedBytes = missedBytes
    }
}
