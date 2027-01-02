import Foundation

/// Something that happened to a tunnel: a connection, or a pair of hosts, that
/// carries the packets of other connections.
public struct TunnelEvent: Sendable, Equatable, Codable {
    public enum Kind: String, Sendable, Codable, CaseIterable {
        case vxlan, geneve, gre, gtpv1, teredo, l2tp, etherIP = "etherip"
        /// One IP packet directly in another.
        case ip
        /// A proxy that connects its clients to other servers.
        case socks, http

        /// The name of a UDP connection that is such a tunnel, in
        /// ``Flow/service``. `nil` if it is none of its own.
        var service: String? {
            switch self {
            case .vxlan, .geneve, .gtpv1, .teredo, .l2tp: rawValue
            default: nil
            }
        }
    }

    public enum Action: String, Sendable, Codable, CaseIterable {
        /// The first packet of another connection was in it.
        case discover
        /// The connection that is the tunnel ended, or the capture did.
        case close
        /// Nothing was in it for ``FlowEngine/Configuration/tunnelTimeout``.
        case expire
    }

    public let time: CaptureTime
    public let action: Action
    public let kind: Kind
    /// That of the connection which is the tunnel, or of the pair of hosts. All
    /// flows inside name it in ``Flow/tunnelParents``. `nil` for a proxy, whose
    /// connections count as one tunnel for each client.
    public let uid: String?
    /// Where the tunnel starts. The port is 0 for a pair of hosts and for the
    /// client of a proxy.
    public let originator: FlowEndpoint
    public let responder: FlowEndpoint
    /// UDP or TCP, or the protocol number in the IP header of a pair of hosts.
    public let transport: TransportProtocol
    /// The UID of the tunnel around this one.
    public let parent: String?

    public init(
        time: CaptureTime, action: Action, kind: Kind, uid: String?, originator: FlowEndpoint,
        responder: FlowEndpoint, transport: TransportProtocol, parent: String? = nil
    ) {
        self.time = time
        self.action = action
        self.kind = kind
        self.uid = uid
        self.originator = originator
        self.responder = responder
        self.transport = transport
        self.parent = parent
    }

    func ending(_ action: Action, at time: CaptureTime) -> TunnelEvent {
        TunnelEvent(
            time: time, action: action, kind: kind, uid: uid, originator: originator, responder: responder,
            transport: transport, parent: parent)
    }
}
