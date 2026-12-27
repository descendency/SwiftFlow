import Foundation
import SwiftPacketCore

/// Computes the Community ID flow hash (v1) — a deterministic 5-tuple
/// fingerprint that Zeek, Suricata, and other tools all produce identically,
/// so a flow can be correlated across them. The two endpoints are ordered
/// canonically, so both directions hash the same.
///
/// Format: `1:` + base64(SHA1(seed ‖ addrs ‖ proto ‖ 0 ‖ ports)), per the
/// [corelight/community-id-spec](https://github.com/corelight/community-id-spec).
/// Delegates the pure hashing and ICMP type/code folding to
/// `SwiftPacketCore.CommunityID` while exposing SwiftFlow's neutral
/// `TransportProtocol` / `FlowEndpoint` API.
public enum CommunityID {
    /// Returns the Community ID for a flow, or `nil` when the two addresses
    /// are not the same family.
    ///
    /// Ports participate for port-bearing transports (TCP, UDP, SCTP); ICMP
    /// and ICMPv6 fold type/code into the port slots per the Corelight spec;
    /// any other protocol hashes the portless form.
    ///
    /// - Parameters:
    ///   - icmpType: the ICMP message type, when `transport` is ICMP/ICMPv6.
    ///   - icmpCode: the ICMP message code, ditto.
    public static func compute(
        transport: TransportProtocol,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        icmpType: UInt8? = nil,
        icmpCode: UInt8? = nil,
        seed: UInt16 = 0
    ) -> String? {
        SwiftPacketCore.CommunityID.compute(
            proto: IPProtocol(rawValue: transport.rawValue),
            sourceIP: source.address.bytes,
            destinationIP: destination.address.bytes,
            sourcePort: transport.carriesPorts ? source.port : nil,
            destinationPort: transport.carriesPorts ? destination.port : nil,
            icmpType: icmpType,
            icmpCode: icmpCode,
            seed: seed
        )
    }

    /// The port-slot mapping the spec assigns ICMP messages: paired message
    /// types (echo request ↔ echo reply, timestamp ↔ timestamp reply, …) use
    /// (type, counterpart) so both directions fold to one ID; unpaired types
    /// use (type, code) and hash one-way (no endpoint reordering).
    public static func icmpPortEquivalents(
        type: UInt8, code: UInt8, isICMPv6: Bool
    ) -> (source: UInt16, destination: UInt16, isOneWay: Bool) {
        SwiftPacketCore.CommunityID.icmpPortEquivalents(
            type: type, code: code, isICMPv6: isICMPv6)
    }
}
