import Foundation

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

// Candidate to migrate down into SwiftPacket: everything here is a pure
// function of address bytes and a 5-tuple (design principle: pure-function
// helpers live as low as possible). SwiftPacket's
// `ConnectionKey.communityID(proto:seed:)` covers the TCP/UDP case; this
// implementation adds the spec's ICMP type/code folding and the portless
// form, and works on SwiftFlow's neutral types.

/// Computes the Community ID flow hash (v1) — a deterministic 5-tuple
/// fingerprint that Zeek, Suricata, and other tools all produce identically,
/// so a flow can be correlated across them. The two endpoints are ordered
/// canonically, so both directions hash the same.
///
/// Format: `1:` + base64(SHA1(seed ‖ addrs ‖ proto ‖ 0 ‖ ports)), per the
/// [corelight/community-id-spec](https://github.com/corelight/community-id-spec).
/// ICMP and ICMPv6 get the spec's special-casing: the message type and its
/// reply counterpart stand in for ports (so an echo request and its reply
/// fold to one ID), and unpaired message types hash one-way.
public enum CommunityID {
    /// Returns the Community ID for a flow, or `nil` when the two addresses
    /// are not the same family.
    ///
    /// Ports participate only for port-bearing transports (TCP, UDP, SCTP,
    /// UDP-Lite); ICMP folds type/code into the port slots per the spec; any
    /// other protocol hashes the portless form.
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
        if transport.isICMP, let icmpType {
            let folded = icmpPortEquivalents(
                type: icmpType, code: icmpCode ?? 0, isICMPv6: transport == .icmpv6)
            return hash(
                proto: transport.rawValue,
                sourceAddress: source.address, sourcePort: folded.source,
                destinationAddress: destination.address, destinationPort: folded.destination,
                oneWay: folded.isOneWay, seed: seed)
        }
        if transport.carriesPorts {
            return hash(
                proto: transport.rawValue,
                sourceAddress: source.address, sourcePort: source.port,
                destinationAddress: destination.address, destinationPort: destination.port,
                oneWay: false, seed: seed)
        }
        return hash(
            proto: transport.rawValue,
            sourceAddress: source.address, sourcePort: nil,
            destinationAddress: destination.address, destinationPort: nil,
            oneWay: false, seed: seed)
    }

    /// The port-slot mapping the spec assigns ICMP messages: paired message
    /// types (echo request ↔ echo reply, timestamp ↔ timestamp reply, …) use
    /// (type, counterpart) so both directions fold to one ID; unpaired types
    /// use (type, code) and hash one-way (no endpoint reordering).
    public static func icmpPortEquivalents(
        type: UInt8, code: UInt8, isICMPv6: Bool
    ) -> (source: UInt16, destination: UInt16, isOneWay: Bool) {
        let counterparts: [UInt8: UInt8] =
            isICMPv6
            ? [
                128: 129, 129: 128,  // echo request / reply
                130: 131, 131: 130,  // MLD listener query / report
                133: 134, 134: 133,  // router solicitation / advertisement
                135: 136, 136: 135,  // neighbor solicitation / advertisement
                139: 140, 140: 139,  // node information query / response
                144: 145, 145: 144,  // home agent address discovery request / reply
                146: 147, 147: 146,  // mobile prefix solicitation / advertisement
            ]
            : [
                8: 0, 0: 8,  // echo request / reply
                13: 14, 14: 13,  // timestamp / reply
                15: 16, 16: 15,  // information request / reply
                9: 10, 10: 9,  // router advertisement / solicitation
                17: 18, 18: 17,  // address mask request / reply
            ]
        if let counterpart = counterparts[type] {
            return (UInt16(type), UInt16(counterpart), false)
        }
        return (UInt16(type), UInt16(code), true)
    }

    /// The raw v1 hash. `oneWay` skips the canonical endpoint ordering (used
    /// for unpaired ICMP messages, which have no folding counterpart).
    /// Returns `nil` for mixed address families.
    static func hash(
        proto: UInt8,
        sourceAddress: IPAddress, sourcePort: UInt16?,
        destinationAddress: IPAddress, destinationPort: UInt16?,
        oneWay: Bool,
        seed: UInt16
    ) -> String? {
        guard sourceAddress.isIPv6 == destinationAddress.isIPv6 else { return nil }

        var sourceFirst = true
        if !oneWay {
            if destinationAddress < sourceAddress {
                sourceFirst = false
            } else if sourceAddress == destinationAddress, let s = sourcePort, let d = destinationPort, d < s {
                sourceFirst = false
            }
        }

        let (aAddr, aPort, bAddr, bPort) =
            sourceFirst
            ? (sourceAddress, sourcePort, destinationAddress, destinationPort)
            : (destinationAddress, destinationPort, sourceAddress, sourcePort)

        var material: [UInt8] = []
        material.reserveCapacity(2 + aAddr.bytes.count * 2 + 2 + 4)
        material.append(UInt8(seed >> 8))
        material.append(UInt8(seed & 0xFF))
        material.append(contentsOf: aAddr.bytes)
        material.append(contentsOf: bAddr.bytes)
        material.append(proto)
        material.append(0)  // padding byte
        if let aPort, let bPort {
            material.append(UInt8(aPort >> 8))
            material.append(UInt8(aPort & 0xFF))
            material.append(UInt8(bPort >> 8))
            material.append(UInt8(bPort & 0xFF))
        }

        let digest = Insecure.SHA1.hash(data: Data(material))
        return "1:" + Data(digest).base64EncodedString()
    }
}
