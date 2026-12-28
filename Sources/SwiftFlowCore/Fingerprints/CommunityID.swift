import Foundation
import SwiftPacketCore

/// Computes the Community ID flow hash (v1) — a deterministic 5-tuple
/// fingerprint that Zeek, Suricata, and other tools all produce identically,
/// so a flow can be correlated across them. The two endpoints are ordered
/// canonically, so both directions hash the same.
///
/// Format: `1:` + base64(SHA1(seed ‖ addrs ‖ proto ‖ 0 ‖ ports)), per the
/// [corelight/community-id-spec](https://github.com/corelight/community-id-spec).
/// Every flow record and transaction carries one, so the hash is computed here
/// in a single pass over values already in registers; a general-purpose SHA-1
/// spends most of its time setting up. ICMP folding is `SwiftPacketCore`'s.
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
        guard source.address.isIPv6 == destination.address.isIPv6 else { return nil }

        var ports: (UInt16, UInt16)?
        var isOneWay = false
        if transport.isICMP, let icmpType {
            let folded = icmpPortEquivalents(
                type: icmpType, code: icmpCode ?? 0, isICMPv6: transport == .icmpv6)
            ports = (folded.source, folded.destination)
            isOneWay = folded.isOneWay
        } else if transport == .tcp || transport == .udp || transport == .sctp {
            ports = (source.port, destination.port)
        }

        var first = (source.address, ports?.0 ?? 0)
        var second = (destination.address, ports?.1 ?? 0)
        if !isOneWay, second < first { swap(&first, &second) }

        // At most 2 + 16 + 16 + 1 + 1 + 4 bytes: always one SHA-1 block.
        var block = SHA1Block()
        block.append(seed)
        block.append(first.0)
        block.append(second.0)
        block.append(transport.rawValue)
        block.append(0 as UInt8)
        if ports != nil {
            block.append(first.1)
            block.append(second.1)
        }
        return "1:" + base64(block.digest())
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

    private static func base64(_ digest: SHA1Block.Digest) -> String {
        let alphabet: StaticString =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        let words = digest
        return String(unsafeUninitializedCapacity: 28) { out in
            withUnsafeBytes(of: words) { raw in
                var count = 0
                for start in stride(from: 0, to: 20, by: 3) {
                    let group =
                        UInt32(raw[start]) << 16
                        | UInt32(start + 1 < 20 ? raw[start + 1] : 0) << 8
                        | UInt32(start + 2 < 20 ? raw[start + 2] : 0)
                    for shift in [18, 12, 6, 0] as [UInt32] {
                        out[count] = alphabet.utf8Start[Int(group >> shift & 63)]
                        count += 1
                    }
                }
                out[27] = 0x3D  // twenty bytes leave one short
            }
            return 28
        }
    }
}

/// SHA-1 of a message that fits one block (55 bytes or fewer).
struct SHA1Block {
    /// The five digest words, in memory as the digest's bytes.
    typealias Digest = (UInt32, UInt32, UInt32, UInt32, UInt32)

    /// The message so far, as big-endian words.
    private var words = (
        UInt64(0), UInt64(0), UInt64(0), UInt64(0), UInt64(0), UInt64(0), UInt64(0), UInt64(0)
    )
    private(set) var count = 0

    mutating func append(_ byte: UInt8) {
        precondition(count < 55)
        withUnsafeMutableBytes(of: &words) { $0[count] = byte }
        count += 1
    }

    mutating func append(_ value: UInt16) {
        append(UInt8(truncatingIfNeeded: value >> 8))
        append(UInt8(truncatingIfNeeded: value))
    }

    mutating func append(_ address: IPAddress) {
        precondition(count <= 55 - 16)
        let start = count
        count += withUnsafeMutableBytes(of: &words) {
            address.write(to: UnsafeMutableRawBufferPointer(rebasing: $0[start...]))
        }
    }

    func digest() -> Digest {
        var message = words
        return withUnsafeMutableBytes(of: &message) { block -> Digest in
            block[count] = 0x80
            block.storeBytes(of: UInt64(count * 8).bigEndian, toByteOffset: 56, as: UInt64.self)
            let w = block.bindMemory(to: UInt32.self)
            for index in 0..<16 { w[index] = UInt32(bigEndian: w[index]) }

            var a: UInt32 = 0x6745_2301, b: UInt32 = 0xEFCD_AB89, c: UInt32 = 0x98BA_DCFE
            var d: UInt32 = 0x1032_5476, e: UInt32 = 0xC3D2_E1F0
            func rotate(_ value: UInt32, _ bits: UInt32) -> UInt32 {
                value &<< bits | value &>> (32 &- bits)
            }
            for round in 0..<80 {
                let slot = round & 15
                if round >= 16 {
                    w[slot] = rotate(
                        w[(slot &+ 13) & 15] ^ w[(slot &+ 8) & 15] ^ w[(slot &+ 2) & 15] ^ w[slot], 1)
                }
                let mix: UInt32
                let constant: UInt32
                switch round {
                case 0..<20: (mix, constant) = (b & c | ~b & d, 0x5A82_7999)
                case 20..<40: (mix, constant) = (b ^ c ^ d, 0x6ED9_EBA1)
                case 40..<60: (mix, constant) = (b & c | b & d | c & d, 0x8F1B_BCDC)
                default: (mix, constant) = (b ^ c ^ d, 0xCA62_C1D6)
                }
                let next = rotate(a, 5) &+ mix &+ e &+ constant &+ w[slot]
                e = d
                d = c
                c = rotate(b, 30)
                b = a
                a = next
            }
            return (
                (0x6745_2301 &+ a).bigEndian, (0xEFCD_AB89 &+ b).bigEndian,
                (0x98BA_DCFE &+ c).bigEndian, (0x1032_5476 &+ d).bigEndian,
                (0xC3D2_E1F0 &+ e).bigEndian
            )
        }
    }
}
