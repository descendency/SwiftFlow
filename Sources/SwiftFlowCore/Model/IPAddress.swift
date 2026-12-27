import Foundation

/// An IPv4 or IPv6 address as raw network-order bytes — SwiftFlow's neutral
/// address type, carried by every public event so consumers never inherit the
/// capture stack's types (design principle: neutral value types at the
/// boundary).
///
/// Storing bytes rather than strings keeps hashing exact (Community ID and
/// flow keys need the wire bytes) and makes rendering a pure function: no
/// `inet_pton` round-trips, no C interop, identical behavior on macOS and
/// Linux.
public enum IPAddress: Hashable, Sendable {
    /// An IPv4 address; the payload is always exactly 4 bytes.
    case v4([UInt8])
    /// An IPv6 address; the payload is always exactly 16 bytes.
    case v6([UInt8])

    /// The raw network-order bytes (4 for IPv4, 16 for IPv6).
    public var bytes: [UInt8] {
        switch self {
        case .v4(let bytes), .v6(let bytes): return bytes
        }
    }

    public var isIPv6: Bool {
        if case .v6 = self { return true }
        return false
    }

    /// Builds an address from raw bytes, inferring the family from the count
    /// (4 → IPv4, 16 → IPv6); any other length is rejected.
    public init?(bytes: some Sequence<UInt8>) {
        let bytes = Array(bytes)
        switch bytes.count {
        case 4: self = .v4(bytes)
        case 16: self = .v6(bytes)
        default: return nil
        }
    }
}

// MARK: - Hashing

extension IPAddress {
    /// Feeds the address to the hasher as whole integers. Flow keys hash two
    /// addresses several times per packet, and the synthesized version makes
    /// one hasher call per byte.
    public func hash(into hasher: inout Hasher) {
        bytes.withUnsafeBytes { raw in
            switch raw.count {
            case 4:
                hasher.combine(raw.loadUnaligned(as: UInt32.self))
            case 16:
                hasher.combine(raw.loadUnaligned(as: UInt64.self))
                hasher.combine(raw.loadUnaligned(fromByteOffset: 8, as: UInt64.self))
            default:
                hasher.combine(bytes: raw)
            }
        }
    }
}

// MARK: - Ordering

extension IPAddress: Comparable {
    /// Byte-lexicographic ordering with IPv4 before IPv6 (shorter addresses
    /// first) — the same rule SwiftPacket's `Endpoint` uses to canonicalize
    /// flows, so both layers agree on which endpoint is "lower".
    public static func < (lhs: IPAddress, rhs: IPAddress) -> Bool {
        let a = lhs.bytes, b = rhs.bytes
        if a.count != b.count { return a.count < b.count }
        for index in a.indices where a[index] != b[index] { return a[index] < b[index] }
        return false
    }
}

// MARK: - Text round-trips

extension IPAddress: CustomStringConvertible, LosslessStringConvertible {
    /// Parses a dotted-quad IPv4 or RFC 4291 IPv6 literal (including `::`
    /// compression and embedded IPv4 like `::ffff:10.0.0.2`).
    public init?(_ description: String) {
        if let v4 = Self.parseIPv4(description) {
            self = .v4(v4)
        } else if let v6 = Self.parseIPv6(description) {
            self = .v6(v6)
        } else {
            return nil
        }
    }

    /// Dotted-quad for IPv4; canonical RFC 5952 text for IPv6 (lowercase hex,
    /// no leading zeros, longest zero run compressed to `::`).
    public var description: String {
        switch self {
        case .v4(let b):
            return b.map(String.init).joined(separator: ".")
        case .v6(let b):
            return Self.formatIPv6(b)
        }
    }

    private static func parseIPv4(_ text: some StringProtocol) -> [UInt8]? {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(4)
        for part in parts {
            guard !part.isEmpty, part.count <= 3,
                part.utf8.allSatisfy({ (0x30...0x39).contains($0) }),
                let value = UInt8(part)
            else { return nil }
            bytes.append(value)
        }
        return bytes
    }

    private static func parseIPv6(_ text: String) -> [UInt8]? {
        // Split on the (at most one) `::` compression marker.
        let halves = text.components(separatedBy: "::")
        guard halves.count <= 2 else { return nil }

        func groups(_ half: String) -> [String] {
            half.isEmpty ? [] : half.components(separatedBy: ":")
        }
        var head = groups(halves[0])
        var tail = halves.count == 2 ? groups(halves[1]) : []

        // An embedded IPv4 suffix ("::ffff:10.0.0.2") occupies two groups.
        var v4Suffix: [UInt8]?
        let candidate = tail.last ?? (halves.count == 1 ? head.last : nil)
        if let candidate, candidate.contains(".") {
            guard let v4 = parseIPv4(candidate) else { return nil }
            v4Suffix = v4
            if !tail.isEmpty { tail.removeLast() } else { head.removeLast() }
        }

        func parseGroups(_ parts: [String]) -> [UInt16]? {
            var out: [UInt16] = []
            out.reserveCapacity(parts.count)
            for part in parts {
                guard (1...4).contains(part.count),
                    part.utf8.allSatisfy({
                        (0x30...0x39).contains($0)
                            || (0x41...0x46).contains($0)
                            || (0x61...0x66).contains($0)
                    }),
                    let value = UInt16(part, radix: 16)
                else { return nil }
                out.append(value)
            }
            return out
        }
        guard let headGroups = parseGroups(head), let tailGroups = parseGroups(tail)
        else { return nil }

        let v4Groups = v4Suffix == nil ? 0 : 2
        let present = headGroups.count + tailGroups.count + v4Groups
        // Without `::` all 8 groups must be present; with it, fewer.
        if halves.count == 1 {
            guard present == 8 else { return nil }
        } else {
            guard present < 8 else { return nil }
        }

        let groups16 = headGroups + [UInt16](repeating: 0, count: 8 - present) + tailGroups

        var bytes: [UInt8] = []
        for group in groups16 {
            bytes.append(UInt8(group >> 8))
            bytes.append(UInt8(group & 0xFF))
        }
        if let v4Suffix { bytes.append(contentsOf: v4Suffix) }
        guard bytes.count == 16 else { return nil }
        return bytes
    }

    /// RFC 5952 canonical form: lowercase hex, no leading zeros, the longest
    /// run of two-or-more zero groups compressed to `::` (leftmost on ties).
    private static func formatIPv6(_ bytes: [UInt8]) -> String {
        var groups: [UInt16] = []
        groups.reserveCapacity(8)
        for i in stride(from: 0, to: 16, by: 2) {
            groups.append(UInt16(bytes[i]) << 8 | UInt16(bytes[i + 1]))
        }

        // Find the longest run of zero groups (length >= 2).
        var bestStart = -1, bestLength = 0
        var start = -1, length = 0
        for (index, group) in groups.enumerated() {
            if group == 0 {
                if start < 0 { start = index }
                length += 1
                if length > bestLength { bestStart = start; bestLength = length }
            } else {
                start = -1
                length = 0
            }
        }
        if bestLength < 2 { bestStart = -1 }

        var parts: [String] = []
        var index = 0
        while index < 8 {
            if index == bestStart {
                parts.append("")
                if index == 0 { parts.append("") }  // leading "::"
                index += bestLength
                if index == 8 { parts.append("") }  // trailing "::"
                continue
            }
            parts.append(String(groups[index], radix: 16))
            index += 1
        }
        return parts.joined(separator: ":")
    }
}

// MARK: - Codable (as the string form, for readable logs)

extension IPAddress: Codable {
    public init(from decoder: any Decoder) throws {
        let text = try decoder.singleValueContainer().decode(String.self)
        guard let address = IPAddress(text) else {
            throw DecodingError.dataCorrupted(
                DecodingError.Context(
                    codingPath: decoder.codingPath,
                    debugDescription: "not an IP address: \(text)"))
        }
        self = address
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(description)
    }
}
