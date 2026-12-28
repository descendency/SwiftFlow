import Foundation

/// An IPv4 or IPv6 address — SwiftFlow's neutral address type, carried by every
/// public event so consumers never inherit the capture stack's types (design
/// principle: neutral value types at the boundary).
///
/// Stored inline as integers in network bit order. Every packet makes several
/// addresses and copies them into keys, samples, and events, so none of that
/// may allocate or count references. Hashing and ordering stay exact, and
/// rendering is a pure function: no `inet_pton` round-trips, no C interop,
/// identical behavior on macOS and Linux.
public struct IPAddress: Hashable, Sendable {
    /// Bytes 0–7 of an IPv6 address; zero for IPv4.
    let high: UInt64
    /// Bytes 8–15 of an IPv6 address, or the four bytes of an IPv4 one.
    let low: UInt64
    public let isIPv6: Bool

    init(ipv4 value: UInt32) {
        high = 0
        low = UInt64(value)
        isIPv6 = false
    }

    init(ipv6High high: UInt64, low: UInt64) {
        self.high = high
        self.low = low
        isIPv6 = true
    }

    /// An IPv4 address from its four network-order bytes.
    ///
    /// - Precondition: `bytes` holds exactly 4 bytes. Use ``init(bytes:)`` for
    ///   input of unknown length.
    public static func v4(_ bytes: [UInt8]) -> IPAddress {
        precondition(bytes.count == 4, "an IPv4 address has 4 bytes")
        return IPAddress(bytes: bytes)!
    }

    /// An IPv6 address from its sixteen network-order bytes.
    ///
    /// - Precondition: `bytes` holds exactly 16 bytes. Use ``init(bytes:)`` for
    ///   input of unknown length.
    public static func v6(_ bytes: [UInt8]) -> IPAddress {
        precondition(bytes.count == 16, "an IPv6 address has 16 bytes")
        return IPAddress(bytes: bytes)!
    }

    /// The raw network-order bytes (4 for IPv4, 16 for IPv6).
    public var bytes: [UInt8] {
        [UInt8](unsafeUninitializedCapacity: isIPv6 ? 16 : 4) { buffer, count in
            count = write(to: UnsafeMutableRawBufferPointer(buffer))
        }
    }

    /// Writes ``bytes`` to the start of `buffer` and returns how many.
    func write(to buffer: UnsafeMutableRawBufferPointer) -> Int {
        guard isIPv6 else {
            buffer.storeBytes(of: UInt32(truncatingIfNeeded: low).bigEndian, as: UInt32.self)
            return 4
        }
        buffer.storeBytes(of: high.bigEndian, as: UInt64.self)
        buffer.storeBytes(of: low.bigEndian, toByteOffset: 8, as: UInt64.self)
        return 16
    }

    /// Builds an address from raw bytes, inferring the family from the count
    /// (4 → IPv4, 16 → IPv6); any other length is rejected.
    public init?(bytes: some Sequence<UInt8>) {
        var high: UInt64 = 0
        var low: UInt64 = 0
        var count = 0
        for byte in bytes {
            guard count < 16 else { return nil }
            high = high << 8 | low >> 56
            low = low << 8 | UInt64(byte)
            count += 1
        }
        switch count {
        case 4: self.init(ipv4: UInt32(truncatingIfNeeded: low))
        case 16: self.init(ipv6High: high, low: low)
        default: return nil
        }
    }
}

// MARK: - Hashing

extension IPAddress {
    public func hash(into hasher: inout Hasher) {
        if isIPv6 { hasher.combine(high) }
        hasher.combine(low)
    }
}

// MARK: - Ordering

extension IPAddress: Comparable {
    /// Byte-lexicographic ordering with IPv4 before IPv6 (shorter addresses
    /// first) — the same rule SwiftPacket's `Endpoint` uses to canonicalize
    /// flows, so both layers agree on which endpoint is "lower".
    public static func < (lhs: IPAddress, rhs: IPAddress) -> Bool {
        if lhs.isIPv6 != rhs.isIPv6 { return rhs.isIPv6 }
        return lhs.high != rhs.high ? lhs.high < rhs.high : lhs.low < rhs.low
    }
}

// MARK: - Text round-trips

extension IPAddress: CustomStringConvertible, LosslessStringConvertible {
    /// Parses a dotted-quad IPv4 or RFC 4291 IPv6 literal (including `::`
    /// compression and embedded IPv4 like `::ffff:10.0.0.2`).
    public init?(_ description: String) {
        if let v4 = Self.parseIPv4(description) {
            self = IPAddress(bytes: v4)!
        } else if let v6 = Self.parseIPv6(description) {
            self = IPAddress(bytes: v6)!
        } else {
            return nil
        }
    }

    /// Dotted-quad for IPv4; canonical RFC 5952 text for IPv6 (lowercase hex,
    /// no leading zeros, longest zero run compressed to `::`).
    public var description: String {
        guard !isIPv6 else { return Self.formatIPv6(high: high, low: low) }
        return String(unsafeUninitializedCapacity: 15) { buffer in
            var count = 0
            for shift in [24, 16, 8, 0] as [UInt64] {
                let byte = UInt8(truncatingIfNeeded: low >> shift)
                if byte >= 100 {
                    buffer[count] = 0x30 + byte / 100
                    count += 1
                }
                if byte >= 10 {
                    buffer[count] = 0x30 + byte / 10 % 10
                    count += 1
                }
                buffer[count] = 0x30 + byte % 10
                count += 1
                if shift > 0 {
                    buffer[count] = 0x2E
                    count += 1
                }
            }
            return count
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
    private static func formatIPv6(high: UInt64, low: UInt64) -> String {
        func group(_ index: Int) -> UInt64 {
            (index < 4 ? high : low) >> UInt64(48 - 16 * (index & 3)) & 0xFFFF
        }

        // Find the longest run of zero groups (length >= 2).
        var bestStart = 8, bestLength = 1
        var length = 0
        for index in 0..<8 {
            length = group(index) == 0 ? length + 1 : 0
            if length > bestLength {
                bestLength = length
                bestStart = index + 1 - length
            }
        }

        return String(unsafeUninitializedCapacity: 39) { buffer in
            var count = 0
            func put(_ byte: UInt8) {
                buffer[count] = byte
                count += 1
            }
            var index = 0
            while index < 8 {
                if index == bestStart {
                    put(0x3A)
                    if index == 0 { put(0x3A) }
                    index += bestLength
                    continue
                }
                let value = group(index)
                var shift: UInt64 = value > 0xFFF ? 12 : value > 0xFF ? 8 : value > 0xF ? 4 : 0
                while true {
                    let digit = UInt8(truncatingIfNeeded: value >> shift & 0xF)
                    put(digit < 10 ? 0x30 + digit : 0x57 + digit)
                    if shift == 0 { break }
                    shift -= 4
                }
                index += 1
                if index < 8 { put(0x3A) }
            }
            return count
        }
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
