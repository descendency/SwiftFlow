import SwiftPacketCore

/// Frames in which the decoder found no protocol that it knows, so that they
/// are in no flow. Without this count, a capture with an unusual link layer
/// looks like one without traffic.
public struct UnreadFrames: Sendable, Equatable {
    public enum Reason: Sendable, Hashable, CustomStringConvertible {
        /// The link type of the capture.
        case linkType(LinkType)
        case etherType(UInt16)
        /// The destination service of an 802.2 header.
        case llc(UInt8)
        case pppProtocol(UInt16)
        /// The address family of a header such as that of a loopback interface.
        case addressFamily(UInt32)

        public var description: String {
            func hex(_ number: some BinaryInteger, _ digits: Int) -> String {
                let text = String(number, radix: 16)
                return "0x" + String(repeating: "0", count: max(0, digits - text.count)) + text
            }
            switch self {
            case .linkType(let type): return "link type \(type.rawValue) (\(type))"
            case .etherType(let number): return "EtherType \(hex(number, 4))"
            case .llc(let number): return "LLC service \(hex(number, 2))"
            case .pppProtocol(let number): return "PPP protocol \(hex(number, 4))"
            case .addressFamily(let number): return "address family \(number)"
            }
        }
    }

    public private(set) var counts: [Reason: Int] = [:]

    public init() {}

    public var total: Int { counts.values.reduce(0, +) }
    public var isEmpty: Bool { counts.isEmpty }

    public mutating func add(_ reason: Reason, count: Int = 1) { counts[reason, default: 0] += count }
    public mutating func add(_ other: Self) { for (reason, count) in other.counts { add(reason, count: count) } }

    /// For example `"13 frames could not be read: 13 with link type 239 (NFLOG)"`, `nil` if there are none.
    public var summaryText: String? {
        guard !isEmpty else { return nil }
        let parts = counts.map { (count: $0.value, text: "\($0.key)") }
            .sorted { ($1.count, $0.text) < ($0.count, $1.text) }
        var text = "\(total) \(total == 1 ? "frame" : "frames") could not be read: "
        text += parts.prefix(8).map { "\($0.count) with \($0.text)" }.joined(separator: ", ")
        if parts.count > 8 { text += " and \(parts.count - 8) other kinds" }
        return text
    }
}

extension DecodedSession {
    /// Why nothing behind the link layer of the current packet was decoded,
    /// `nil` if something was. Frames that only manage a PPP link do not count.
    var unreadReason: UnreadFrames.Reason? {
        let types = layerTypes
        guard types.last == .payload else { return nil }
        guard types.count > 1 else { return linkType.map { .linkType($0) } }
        switch types[types.count - 2] {
        case .ethernet: return ethernet.map { .etherType($0.etherType.rawValue) }
        case .vlan: return vlans.last.map { .etherType($0.etherType.rawValue) }
        case .linuxSLL: return linuxSLL.map { .etherType($0.protocolType.rawValue) }
        case .linuxSLL2: return linuxSLL2.map { .etherType($0.protocolType.rawValue) }
        case .vnTag: return overflowLayer(VNTag.self).map { .etherType($0.etherType.rawValue) }
        case .llc:
            return overflowLayer(LLC.self).map { layer in
                if layer.oui == 0, let type = layer.snapType { return .etherType(type.rawValue) }
                return .llc(layer.dsap)
            }
        case .ppp:
            guard let number = overflowLayer(PPP.self)?.protocolNumber, number < 0x8000 else { return nil }
            return .pppProtocol(number)
        case .loopback: return loopback.map { .addressFamily($0.family) }
        case .nflog: return overflowLayer(NFLog.self).map { .addressFamily(UInt32($0.addressFamily)) }
        default: return nil
        }
    }
}
