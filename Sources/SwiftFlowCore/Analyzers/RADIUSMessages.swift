import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// RADIUS (RFC 2865, RFC 2866, RFC 5176): who may use a network, and for how
// long somebody did.
// ─────────────────────────────────────────────────────────────────────

extension ProtocolMessage {
    /// Nil for bytes that are not RADIUS.
    init?(_ radius: RADIUS) {
        guard let isRequest = radius.isRequest, radius.authenticator.count == 16 else { return nil }
        self.init(type: "radius", role: isRequest ? .request : .reply, id: String(radius.identifier))
        // A copy of a request keeps the number that it drew. A new one draws another.
        instance = radius.authenticator.map { String($0, radix: 16) }.joined(separator: ".")
        isRemembered = true
        timeout = .seconds(30)
        func text(_ type: UInt8) -> String? { radius.attribute(type)?.contents.text }
        let user = text(1)
        let station = text(31).map { Self.hardwareAddress($0) ?? $0 }
        let address = text(8) ?? text(168)
        let status = text(40)
        let isAccounting = radius.code == 4
        self.text = ([radius.codeName] + (isRequest ? [isAccounting ? status : nil, user].compactMap { $0 } : []))
            .joined(separator: " ")
        isError = [3, 42, 45].contains(radius.code)

        set(.radiusUser, user)
        set(.radiusStation, station)
        set(.radiusAddress, address)
        set(.radiusTunnel, text(66))
        set(.radiusConnectInfo, text(77))
        set(.radiusMessage, text(18))
        set(.radiusNAS, text(32) ?? text(4) ?? text(95))
        set(.radiusSession, text(44))

        details.add("service", text(6))
        details.add("portType", text(61))
        details.add("port", text(87) ?? text(5))
        if radius.code == 1 { details.add("method", Self.loginMethod(radius)) }
        details.add("called", text(30))
        details.add("sessionTimeout", text(27))
        if isAccounting {
            details.add("terminateCause", text(49))
            details.add("sessionTime", text(46))
            details.add("octetsIn", Self.octets(radius, low: 42, high: 52))
            details.add("octetsOut", Self.octets(radius, low: 43, high: 53))
        }
        details.add("errorCause", text(101))
        for attribute in radius.attributes {
            details.add("attribute", attribute.name ?? String(attribute.type))
            if case .vendor(let vendor, _) = attribute.contents { details.add("vendor", String(vendor)) }
        }

        facts.add("kind", radius.codeName)
        facts.add("user", user)
        facts.add("station", text(31))
        facts.add("tunnel", text(66))
        facts.add("connectInfo", text(77))
        facts.add("address", text(8))
        facts.add("message", text(18))
    }

    /// An address in any of the ways to write one, such as `00-10-A4-23-19-C0` or `0010.a423.19c0`.
    private static func hardwareAddress(_ text: String) -> String? {
        let digits = text.utf8.filter { $0 != 0x2D && $0 != 0x3A && $0 != 0x2E }
        guard digits.count == 12, digits.allSatisfy({ Character(UnicodeScalar($0)).isHexDigit }) else { return nil }
        let pairs = String(decoding: digits, as: UTF8.self).lowercased()
        return stride(from: 0, to: 12, by: 2).map { String(pairs.dropFirst($0).prefix(2)) }.joined(separator: ":")
    }

    private static func loginMethod(_ radius: RADIUS) -> String? {
        if radius.attribute(79) != nil { return "EAP" }
        if radius.attribute(3) != nil { return "CHAP" }
        if radius.attribute(2) != nil { return "PAP" }
        for case .vendor(311, let attributes) in radius.attributes.lazy.map(\.contents) {
            if attributes.contains(where: { $0.type == 25 }) { return "MS-CHAPv2" }
            if attributes.contains(where: { $0.type == 1 }) { return "MS-CHAP" }
        }
        return nil
    }

    /// A counter with the number of times that it overflowed.
    private static func octets(_ radius: RADIUS, low: UInt8, high: UInt8) -> String? {
        guard case .number(let value, _)? = radius.attribute(low)?.contents else { return nil }
        var total = UInt64(value)
        if case .number(let times, _)? = radius.attribute(high)?.contents { total += UInt64(times) << 32 }
        return String(total)
    }
}

extension RADIUSValue {
    /// Nil for values that say nothing in the clear, such as passwords.
    fileprivate var text: String? {
        switch self {
        case .text(let text): text
        case .address(let address): address.description
        case .addressV6(let address): address.description
        case .number(let number, let name): name ?? String(number)
        case .vendor, .bytes: nil
        }
    }
}
