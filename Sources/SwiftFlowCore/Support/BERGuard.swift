import Foundation
import SwiftPacketCore

// SwiftPacket (through 0.5.0) converts the version field of Kerberos and LDAP
// messages with `Int(_: UInt64)`, which traps above `Int.max`, so a single
// crafted datagram would stop the process. These wrappers reject such messages
// first.

extension KerberosMessage {
    static func parseChecked(_ data: Data) -> KerberosMessage? {
        // [APPLICATION n] SEQUENCE { pvno [0] or [1] INTEGER, ... }
        // Over TCP the length comes first (RFC 4120 §7.2.2). It is below 2^24, so
        // its first byte is zero, which no message starts with.
        let body = data.first == 0 ? data.dropFirst(4) : data
        guard let message = BERGuard.first(in: body),
            let sequence = BERGuard.first(in: message.content)
        else { return nil }
        var rest = sequence.content
        while let field = BERGuard.first(in: rest) {
            if field.type == .contextSpecific, field.tag <= 1,
                BERGuard.startsWithHugeInteger(field.content) {
                return nil
            }
            rest = rest[field.content.endIndex...]
        }
        return parse(data)
    }
}

extension LDAPMessage {
    static func parseChecked(_ data: Data) -> LDAPMessage? {
        // SEQUENCE { messageID INTEGER, [APPLICATION 0] { version INTEGER, ... } }
        if let message = BERGuard.first(in: data),
            let identifier = BERGuard.first(in: message.content),
            let operation = BERGuard.first(in: message.content[identifier.content.endIndex...]),
            operation.type == .application, operation.tag == 0,
            BERGuard.startsWithHugeInteger(operation.content)
        {
            // Not something a client sends. Kept out of `parse`, and skipped
            // by the caller like any other element it cannot read.
            return nil
        }
        return parse(data)
    }
}

/// The few steps of BER needed to look at one integer before parsing. Tags and
/// lengths are read as leniently as SwiftPacket reads them, so nothing it
/// accepts gets past.
enum BERGuard {
    enum Class: UInt8 { case universal, application, contextSpecific, privateUse }

    /// The element at the start of `data`; `nil` when it is incomplete.
    static func first(in data: Data) -> (type: Class, tag: UInt64, content: Data)? {
        guard data.count >= 2 else { return nil }
        let identifier = data[data.startIndex]
        let type = Class(rawValue: identifier >> 6)!
        var tag = UInt64(identifier & 0x1F)
        var index = data.startIndex + 1
        if tag == 0x1F {  // high tag number form
            tag = 0
            var isLast = false
            while !isLast {
                guard index < data.endIndex, index - data.startIndex <= 9 else { return nil }
                tag = tag << 7 | UInt64(data[index] & 0x7F)
                isLast = data[index] & 0x80 == 0
                index += 1
            }
        }
        guard index < data.endIndex else { return nil }
        var length = Int(data[index])
        index += 1
        if length > 0x7F {
            let octets = length & 0x7F
            guard (1...8).contains(octets), data.endIndex - index >= octets else { return nil }
            length = 0
            for byte in data[index..<index + octets] {
                guard length <= Int.max >> 8 else { return nil }
                length = length << 8 | Int(byte)
            }
            index += octets
        }
        guard length <= data.endIndex - index else { return nil }
        return (type, tag, data[index..<index + length])
    }

    /// Whether `data` starts with an INTEGER too large for `Int`.
    static func startsWithHugeInteger(_ data: Data) -> Bool {
        guard let element = first(in: data), element.type == .universal, element.tag == 2
        else { return false }
        let digits = element.content.drop { $0 == 0 }
        return digits.count > 8 || (digits.count == 8 && digits[digits.startIndex] > 0x7F)
    }
}
