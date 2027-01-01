import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// The details of calls, addresses, time, devices and routes.
// ─────────────────────────────────────────────────────────────────────

extension ProtocolDetails {
    // MARK: SIP

    private static let sipShortNames: [String: String] = [
        "a": "Accept-Contact", "b": "Referred-By", "c": "Content-Type", "d": "Request-Disposition",
        "e": "Content-Encoding", "f": "From", "i": "Call-ID", "j": "Reject-Contact", "k": "Supported",
        "l": "Content-Length", "m": "Contact", "o": "Event", "r": "Refer-To", "s": "Subject", "t": "To",
        "u": "Allow-Events", "v": "Via", "x": "Session-Expires", "y": "Identity",
    ]
    /// Headers that every message has.
    private static let sipCommonHeaders: Set<String> = [
        "Via", "From", "To", "Call-ID", "CSeq", "Max-Forwards", "Content-Length",
    ]

    init(_ sip: SIP) {
        self.init()
        for (name, _) in sip.headers.lazy.map({ ($0.name, $0.value) }) {
            let name = name.count == 1 ? Self.sipShortNames[name.lowercased()] ?? name : name
            if !Self.sipCommonHeaders.contains(name) { add("header", name) }
        }
        if sip.vias.count > 1 { add("hops", String(sip.vias.count)) }
        var isRequest = false
        switch sip.kind {
        case .request(let method, _, _):
            isRequest = true
            if method == "REGISTER", let registration = sip.registration {
                switch registration {
                case .query: add("registration", "query")
                case .removal: add("registration", "removal")
                case .bindings(let contacts):
                    add("registration", "bindings")
                    add("contact", contacts.lazy.map(\.uri))
                }
            }
            add("event", sip.event?.value)
            if sip.subscriptionState?.value == "terminated" { add("event", "terminated") }
            if let login = sip.credentials.first { add("auth", login.parameters["algorithm"] ?? "MD5") }
        case .response(_, let code, _): if code < 200 { add("code", String(code)) }
        }
        guard !sip.body.isEmpty else { return }
        add("content", sip.entity.allParts.lazy.map(\.contentType.value))
        guard let session = sip.sessionDescription else { return }
        // Which side describes the media first tells an offer from an answer.
        add("sdp", isRequest ? "request" : "response")
        for media in session.media {
            add("media", media.kind)
            if media.direction == .sendOnly { add("sdp", "hold") }
            if media.isRejected { add("sdp", "rejected-stream") }
            if media.hasTelephoneEvents { add("sdp", "dtmf") }
            if !media.cryptos.isEmpty { add("sdp", "srtp") }
            if !media.candidates.isEmpty { add("sdp", "ice") }
            if media.fingerprint != nil { add("sdp", "dtls") }
        }
    }

    // MARK: DHCP

    init(_ dhcp: DHCPv4) {
        self.init()
        add("option", dhcp.options.lazy.map { $0.name ?? String($0.code) })
        if dhcp.broadcast { add("flag", "broadcast") }
        guard dhcp.op == 1 else { return }
        add("path", dhcp.gatewayAddress == .any ? "direct" : "relayed")
        if dhcp.hops > 1 { add("hops", String(dhcp.hops)) }
        if case .relayAgent(let list)? = dhcp.optionValue(82) {
            add("relay", list.lazy.map { $0.name ?? String($0.code) })
        }
        if let vendor = dhcp.vendorClassIdentifier {
            if vendor.hasPrefix("PXEClient") { add("boot", "pxe") }
            if vendor.hasPrefix("HTTPClient") { add("boot", "http") }
        }
        switch dhcp.messageType {
        case 3:
            // What a request holds tells the state of its client (RFC 2131 §4.3.2).
            let isBound = dhcp.serverIdentifier == nil && dhcp.requestedAddress == nil
            add(
                "state",
                dhcp.serverIdentifier != nil
                    ? "selecting" : !isBound ? "init-reboot" : dhcp.gatewayAddress == .any ? "renewing" : "rebinding")
        case 10:
            if dhcp.clientAddress != .any {
                add("query", "address")
            } else if case .identifier? = dhcp.optionValue(61) {
                add("query", "client-identifier")
            } else if dhcp.clientHardwareAddress.contains(where: { $0 != 0 }) {
                add("query", "hardware")
            }
        default: break
        }
    }

    // MARK: NTP

    init(_ ntp: NTP) {
        self.init()
        for field in ntp.extensions {
            switch field.type {
            case 0x0104: add("nts", "unique-identifier")
            case 0x0204: add("nts", "cookie")
            case 0x0304: add("nts", "placeholder")
            case 0x0404: add("nts", "authenticator")
            default: add("extension", "0x" + String(field.type, radix: 16))
            }
        }
        switch ntp.authenticator {
        case .cryptoNAK?: add("auth", "crypto-nak")
        case .code(let key, let code)?: add("auth", "key \(key), \(code.count) bytes")
        case nil: break
        }
        guard ntp.control == nil, ntp.privateMessage == nil else { return }
        add("mode", ntp.modeName)
        guard ntp.mode != 3 else { return }
        add("leap", ["none", "insert", "delete", "unsynchronized"][Int(ntp.leapIndicator & 3)])
        guard ntp.kissCode == nil else { return }
        add("stratum", ntp.referenceClock != nil ? "primary" : ntp.referenceAddress == nil ? "unsynchronized" : "secondary")
    }

    // MARK: CoAP

    init(_ coap: CoAP) {
        self.init()
        add("option", coap.options.lazy.map(\.number.description))
        add("format", coap.contentFormat?.description)
        if coap.code.isRequest {
            if coap.uriPath == "/.well-known/core" { add("discovery", "core") }
            if coap.observe == 0 { add("observe", "register") }
            if coap.observe == 1 { add("observe", "cancel") }
        }
    }

    // MARK: Syslog

    init(_ contents: SyslogContents) {
        self.init()
        switch contents.format {
        case .bare: add("format", "no-header")
        case .bsd:
            add("format", "bsd")
            add("tag", contents.processID == nil ? "plain" : "pid")
            if contents.time?.year != nil { add("time", "year") }
        case .ietf:
            add("format", "ietf")
            if let time = contents.time {
                add("time", time.offset == 0 ? "utc" : "offset")
                if time.fraction != nil { add("time", "fraction") }
            }
            if contents.isMarkedUTF8 { add("text", "utf-8") }
            if contents.text == nil { add("text", "none") }
            add("data", contents.structuredData.lazy.map(\.id))
        }
        add("process", contents.processID)
        switch contents.body {
        case .text: break
        case .cef: add("content", "cef")
        case .leef: add("content", "leef")
        case .json: add("content", "json")
        case .keyValues: add("content", "key-value")
        case .cisco: add("content", "cisco")
        }
    }

    // MARK: Modbus

    init(_ modbus: ModbusTCPMessage, _ body: ModbusBody?) {
        self.init()
        func registers(_ start: UInt16, _ count: Int) -> String { count == 1 ? "\(start)" : "\(start)+\(count)" }
        switch body {
        case .range(let start, let count): add("address", registers(start, Int(count)))
        case .writeSingle(let address, _), .maskWrite(let address, _, _), .fifoQueue(let address):
            add("address", registers(address, 1))
        case .writeCoils(let start, let count, _): add("address", registers(start, Int(count)))
        case .writeRegisters(let start, let values): add("address", registers(start, values.count))
        case .readWrite(let readStart, let readCount, let writeStart, let values):
            add("address", registers(readStart, Int(readCount)))
            add("address", registers(writeStart, values.count))
        case .diagnostic(let kind, let data):
            add("diagnostic", kind.description)
            if kind.rawValue == 1, data.first == 0xFF { add("diagnostic", "clear log") }
        case .fileRequests(let list), .fileWrites(let list):
            for item in list { add("file", "\(item.file):\(item.record)") }
        case .identification(let answer):
            add("identification", "level \(answer.level)")
            if answer.nextObject != nil { add("identification", "more follows") }
            for (_, text) in answer.objects.sorted(by: { $0.key < $1.key }) { add("device", text) }
        case .encapsulated(let type, _): add("interface", type == 13 ? "CANopen" : String(type))
        default: break
        }
    }

    // MARK: BGP

    init(_ open: BGPOpen) {
        self.init()
        add("holdTime", String(open.holdTime))
        for capability in open.capabilities {
            add("capability", capability.name ?? String(capability.code))
            switch capability.value {
            case .gracefulRestart(let restart):
                if restart.isRestarting { add("restart", "restarting") }
                if restart.families.values.contains(true) { add("restart", "forwarding") }
            case .multiprotocol(let family): add("family", Self.name(family))
            default: break
            }
        }
    }

    init(_ update: BGPUpdate) {
        self.init()
        if !update.announced.isEmpty || !update.withdrawn.isEmpty { add("family", "ipv4-unicast") }
        for prefix in update.announced {
            add("route", prefix.description)
            if prefix.pathID != nil { add("update", "path-identifier") }
        }
        add("withdrawn", update.withdrawn.lazy.map(\.description))
        for attribute in update.attributes {
            add("attribute", attribute.name ?? "type \(attribute.code)")
            switch attribute.value {
            case .origin(let origin): add("origin", origin == .igp ? "IGP" : origin == .egp ? "EGP" : "INCOMPLETE")
            case .asPath(let path):
                if path.isEmpty { add("path", "empty") }
                for segment in path { note(segment) }
            case .nextHop(let address): add("nextHop", address.description)
            case .communities(let list): add("community", list.lazy.map(\.description))
            case .reachable(let family, let hop, let routes):
                add("family", Self.name(family))
                if family == .ipv4Unicast, hop.count >= 16 { add("update", "ipv6-next-hop") }
                for route in routes { note(route, "route") }
            case .unreachable(let family, let routes):
                add("family", Self.name(family))
                for route in routes { note(route, "withdrawn") }
            default: break
            }
        }
    }

    private mutating func note(_ segment: BGPPathSegment) {
        let kind: String
        switch segment.kind {
        case .set: kind = "AS_SET"
        case .sequence: kind = "AS_SEQUENCE"
        case .confederationSequence: kind = "AS_CONFED_SEQUENCE"
        case .confederationSet: kind = "AS_CONFED_SET"
        }
        add("path", "\(kind) \(segment.numbers.prefix(32).map(String.init).joined(separator: " "))")
        if zip(segment.numbers, segment.numbers.dropFirst()).contains(where: ==) { add("path", "prepended") }
    }

    private mutating func note(_ route: BGPRoute, _ name: String) {
        switch route {
        case .prefix(let prefix), .labeled(_, let prefix), .vpn(_, _, let prefix): add(name, prefix.description)
        case .evpn(let route):
            switch route.kind {
            case .ethernetAutoDiscovery: add("evpn", "auto-discovery")
            case .macIPAdvertisement: add("evpn", "mac-ip")
            case .inclusiveMulticast: add("evpn", "multicast")
            case .ethernetSegment: add("evpn", "segment")
            case .ipPrefix: add("evpn", "prefix")
            case .other: break
            }
        default: break
        }
    }

    /// `ipv4-unicast`
    static func name(_ family: BGPFamily) -> String {
        family.description.lowercased().replacingOccurrences(of: " ", with: "-")
    }
}
