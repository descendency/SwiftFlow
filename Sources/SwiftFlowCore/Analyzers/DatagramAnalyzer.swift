import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Protocols that ask and answer with single datagrams: SIP, DHCP, NTP,
// CoAP and syslog. DNS, QUIC, DTLS and Kerberos have trackers of their own.
// ─────────────────────────────────────────────────────────────────────

/// What a datagram of SIP, DHCP, NTP, CoAP, syslog, RADIUS or SNMP says.
public struct DatagramSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    /// `sip`, `dhcp`, `ntp`, `coap`, `syslog`, `radius`, `snmp` or `rdpeudp`.
    public let type: String
    public let bytes: Int
    /// The flow UID. Nil until a consumer stamps it from a `FlowTable`.
    public var uid: String?
    /// Empty for a message that no transaction needs, such as a SIP ACK.
    let messages: [ProtocolMessage]
    /// Whether the datagram alone proves the protocol. RDP over UDP needs an answer, as in Zeek.
    var namesService: Bool { type != "rdpeudp" }
}

extension DecodedSession {
    /// The packet's ``DatagramSample``, or `nil` for other protocols.
    public var datagramSample: DatagramSample? { datagramSample(for: nil) }

    func datagramSample(for known: Identity?) -> DatagramSample? {
        guard let udp,
            let (type, messages) = (hasOverflowLayers ? datagramMessages : nil) ?? snmpMessages(udp) ?? rdpeudpMessages,
            let identity = known ?? identity
        else { return nil }
        return DatagramSample(
            flowKey: identity.key, sourceEndpoint: identity.source, destinationEndpoint: identity.destination,
            type: type, bytes: byteCount, messages: messages)
    }

    private var datagramMessages: (String, [ProtocolMessage])? {
        for layer in overflowLayers {
            switch layer {
            case let sip as SIP: return ("sip", [ProtocolMessage(sip)].compactMap { $0 })
            case let dhcp as DHCPv4:
                // Other bytes are not DHCP.
                return dhcp.op == 1 || dhcp.op == 2 ? ("dhcp", [ProtocolMessage(dhcp)]) : nil
            case let radius as RADIUS: return ProtocolMessage(radius).map { ("radius", [$0]) }
            case let ntp as NTP: return ProtocolMessage.messages(of: ntp).map { ("ntp", $0) }
            case let coap as CoAP: return ("coap", [ProtocolMessage(coap)].compactMap { $0 })
            case let syslog as Syslog: return ProtocolMessage(syslog).map { ("syslog", [$0]) }
            default: continue
            }
        }
        return nil
    }
}

/// Pairs the requests and replies of SIP, DHCP, NTP, CoAP, RADIUS and SNMP over UDP, and
/// reports each syslog message.
///
/// A DHCP server can answer a broadcast from another address, so DHCP is
/// paired by its transaction number alone. `FlowEngine.runParallel` gives
/// the two to different workers if their addresses differ, and then reports
/// them apart.
public struct DatagramTracker: Sendable {
    public struct Configuration: Sendable {
        /// Requests to remember at most.
        public var maxPending: Int

        public init(maxPending: Int = 10_000) { self.maxPending = max(1, maxPending) }
    }

    private var matcher: TransactionMatcher

    public init(configuration: Configuration = Configuration()) {
        matcher = TransactionMatcher(maxPending: configuration.maxPending)
    }

    public mutating func observe(_ sample: DatagramSample, at now: Duration) -> [Transaction] {
        var out = matcher.expire(at: now)
        let place = MessagePlace(
            transport: .udp, source: sample.sourceEndpoint, destination: sample.destinationEndpoint,
            bytes: sample.bytes, uid: sample.uid)
        for message in sample.messages { out += matcher.observe(message, place, at: now) }
        return out
    }

    /// Reports the requests that still wait for an answer.
    public mutating func flush(at now: Duration) -> [Transaction] { matcher.flush() }
}

// MARK: - SIP (RFC 3261)

extension ProtocolMessage {
    /// Nil for a message without the fields that every one must have.
    init?(_ sip: SIP) {
        guard let sequence = sip.sequence, let call = sip.callID else { return nil }
        self.init(type: "sip", role: .request, id: "\(call) \(sequence.number) \(sequence.method)")
        isRemembered = true
        timeout = .seconds(32)  // timers B and F
        details = ProtocolDetails(sip)
        switch sip.kind {
        case .request(let method, let uri, _):
            if method == "ACK" {
                role = .report
                isMinor = true
            }
            facts.add("method", method)
            facts.add("uri", Self.withoutPassword(uri))
            text = "\(method) \(Self.withoutPassword(uri))"
            // A phone can ring for three minutes.
            if method == "INVITE" { timeout = .seconds(240) }
            set(.sipCallID, call)
            set(.sipFrom, sip.fromAddress.map { Self.withoutPassword($0.uri) })
            set(.sipTo, sip.toAddress.map { Self.withoutPassword($0.uri) })
            set(.sipUserAgent, sip.header("User-Agent"))
            set(.sipUser, sip.credentials.first?.parameters["username"])
        case .response(_, let code, let reason):
            role = code < 200 ? .progress : .reply
            text = reason.isEmpty ? "\(code)" : "\(code) \(reason)"
            isError = code >= 400
            set(.sipServer, sip.header("Server"))
            facts.add("code", number: code)
            facts.add("reason", reason)
            facts.add("warning", sip.header("Warning"))
        }
        facts.add("callID", call)
        facts.add("from", sip.from.map(Self.withoutPassword))
        facts.add("to", sip.to.map(Self.withoutPassword))
        facts.add("via", sip.values(of: "Via"))
        for (name, header) in Self.sipFacts { facts.add(name, sip.header(header)) }
    }
    private static let sipFacts = [
        ("sequence", "CSeq"), ("date", "Date"), ("replyTo", "Reply-To"), ("subject", "Subject"),
        ("userAgent", "User-Agent"), ("contentLength", "Content-Length"), ("contentType", "Content-Type"),
    ]

    /// An address can have a password between its user and its host.
    private static func withoutPassword(_ uri: String) -> String {
        guard let scheme = uri.firstIndex(of: ":"), let at = uri.firstIndex(of: "@") else { return uri }
        let user = uri.index(after: scheme)
        guard user < at, let colon = uri[user..<at].firstIndex(of: ":") else { return uri }
        return uri[...colon] + "***" + uri[at...]
    }
}

// MARK: - DHCP (RFC 2131)

extension ProtocolMessage {
    init(_ dhcp: DHCPv4) {
        // A relay agent forwards the message under the same number.
        self.init(
            type: "dhcp", role: dhcp.op == 1 ? .request : .reply,
            id: "\(dhcp.transactionID) \(dhcp.gatewayAddress)")
        let kind = dhcp.messageType
        let name = kind == nil ? "BOOTP" : dhcp.messageTypeName
        ignoresAddresses = true
        isRemembered = true
        details = ProtocolDetails(dhcp)
        timeout = .seconds(64)  // the longest wait before a client repeats itself
        set(.dhcpServer, dhcp.serverIdentifier?.description)
        if role == .request {
            let hardware = dhcp.clientHardwareAddress.map { byte in
                (byte < 16 ? "0" : "") + String(byte, radix: 16)
            }.joined(separator: ":")
            text = "\(name) \(hardware)"
            // A client whose request was refused asks for another address.
            instance = "\(name) \(dhcp.requestedAddress?.description ?? "")"
            // No server answers a client that gives its address back.
            if kind == 4 || kind == 7 { role = .report }
            set(.dhcpHostName, dhcp.hostname)
            // A server can answer with a class of its own.
            set(.dhcpVendorClass, dhcp.vendorClassIdentifier)
            set(.dhcpClientHardware, hardware)
        } else {
            // A lease query names the address as that of the client.
            let isAboutLease = kind.map { (11...13).contains($0) } ?? false
            let address = isAboutLease ? dhcp.clientAddress : dhcp.yourAddress
            text = address.rawValue == 0 ? name : "\(name) \(address)"
            isError = kind == 6 || kind == 12
            instance = name
            if address.rawValue != 0 { set(.dhcpAddress, address.description) }
            set(.dhcpLeaseSeconds, dhcp.leaseTime.map(String.init))
            if address.rawValue != 0 { facts.add("address", address.description) }
            facts.add("leaseTime", number: dhcp.leaseTime)
            if case .text(let domain)? = dhcp.optionValue(15) { facts.add("domain", domain) }
        }
        facts.add("transaction", number: dhcp.transactionID)
        facts.add("type", name)
        facts.add("hardware", dhcp.clientMAC?.description)
        if case .identifier(1, let bytes)? = dhcp.optionValue(61) { facts.add("identifier", MACAddress(bytes)?.description) }
        facts.add("hostName", dhcp.hostname)
        if case .clientFQDN(_, let name)? = dhcp.optionValue(81) { facts.add("fqdn", name) }
        facts.add("requestedAddress", dhcp.requestedAddress?.description)
        if case .text(let message)? = dhcp.optionValue(56) { facts.add("message", message) }
    }
}

// MARK: - NTP (RFC 5905, RFC 9327)

extension ProtocolMessage {
    /// Nil for bytes that are not NTP.
    static func messages(of ntp: NTP) -> [ProtocolMessage]? {
        guard (1...4).contains(ntp.version) else { return nil }
        if let control = ntp.control {
            var message = ProtocolMessage(control)
            message.details = ProtocolDetails(ntp)
            message.facts = facts(of: ntp, control)
            return [message]
        }
        if let content = ntp.privateMessage {
            var message = ProtocolMessage(content)
            message.facts = facts(of: ntp, content)
            return [message]
        }
        var reply = ProtocolMessage(type: "ntp", role: .reply, id: "time")
        reply.instance = String(ntp.transmitTimestamp)
        reply.set(.ntpStratum, String(ntp.stratum))
        if let kiss = ntp.kissCode {
            reply.text = "kiss \(kiss)"
            reply.isError = true
        } else {
            let source =
                ntp.stratum < 2
                ? ntp.referenceClock : ntp.stratum <= 16 ? IPv4Address(rawValue: ntp.referenceID).description : nil
            reply.text = "stratum \(ntp.stratum)" + (source.map { " \($0)" } ?? "")
            reply.set(.ntpReference, source)
        }
        // A client sends one request at a time. The times in a reply do not
        // always name it, as in interleaved mode (RFC 9769).
        var request = ProtocolMessage(type: "ntp", role: .request, id: "time")
        request.instance = reply.instance
        request.text = "\(ntp.modeName) v\(ntp.version)"
        request.details = ProtocolDetails(ntp)
        reply.details = request.details
        request.facts = facts(of: ntp)
        switch ntp.mode {
        case 1:
            // The next message of a peer answers the one before.
            request.timeout = .seconds(max(10, 2 << min(max(ntp.poll, 0), 10)))
            guard ntp.originTimestamp != 0 else { return [request] }
            reply.isReportedAlone = false
            return [reply, request]
        case 3: return [request]
        case 2, 4:
            reply.facts = request.facts
            return [reply]
        case 5:
            request.role = .report
            request.fields = reply.fields
            return [request]
        default: return nil
        }
    }

    private static func facts(of ntp: NTP) -> ProtocolFacts {
        var facts = ProtocolFacts()
        facts.add("kind", "time")
        facts.add("version", number: ntp.version)
        facts.add("mode", number: ntp.mode)
        facts.add("stratum", number: ntp.stratum)
        // In seconds, like all that follow.
        facts.add("poll", number: exp2(Double(ntp.poll)))
        facts.add("precision", number: exp2(Double(ntp.precision)))
        facts.add("rootDelay", number: Double(ntp.rootDelay) / 65_536)
        facts.add("rootDispersion", number: Double(ntp.rootDispersion) / 65_536)
        facts.add("reference", ntp.kissCode ?? ntp.referenceClock ?? ntp.referenceAddress?.description)
        facts.add("referenceNumber", number: ntp.referenceID)
        for (name, time) in [
            ("referenceTime", ntp.referenceTimestamp), ("originTime", ntp.originTimestamp),
            ("receiveTime", ntp.receiveTimestamp), ("transmitTime", ntp.transmitTimestamp),
        ] where time != 0 {
            // Since 1970. NTP counts from 1900, and starts again in 2036.
            let seconds = Double(time >> 32) + Double(time & 0xFFFF_FFFF) / 4_294_967_296
            facts.add(name, number: seconds - 2_208_988_800 + (time >> 63 == 0 ? 4_294_967_296 : 0))
        }
        facts.add("extensions", number: ntp.extensions.count)
        return facts
    }
    private static func facts(of ntp: NTP, _ control: NTP.Control) -> ProtocolFacts {
        var facts = ProtocolFacts()
        facts.add("kind", "control")
        facts.add("version", number: ntp.version)
        facts.add("operation", number: control.opcode)
        facts.add("sequence", number: control.sequence)
        facts.add("status", number: control.status)
        facts.add("association", number: control.associationID)
        facts.add("isResponse", flag: control.isResponse)
        facts.add("isError", flag: control.isError)
        facts.add("hasMore", flag: control.hasMore)
        if !control.data.isEmpty { facts.add("data", String(decoding: control.data, as: UTF8.self)) }
        if case .code(let key, let digest)? = ntp.authenticator {
            facts.add("key", number: key)
            facts.add("digest", digest.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined())
        }
        return facts
    }
    private static func facts(of ntp: NTP, _ message: NTP.Private) -> ProtocolFacts {
        var facts = ProtocolFacts()
        facts.add("kind", "private")
        facts.add("version", number: ntp.version)
        facts.add("request", number: message.requestCode)
        facts.add("sequence", number: message.sequence)
        facts.add("implementation", number: message.implementation)
        facts.add("isAuthenticated", flag: message.isAuthenticated)
        facts.add("error", number: message.errorCode)
        facts.add("items", number: message.itemCount)
        return facts
    }

    private init(_ control: NTP.Control) {
        self.init(type: "ntp", role: .request, id: "control \(control.sequence)")
        guard control.isResponse else {
            text = "control \(control.operationName ?? "OPCODE_\(control.opcode)")"
            return
        }
        if let failure = control.failure {
            role = .reply
            text = "error \(failure)"
            isError = true
        } else {
            role = control.hasMore ? .partialReply : .reply
            (count, text) = (control.data.count, "bytes")
        }
    }

    private init(_ message: NTP.Private) {
        self.init(type: "ntp", role: .request, id: "private \(message.requestCode)")
        guard message.isResponse else {
            text = "private \(message.requestCode)"
            details.add("private", message.requestName)
            return
        }
        if message.errorCode != 0 {
            role = .reply
            text = "error \(message.errorCode)"
            isError = true
        } else {
            role = message.hasMore ? .partialReply : .reply
            (count, text) = (Int(message.itemCount), "items")
        }
    }
}

// MARK: - CoAP (RFC 7252)

extension ProtocolMessage {
    /// Nil for acknowledgments, which say nothing about the answer.
    init?(_ coap: CoAP) {
        if coap.isEmpty {
            // An empty message that wants an answer asks whether the peer lives.
            switch coap.type {
            case .confirmable:
                self.init(type: "coap", role: .request, id: "ping \(coap.messageID)", text: "PING")
            case .reset:
                self.init(type: "coap", role: .reply, id: "ping \(coap.messageID)", text: "RST")
                isReportedAlone = false  // it rejects a notification
            default: return nil
            }
            return
        }
        let token = coap.token.map { String($0, radix: 16) }.joined(separator: ".")
        self.init(type: "coap", role: .request, id: token, instance: String(coap.messageID))
        isRemembered = true
        timeout = .seconds(93)  // MAX_TRANSMIT_WAIT
        details = ProtocolDetails(coap)
        if coap.code.isRequest {
            let query = coap.uriQuery.isEmpty ? "" : "?" + coap.uriQuery.joined(separator: "&")
            let target = coap.proxyURI ?? coap.uriPath + query
            text = "\(coap.code.method ?? coap.code.description) \(target)"
            // Notifications can be far apart.
            if coap.observe == 0 { timeout = .seconds(3600) }
            set(.coapHost, coap.uriHost)
        } else if coap.code.isResponse {
            role = .reply
            text = coap.code.description + (coap.code.name.map { " \($0)" } ?? "")
            isError = coap.code.isError
            isSubscription = coap.observe != nil
            set(.coapContentFormat, coap.contentFormat?.description)
        } else {
            return nil
        }
    }
}

// MARK: - Syslog (RFC 3164, RFC 5424)

extension ProtocolMessage {
    private static let facilities = [
        "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp",
        "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4", "local5", "local6",
        "local7",
    ]
    private static let severities = ["emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"]

    /// Nil without a priority: any bytes could be such a message.
    init?(_ syslog: Syslog) {
        guard let facility = syslog.facility, let severity = syslog.severity,
            Self.facilities.indices.contains(Int(facility))
        else { return nil }
        self.init(type: "syslog", role: .report, id: "")
        let contents = syslog.contents
        let source = [contents.hostName, contents.appName].compactMap { $0 }.joined(separator: " ")
        let names = (Self.facilities[Int(facility)], Self.severities[Int(severity)])
        text = "\(names.0).\(names.1) \(source.isEmpty ? "-" : source)"
        set(.syslogFacility, names.0)
        set(.syslogSeverity, names.1)
        set(.syslogHost, contents.hostName)
        set(.syslogProgram, contents.appName)
        set(.syslogMessage, contents.text)
        details = ProtocolDetails(contents)
        facts.add("message", syslog.message)
    }
}
