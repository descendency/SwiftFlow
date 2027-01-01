import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// Protocols that ask and answer with single datagrams: SIP, DHCP, NTP,
// CoAP and syslog. DNS, QUIC, DTLS and Kerberos have trackers of their own.
// ─────────────────────────────────────────────────────────────────────

/// What a datagram of SIP, DHCP, NTP, CoAP or syslog says.
public struct DatagramSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    /// `sip`, `dhcp`, `ntp`, `coap` or `syslog`.
    public let type: String
    public let bytes: Int
    /// The flow UID. Nil until a consumer stamps it from a `FlowTable`.
    public var uid: String?
    /// Empty for a message that no transaction needs, such as a SIP ACK.
    let messages: [ProtocolMessage]
}

extension DecodedSession {
    /// The packet's ``DatagramSample``, or `nil` for other protocols.
    public var datagramSample: DatagramSample? { datagramSample(for: nil) }

    func datagramSample(for known: Identity?) -> DatagramSample? {
        guard hasOverflowLayers, udp != nil, let (type, messages) = datagramMessages,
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
            case let ntp as NTP: return ProtocolMessage.messages(of: ntp).map { ("ntp", $0) }
            case let coap as CoAP: return ("coap", [ProtocolMessage(coap)].compactMap { $0 })
            case let syslog as Syslog: return ProtocolMessage(syslog).map { ("syslog", [$0]) }
            default: continue
            }
        }
        return nil
    }
}

/// Pairs the requests and replies of SIP, DHCP, NTP and CoAP over UDP, and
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
    /// Nil for an ACK, which nothing answers and which belongs to the INVITE,
    /// and for a message without the fields that every one must have.
    init?(_ sip: SIP) {
        guard let sequence = sip.sequence, let call = sip.callID else { return nil }
        self.init(type: "sip", role: .request, id: "\(call) \(sequence.number) \(sequence.method)")
        isRemembered = true
        timeout = .seconds(32)  // timers B and F
        details = ProtocolDetails(sip)
        switch sip.kind {
        case .request(let method, let uri, _):
            guard method != "ACK" else { return nil }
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
        }
    }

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
            instance = name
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
        }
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
            return [message]
        }
        if let message = ntp.privateMessage { return [ProtocolMessage(message)] }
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
        switch ntp.mode {
        case 1:
            // The next message of a peer answers the one before.
            request.timeout = .seconds(max(10, 2 << min(max(ntp.poll, 0), 10)))
            guard ntp.originTimestamp != 0 else { return [request] }
            reply.isReportedAlone = false
            return [reply, request]
        case 3: return [request]
        case 2, 4: return [reply]
        case 5:
            request.role = .report
            request.fields = reply.fields
            return [request]
        default: return nil
        }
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
    }
}
