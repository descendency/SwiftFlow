import Foundation
import SwiftFlowCore

/// One detection alert in Suricata's nested `alert` object shape — the
/// fields a rule engine supplies. SwiftFlow itself never produces alerts
/// (detection is the application's job); this type exists so a detection
/// layer can render its alerts through the same EVE renderer as every
/// other record, instead of hand-rolling the envelope.
@available(*, deprecated, message: "Use SwiftBeatEVE from SwiftBeat 0.37.0 or later. SwiftFlowEVE will be removed in 0.12.0.")
public struct EveAlert: Sendable, Equatable, Codable {
    /// Suricata's verdict label: `"allowed"` (alert-only) or `"blocked"`.
    public var action: String
    /// Generator id (1 for ordinary rules, Suricata convention).
    public var gid: Int
    /// The rule's signature id (`sid`).
    public var signatureID: Int
    /// The rule's revision.
    public var rev: Int
    /// The rule's message text.
    public var signature: String?
    /// The classification's description ("A Network Trojan was detected").
    public var category: String?
    /// 1 (highest) … 4; Suricata defaults to 3 when nothing sets it.
    public var severity: Int

    public init(
        action: String = "allowed",
        gid: Int = 1,
        signatureID: Int,
        rev: Int = 1,
        signature: String? = nil,
        category: String? = nil,
        severity: Int = 3
    ) {
        self.action = action
        self.gid = gid
        self.signatureID = signatureID
        self.rev = rev
        self.signature = signature
        self.category = category
        self.severity = severity
    }

    enum CodingKeys: String, CodingKey {
        case action, gid
        case signatureID = "signature_id"
        case rev, signature, category, severity
    }
}

/// A Suricata EVE JSON record — `event_type` of `alert`, `http`, `dns`,
/// `tls`, `ssh`, `flow`, or `fileinfo`, built from SwiftFlow's neutral
/// events (alerts are supplied by a detection layer). All records share the
/// flat 5-tuple envelope Suricata uses, with a nested object named after
/// the event type.
///
/// Encoded by hand (rather than one Codable per type) so the records share
/// the envelope and each contributes only its own object. This module never
/// imports SwiftPacket.
@available(*, deprecated, message: "Use SwiftBeatEVE from SwiftBeat 0.37.0 or later. SwiftFlowEVE will be removed in 0.12.0.")
public struct EveRecord: Encodable, Sendable {
    public enum Payload: Sendable {
        /// An externally-supplied detection alert; `appProto` names the
        /// protocol of the triggering traffic (`"http"`, …), when known.
        case alert(EveAlert, appProto: String?)
        case http(
            method: String?, host: String?, url: String?, userAgent: String?, status: Int?,
            ja4h: String? = nil)
        case dns(type: String, query: String?, qtype: String?, rcode: String?, answers: [String])
        case tls(
            sni: String?, version: String?, cipher: String?,
            ja3: String?, ja3s: String?, ja4: String?, ja4s: String?,
            subject: String?, issuer: String?, ja4x: String? = nil)
        case dtls(
            sni: String?, version: String?, cipher: String?,
            ja3: String?, ja3s: String?, ja4: String?, ja4s: String?,
            subject: String?, issuer: String?, ja4x: String? = nil)
        case ssh(
            client: String?, server: String?, hassh: String?, hasshServer: String?,
            hostKeyAlgorithm: String? = nil, hostKeyFingerprint: String? = nil)
        case quic(
            version: String?, sni: String?, alpn: String?, cipher: String? = nil,
            ja4: String?, ja4s: String? = nil, cyu: String? = nil)
        case flow(
            state: String?, service: String?, pktsToServer: Int, pktsToClient: Int,
            bytesToServer: Int, bytesToClient: Int, history: String?,
            ja4t: String? = nil, ja4ts: String? = nil)
        case fileinfo(fuid: String, mimeType: String?, size: Int, md5: String, sha256: String)
    }

    public let timestamp: String
    /// The Community ID flow hash, for cross-tool correlation.
    public let communityID: String?
    public let sourceIP: String
    public let sourcePort: UInt16?
    public let destinationIP: String
    public let destinationPort: UInt16?
    public let proto: String
    public let payload: Payload

    public var eventType: String {
        switch payload {
        case .alert: "alert"
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .dtls: "dtls"
        case .ssh: "ssh"
        case .quic: "quic"
        case .flow: "flow"
        case .fileinfo: "fileinfo"
        }
    }

    /// The application protocol, for the records that have one.
    var appProto: String? {
        switch payload {
        case .alert(_, let appProto): appProto
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .dtls: "dtls"
        case .ssh: "ssh"
        case .quic: "quic"
        case .flow(_, let service, _, _, _, _, _, _, _): service
        case .fileinfo: nil
        }
    }

    private enum CodingKeys: String, CodingKey {
        case timestamp
        case eventType = "event_type"
        case communityID = "community_id"
        case sourceIP = "src_ip"
        case sourcePort = "src_port"
        case destinationIP = "dest_ip"
        case destinationPort = "dest_port"
        case proto
        case appProto = "app_proto"
        case alert, http, dns, tls, dtls, ssh, quic, flow, fileinfo
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(timestamp, forKey: .timestamp)
        try container.encode(eventType, forKey: .eventType)
        try container.encodeIfPresent(communityID, forKey: .communityID)
        try container.encode(sourceIP, forKey: .sourceIP)
        try container.encodeIfPresent(sourcePort, forKey: .sourcePort)
        try container.encode(destinationIP, forKey: .destinationIP)
        try container.encodeIfPresent(destinationPort, forKey: .destinationPort)
        try container.encode(proto, forKey: .proto)
        try container.encodeIfPresent(appProto, forKey: .appProto)

        switch payload {
        case let .alert(alert, _):
            try container.encode(alert, forKey: .alert)
        case let .http(method, host, url, userAgent, status, ja4h):
            var http = container.nestedContainer(keyedBy: HTTPKeys.self, forKey: .http)
            try http.encodeIfPresent(host, forKey: .hostname)
            try http.encodeIfPresent(url, forKey: .url)
            try http.encodeIfPresent(method, forKey: .httpMethod)
            try http.encodeIfPresent(userAgent, forKey: .httpUserAgent)
            try http.encodeIfPresent(status, forKey: .status)
            try http.encodeIfPresent(ja4h, forKey: .ja4h)
        case let .dns(type, query, qtype, rcode, answers):
            var dns = container.nestedContainer(keyedBy: DNSKeys.self, forKey: .dns)
            try dns.encode(type, forKey: .type)
            try dns.encodeIfPresent(query, forKey: .rrname)
            try dns.encodeIfPresent(qtype, forKey: .rrtype)
            try dns.encodeIfPresent(rcode, forKey: .rcode)
            if !answers.isEmpty { try dns.encode(answers, forKey: .answers) }
        case let .tls(sni, version, cipher, ja3, ja3s, ja4, ja4s, subject, issuer, ja4x):
            var tls = container.nestedContainer(keyedBy: TLSKeys.self, forKey: .tls)
            try tls.encodeIfPresent(sni, forKey: .sni)
            try tls.encodeIfPresent(version, forKey: .version)
            try tls.encodeIfPresent(cipher, forKey: .cipher)
            try tls.encodeIfPresent(subject, forKey: .subject)
            try tls.encodeIfPresent(issuer, forKey: .issuer)
            if let ja3 { try tls.encode(["hash": ja3], forKey: .ja3) }
            if let ja3s { try tls.encode(["hash": ja3s], forKey: .ja3s) }
            try tls.encodeIfPresent(ja4, forKey: .ja4)
            try tls.encodeIfPresent(ja4s, forKey: .ja4s)
            try tls.encodeIfPresent(ja4x, forKey: .ja4x)
        case let .dtls(sni, version, cipher, ja3, ja3s, ja4, ja4s, subject, issuer, ja4x):
            var dtls = container.nestedContainer(keyedBy: TLSKeys.self, forKey: .dtls)
            try dtls.encodeIfPresent(sni, forKey: .sni)
            try dtls.encodeIfPresent(version, forKey: .version)
            try dtls.encodeIfPresent(cipher, forKey: .cipher)
            try dtls.encodeIfPresent(subject, forKey: .subject)
            try dtls.encodeIfPresent(issuer, forKey: .issuer)
            if let ja3 { try dtls.encode(["hash": ja3], forKey: .ja3) }
            if let ja3s { try dtls.encode(["hash": ja3s], forKey: .ja3s) }
            try dtls.encodeIfPresent(ja4, forKey: .ja4)
            try dtls.encodeIfPresent(ja4s, forKey: .ja4s)
            try dtls.encodeIfPresent(ja4x, forKey: .ja4x)
        case let .ssh(client, server, hassh, hasshServer, hostKeyAlgorithm, hostKeyFingerprint):
            var ssh = container.nestedContainer(keyedBy: SSHKeys.self, forKey: .ssh)
            if client != nil || hassh != nil {
                var side = ssh.nestedContainer(keyedBy: SSHSideKeys.self, forKey: .client)
                try side.encodeIfPresent(client, forKey: .softwareVersion)
                try side.encodeIfPresent(hassh, forKey: .hassh)
            }
            if server != nil || hasshServer != nil || hostKeyAlgorithm != nil || hostKeyFingerprint != nil {
                var side = ssh.nestedContainer(keyedBy: SSHSideKeys.self, forKey: .server)
                try side.encodeIfPresent(server, forKey: .softwareVersion)
                try side.encodeIfPresent(hasshServer, forKey: .hassh)
                try side.encodeIfPresent(hostKeyAlgorithm, forKey: .hostKeyAlgorithm)
                try side.encodeIfPresent(hostKeyFingerprint, forKey: .hostKeyFingerprint)
            }
        case let .quic(version, sni, alpn, cipher, ja4, ja4s, cyu):
            var quic = container.nestedContainer(keyedBy: QUICKeys.self, forKey: .quic)
            try quic.encodeIfPresent(version, forKey: .version)
            try quic.encodeIfPresent(sni, forKey: .sni)
            try quic.encodeIfPresent(alpn, forKey: .alpn)
            try quic.encodeIfPresent(cipher, forKey: .cipher)
            try quic.encodeIfPresent(ja4, forKey: .ja4)
            try quic.encodeIfPresent(ja4s, forKey: .ja4s)
            try quic.encodeIfPresent(cyu, forKey: .cyu)
        case let .flow(
            state, _, pktsToServer, pktsToClient, bytesToServer, bytesToClient, history, ja4t, ja4ts):
            var flow = container.nestedContainer(keyedBy: FlowKeys.self, forKey: .flow)
            try flow.encode(pktsToServer, forKey: .pktsToServer)
            try flow.encode(pktsToClient, forKey: .pktsToClient)
            try flow.encode(bytesToServer, forKey: .bytesToServer)
            try flow.encode(bytesToClient, forKey: .bytesToClient)
            try flow.encodeIfPresent(state, forKey: .state)
            try flow.encodeIfPresent(history, forKey: .history)
            try flow.encodeIfPresent(ja4t, forKey: .ja4t)
            try flow.encodeIfPresent(ja4ts, forKey: .ja4ts)
        case let .fileinfo(fuid, mimeType, size, md5, sha256):
            var file = container.nestedContainer(keyedBy: FileinfoKeys.self, forKey: .fileinfo)
            try file.encode(fuid, forKey: .fileid)
            try file.encodeIfPresent(mimeType, forKey: .mimeType)
            try file.encode(size, forKey: .size)
            if !md5.isEmpty { try file.encode(md5, forKey: .md5) }
            try file.encode(sha256, forKey: .sha256)
        }
    }

    private enum HTTPKeys: String, CodingKey {
        case hostname, url
        case httpMethod = "http_method"
        case httpUserAgent = "http_user_agent"
        case status, ja4h
    }
    private enum DNSKeys: String, CodingKey {
        case type, rrname, rrtype, rcode, answers
    }
    private enum TLSKeys: String, CodingKey {
        case sni, version, cipher, subject, issuer, ja3, ja3s, ja4, ja4s, ja4x
    }
    private enum SSHKeys: String, CodingKey {
        case client, server
    }
    private enum SSHSideKeys: String, CodingKey {
        case softwareVersion = "software_version"
        case hassh
        case hostKeyAlgorithm = "host_key_alg"
        case hostKeyFingerprint = "host_key_fingerprint"
    }
    private enum QUICKeys: String, CodingKey {
        case version, sni, alpn, cipher, ja4, ja4s, cyu
    }
    private enum FlowKeys: String, CodingKey {
        case pktsToServer = "pkts_toserver"
        case pktsToClient = "pkts_toclient"
        case bytesToServer = "bytes_toserver"
        case bytesToClient = "bytes_toclient"
        case state, history, ja4t, ja4ts
    }
    private enum FileinfoKeys: String, CodingKey {
        case fileid, size, md5, sha256
        case mimeType = "magic"
    }

    /// Suricata-style UTC timestamp: `2026-07-09T12:00:00.000000+0000`.
    static func timestamp(_ date: Date) -> String {
        let raw = date.timeIntervalSince1970
        // Outside the years 1 to 9999 only a formatter would do, and no
        // capture is from there.
        guard raw > -62_135_596_800, raw < 253_402_300_799 else {
            return raw > 0 ? "9999-12-31T23:59:59.999999+0000" : "0001-01-01T00:00:00.000000+0000"
        }
        let whole = raw.rounded(.down)
        var seconds = Int(whole)
        var micros = Int(((raw - whole) * 1_000_000).rounded())
        if micros >= 1_000_000 {
            seconds += 1
            micros -= 1_000_000
        }
        let days = (seconds >= 0 ? seconds : seconds - 86_399) / 86_400
        let time = seconds - days * 86_400
        // Days to a date, in years that start on 1 March so that a leap day
        // comes last. An era is the 400 years after which leap years repeat.
        let shifted = days + 719_468
        let era = (shifted >= 0 ? shifted : shifted - 146_096) / 146_097
        let dayOfEra = shifted - era * 146_097
        let yearOfEra = (dayOfEra - dayOfEra / 1460 + dayOfEra / 36_524 - dayOfEra / 146_096) / 365
        let dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
        let month = (5 * dayOfYear + 2) / 153
        let day = dayOfYear - (153 * month + 2) / 5 + 1
        let year = yearOfEra + era * 400 + (month >= 10 ? 1 : 0)

        return String(unsafeUninitializedCapacity: 31) { buffer in
            var end = 0
            func put(_ value: Int, digits: Int, then separator: StaticString) {
                var rest = value
                for index in stride(from: end + digits - 1, through: end, by: -1) {
                    buffer[index] = 0x30 + UInt8(rest % 10)
                    rest /= 10
                }
                end += digits
                for index in 0..<separator.utf8CodeUnitCount {
                    buffer[end] = separator.utf8Start[index]
                    end += 1
                }
            }
            put(year, digits: 4, then: "-")
            put(month < 10 ? month + 3 : month - 9, digits: 2, then: "-")
            put(day, digits: 2, then: "T")
            put(time / 3600, digits: 2, then: ":")
            put(time / 60 % 60, digits: 2, then: ":")
            put(time % 60, digits: 2, then: ".")
            put(micros, digits: 6, then: "+0000")
            return end
        }
    }
}

extension EveRecord {
    /// Builds an EVE record from a transaction, or nil for a type with no
    /// EVE mapping.
    public init?(transaction: Transaction, time: CaptureTime) {
        let common: (Payload) -> EveRecord = { payload in
            EveRecord(
                timestamp: EveRecord.timestamp(time.wallClock),
                communityID: EveRecord.communityID(for: transaction),
                sourceIP: transaction.client.address.description,
                sourcePort: transaction.client.port == 0 ? nil : transaction.client.port,
                destinationIP: transaction.server.address.description,
                destinationPort: transaction.server.port == 0 ? nil : transaction.server.port,
                proto: EveRecord.name(of: transaction.transport),
                payload: payload
            )
        }

        switch transaction.type {
        case "http":
            self = common(
                .http(
                    method: transaction.bufferText(.httpMethod),
                    host: transaction.bufferText(.httpHost),
                    url: transaction.bufferText(.httpUri),
                    userAgent: transaction.bufferText(.httpUserAgent),
                    status: transaction.bufferText(.httpStatus).flatMap(Int.init),
                    ja4h: transaction.bufferText(.httpJa4h)
                ))
        case "dns":
            self = common(
                .dns(
                    type: transaction.status == .unanswered ? "query" : "answer",
                    query: transaction.bufferText(.dnsQuery) ?? transaction.query,
                    qtype: DNSSummaryFields.queryType(fromQuerySummary: transaction.query),
                    rcode: DNSSummaryFields.responseCode(
                        fromResponseSummary: transaction.response),
                    answers: transaction.dnsAnswers.map(\.rdata)
                ))
        case "tls":
            self = common(
                .tls(
                    sni: transaction.bufferText(.tlsSni),
                    version: transaction.bufferText(.tlsVersion),
                    cipher: transaction.bufferText(.tlsCipher),
                    ja3: transaction.bufferText(.tlsJa3),
                    ja3s: transaction.bufferText(.tlsJa3s),
                    ja4: transaction.bufferText(.tlsJa4),
                    ja4s: transaction.bufferText(.tlsJa4s),
                    subject: transaction.certificates.first?.subject,
                    issuer: transaction.certificates.first?.issuer,
                    ja4x: transaction.bufferText(.tlsCertJa4x) ?? transaction.certificates.first?.ja4x
                ))
        case "dtls":
            self = common(
                .dtls(
                    sni: transaction.bufferText(.tlsSni),
                    version: transaction.bufferText(.tlsVersion),
                    cipher: transaction.bufferText(.tlsCipher),
                    ja3: transaction.bufferText(.tlsJa3),
                    ja3s: transaction.bufferText(.tlsJa3s),
                    ja4: transaction.bufferText(.tlsJa4),
                    ja4s: transaction.bufferText(.tlsJa4s),
                    subject: transaction.certificates.first?.subject,
                    issuer: transaction.certificates.first?.issuer,
                    ja4x: transaction.bufferText(.tlsCertJa4x) ?? transaction.certificates.first?.ja4x
                ))
        case "ssh":
            self = common(
                .ssh(
                    client: transaction.bufferText(.sshClientVersion),
                    server: transaction.bufferText(.sshServerVersion),
                    hassh: transaction.bufferText(.sshHassh),
                    hasshServer: transaction.bufferText(.sshHasshServer),
                    hostKeyAlgorithm: transaction.bufferText(.sshHostKeyAlgorithm),
                    hostKeyFingerprint: transaction.bufferText(.sshHostKeyFingerprint)
                ))
        case "quic":
            self = common(
                .quic(
                    version: transaction.bufferText(.tlsVersion),
                    sni: transaction.bufferText(.tlsSni),
                    alpn: transaction.bufferText(.tlsAlpn),
                    cipher: transaction.bufferText(.tlsCipher),
                    ja4: transaction.bufferText(.tlsJa4),
                    ja4s: transaction.bufferText(.tlsJa4s),
                    cyu: transaction.bufferText(.quicCyu)
                ))
        default:
            return nil
        }
    }

    /// Builds an EVE `fileinfo` record from a carved-file event. Suricata
    /// emits these separately from the carrying transaction's record.
    public init(file event: FileEvent) {
        self.init(
            timestamp: EveRecord.timestamp(event.time.wallClock),
            communityID: event.communityID
                ?? CommunityID.compute(
                    transport: event.transport, source: event.client, destination: event.server),
            sourceIP: event.client.address.description,
            sourcePort: event.client.port == 0 ? nil : event.client.port,
            destinationIP: event.server.address.description,
            destinationPort: event.server.port == 0 ? nil : event.server.port,
            proto: EveRecord.name(of: event.transport),
            payload: .fileinfo(
                fuid: event.file.fuid, mimeType: event.file.mimeType,
                size: event.file.totalBytes, md5: event.file.md5, sha256: event.file.sha256
            )
        )
    }

    /// Builds an EVE `alert` record for a detection hit on a transaction:
    /// the envelope (5-tuple, timestamp, Community ID, `app_proto`) comes
    /// from the transaction, the nested `alert` object from the detection
    /// layer.
    public init(alert: EveAlert, transaction: Transaction, time: CaptureTime) {
        self.init(
            timestamp: EveRecord.timestamp(time.wallClock),
            communityID: EveRecord.communityID(for: transaction),
            sourceIP: transaction.client.address.description,
            sourcePort: transaction.client.port == 0 ? nil : transaction.client.port,
            destinationIP: transaction.server.address.description,
            destinationPort: transaction.server.port == 0 ? nil : transaction.server.port,
            proto: EveRecord.name(of: transaction.transport),
            payload: .alert(alert, appProto: transaction.type)
        )
    }

    /// Builds an EVE `alert` record from an explicit envelope, for per-packet
    /// (non-transaction) detection hits.
    public init(
        alert: EveAlert,
        source: FlowEndpoint,
        destination: FlowEndpoint,
        transport: TransportProtocol,
        appProto: String? = nil,
        at date: Date,
        communityID: String? = nil
    ) {
        self.init(
            timestamp: EveRecord.timestamp(date),
            communityID: communityID
                ?? CommunityID.compute(
                    transport: transport, source: source, destination: destination),
            sourceIP: source.address.description,
            sourcePort: source.port == 0 ? nil : source.port,
            destinationIP: destination.address.description,
            destinationPort: destination.port == 0 ? nil : destination.port,
            proto: EveRecord.name(of: transport),
            payload: .alert(alert, appProto: appProto)
        )
    }

    /// Builds an EVE `flow` record from a completed flow.
    public init(flow: Flow) {
        self.init(
            timestamp: EveRecord.timestamp(flow.start),
            communityID: flow.communityID,
            sourceIP: flow.originator.address.description,
            sourcePort: flow.originator.port == 0 ? nil : flow.originator.port,
            destinationIP: flow.responder.address.description,
            destinationPort: flow.responder.port == 0 ? nil : flow.responder.port,
            proto: EveRecord.name(of: flow.transport),
            payload: .flow(
                state: flow.state.rawValue,
                service: flow.service,
                pktsToServer: flow.originatorPackets,
                pktsToClient: flow.responderPackets,
                bytesToServer: flow.originatorIPBytes,
                bytesToClient: flow.responderIPBytes,
                history: flow.history.isEmpty ? nil : flow.history,
                ja4t: flow.ja4t,
                ja4ts: flow.ja4ts
            )
        )
    }

    /// Suricata's name for a transport.
    static func name(of transport: TransportProtocol) -> String {
        switch transport {
        case .tcp: "TCP"
        case .udp: "UDP"
        case .icmpv6: "IPv6-ICMP"
        default: transport.name.uppercased()
        }
    }

    /// The Community ID for a transaction: the engine-stamped value when
    /// present (the normal case — same seed as the flow records), computed
    /// from the 5-tuple only for transactions built outside an engine.
    static func communityID(for transaction: Transaction) -> String? {
        transaction.communityID
            ?? CommunityID.compute(
                transport: transaction.transport,
                source: transaction.client,
                destination: transaction.server)
    }
}

/// Renders SwiftFlow's bus events into EVE JSON lines:
///
/// ```swift
/// let renderer = EveEventRenderer()
/// bus.subscribe { event in
///     for line in try! renderer.jsonLines(for: event) { write(line) }
/// }
/// ```
@available(*, deprecated, message: "Use SwiftBeatEVE from SwiftBeat 0.37.0 or later. SwiftFlowEVE will be removed in 0.12.0.")
public struct EveEventRenderer: Sendable {
    public init() {}

    /// The EVE records an event produces: flows → `flow`, transactions →
    /// their protocol record, files → `fileinfo`. Packets and weirds have
    /// no EVE mapping.
    public func records(for event: FlowEvent) -> [EveRecord] {
        switch event {
        case .packet, .weird, .activeFlows, .stream:
            // Suricata emits `flow` records at flow end; packets, live-flow
            // snapshots, raw stream deliveries, and weirds have no EVE type.
            return []
        case .flow(let flow):
            return [EveRecord(flow: flow)]
        case .transaction(let transaction, let time):
            return EveRecord(transaction: transaction, time: time).map { [$0] } ?? []
        case .file(let fileEvent):
            return [EveRecord(file: fileEvent)]
        }
    }

    /// One compact JSON line per record.
    public func jsonLines(for event: FlowEvent) throws -> [String] {
        try records(for: event).map(jsonLine(for:))
    }

    /// One compact JSON line for a single record — the entry point for
    /// records the bus doesn't carry, like a detection layer's
    /// ``EveRecord/init(alert:transaction:time:)`` alerts, so every EVE
    /// event type flows through one renderer.
    public func jsonLine(for record: EveRecord) throws -> String {
        record.jsonLine
    }
}
