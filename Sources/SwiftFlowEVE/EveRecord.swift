import Foundation
import SwiftFlow

/// A Suricata EVE JSON record — `event_type` of `http`, `dns`, `tls`,
/// `ssh`, `flow`, or `fileinfo`, built from SwiftFlow's neutral events. All
/// records share the flat 5-tuple envelope Suricata uses, with a nested
/// object named after the event type.
///
/// Encoded by hand (rather than one Codable per type) so the records share
/// the envelope and each contributes only its own object. This module never
/// imports SwiftPacket.
public struct EveRecord: Encodable, Sendable {
    public enum Payload: Sendable {
        case http(method: String?, host: String?, url: String?, userAgent: String?, status: Int?)
        case dns(query: String?, qtype: String?, rcode: String?, answers: [String])
        case tls(
            sni: String?, version: String?, cipher: String?, ja3: String?, ja3s: String?,
            subject: String?, issuer: String?)
        case ssh(client: String?, server: String?, hassh: String?, hasshServer: String?)
        case flow(
            state: String?, pktsToServer: Int, pktsToClient: Int,
            bytesToServer: Int, bytesToClient: Int, history: String?)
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
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .ssh: "ssh"
        case .flow: "flow"
        case .fileinfo: "fileinfo"
        }
    }

    /// The application protocol, for the records that have one.
    private var appProto: String? {
        switch payload {
        case .http: "http"
        case .dns: "dns"
        case .tls: "tls"
        case .ssh: "ssh"
        case .flow, .fileinfo: nil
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
        case http, dns, tls, ssh, flow, fileinfo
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
        case let .http(method, host, url, userAgent, status):
            var http = container.nestedContainer(keyedBy: HTTPKeys.self, forKey: .http)
            try http.encodeIfPresent(host, forKey: .hostname)
            try http.encodeIfPresent(url, forKey: .url)
            try http.encodeIfPresent(method, forKey: .httpMethod)
            try http.encodeIfPresent(userAgent, forKey: .httpUserAgent)
            try http.encodeIfPresent(status, forKey: .status)
        case let .dns(query, qtype, rcode, answers):
            var dns = container.nestedContainer(keyedBy: DNSKeys.self, forKey: .dns)
            try dns.encode("answer", forKey: .type)
            try dns.encodeIfPresent(query, forKey: .rrname)
            try dns.encodeIfPresent(qtype, forKey: .rrtype)
            try dns.encodeIfPresent(rcode, forKey: .rcode)
            if !answers.isEmpty { try dns.encode(answers, forKey: .answers) }
        case let .tls(sni, version, cipher, ja3, ja3s, subject, issuer):
            var tls = container.nestedContainer(keyedBy: TLSKeys.self, forKey: .tls)
            try tls.encodeIfPresent(sni, forKey: .sni)
            try tls.encodeIfPresent(version, forKey: .version)
            try tls.encodeIfPresent(cipher, forKey: .cipher)
            try tls.encodeIfPresent(subject, forKey: .subject)
            try tls.encodeIfPresent(issuer, forKey: .issuer)
            if let ja3 { try tls.encode(["hash": ja3], forKey: .ja3) }
            if let ja3s { try tls.encode(["hash": ja3s], forKey: .ja3s) }
        case let .ssh(client, server, hassh, hasshServer):
            var ssh = container.nestedContainer(keyedBy: SSHKeys.self, forKey: .ssh)
            if client != nil || hassh != nil {
                var side = ssh.nestedContainer(keyedBy: SSHSideKeys.self, forKey: .client)
                try side.encodeIfPresent(client, forKey: .softwareVersion)
                try side.encodeIfPresent(hassh, forKey: .hassh)
            }
            if server != nil || hasshServer != nil {
                var side = ssh.nestedContainer(keyedBy: SSHSideKeys.self, forKey: .server)
                try side.encodeIfPresent(server, forKey: .softwareVersion)
                try side.encodeIfPresent(hasshServer, forKey: .hassh)
            }
        case let .flow(state, pktsToServer, pktsToClient, bytesToServer, bytesToClient, history):
            var flow = container.nestedContainer(keyedBy: FlowKeys.self, forKey: .flow)
            try flow.encode(pktsToServer, forKey: .pktsToServer)
            try flow.encode(pktsToClient, forKey: .pktsToClient)
            try flow.encode(bytesToServer, forKey: .bytesToServer)
            try flow.encode(bytesToClient, forKey: .bytesToClient)
            try flow.encodeIfPresent(state, forKey: .state)
            try flow.encodeIfPresent(history, forKey: .history)
        case let .fileinfo(fuid, mimeType, size, md5, sha256):
            var file = container.nestedContainer(keyedBy: FileinfoKeys.self, forKey: .fileinfo)
            try file.encode(fuid, forKey: .fileid)
            try file.encodeIfPresent(mimeType, forKey: .mimeType)
            try file.encode(size, forKey: .size)
            try file.encode(md5, forKey: .md5)
            try file.encode(sha256, forKey: .sha256)
        }
    }

    private enum HTTPKeys: String, CodingKey {
        case hostname, url
        case httpMethod = "http_method"
        case httpUserAgent = "http_user_agent"
        case status
    }
    private enum DNSKeys: String, CodingKey {
        case type, rrname, rrtype, rcode, answers
    }
    private enum TLSKeys: String, CodingKey {
        case sni, version, cipher, subject, issuer, ja3, ja3s
    }
    private enum SSHKeys: String, CodingKey {
        case client, server
    }
    private enum SSHSideKeys: String, CodingKey {
        case softwareVersion = "software_version"
        case hassh
    }
    private enum FlowKeys: String, CodingKey {
        case pktsToServer = "pkts_toserver"
        case pktsToClient = "pkts_toclient"
        case bytesToServer = "bytes_toserver"
        case bytesToClient = "bytes_toclient"
        case state, history
    }
    private enum FileinfoKeys: String, CodingKey {
        case fileid, size, md5, sha256
        case mimeType = "magic"
    }

    /// Suricata-style timestamp: `2026-07-09T12:00:00.000000-0400`.
    static func timestamp(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ss.SSSSSSZ"
        return formatter.string(from: date)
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
                proto: transaction.transport.name.uppercased(),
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
                    status: transaction.bufferText(.httpStatus).flatMap(Int.init)
                ))
        case "dns":
            self = common(
                .dns(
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
                    subject: transaction.certificates.first?.subject,
                    issuer: transaction.certificates.first?.issuer
                ))
        case "ssh":
            self = common(
                .ssh(
                    client: transaction.bufferText(.sshClientVersion),
                    server: transaction.bufferText(.sshServerVersion),
                    hassh: transaction.bufferText(.sshHassh),
                    hasshServer: transaction.bufferText(.sshHasshServer)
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
            communityID: CommunityID.compute(
                transport: event.transport, source: event.client, destination: event.server),
            sourceIP: event.client.address.description,
            sourcePort: event.client.port == 0 ? nil : event.client.port,
            destinationIP: event.server.address.description,
            destinationPort: event.server.port == 0 ? nil : event.server.port,
            proto: event.transport.name.uppercased(),
            payload: .fileinfo(
                fuid: event.file.fuid, mimeType: event.file.mimeType,
                size: event.file.totalBytes, md5: event.file.md5, sha256: event.file.sha256
            )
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
            proto: flow.transport.name.uppercased(),
            payload: .flow(
                state: flow.state.rawValue,
                pktsToServer: flow.originatorPackets,
                pktsToClient: flow.responderPackets,
                bytesToServer: flow.originatorIPBytes,
                bytesToClient: flow.responderIPBytes,
                history: flow.history.isEmpty ? nil : flow.history
            )
        )
    }

    /// The Community ID for a transaction's 5-tuple.
    static func communityID(for transaction: Transaction) -> String? {
        CommunityID.compute(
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
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try records(for: event).map { record in
            String(decoding: try encoder.encode(record), as: UTF8.self)
        }
    }
}
