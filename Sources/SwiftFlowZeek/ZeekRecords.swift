import Foundation
import SwiftFlowCore

// Zeek-style TSV renderers over SwiftFlow's neutral events. This module
// never imports SwiftPacket — the neutral boundary types are all it needs —
// and the core stays schema-agnostic (SwiftFlow doesn't know what conn.log
// looks like; this companion does).

/// A TSV cell: `nil` renders as Zeek's unset marker `-`, an empty string as
/// `(empty)`, and control characters and backslashes are escaped so untrusted wire
/// values cannot corrupt column counts or inject forged log lines.
func tsv(_ value: String?) -> String {
    guard let value else { return "-" }
    if value.isEmpty { return "(empty)" }
    return tsvEscape(value)
}

func tsvEscape(_ value: String) -> String {
    // A wire value of "-" must not read as an unset field.
    if value == "-" { return "\\x2d" }
    guard value.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F || $0 == 0x5C })
    else { return value }
    var out = ""
    out.reserveCapacity(value.count + 4)
    for scalar in value.unicodeScalars {
        switch scalar.value {
        case 0x5C: out.append("\\\\")
        case 0..<0x20, 0x7F:
            out.append(scalar.value < 0x10 ? "\\x0" : "\\x")
            out.append(String(scalar.value, radix: 16))
        default: out.unicodeScalars.append(scalar)
        }
    }
    return out
}

/// Formats a Unix timestamp the way Zeek log lines do.
func tsvTime(_ seconds: Double) -> String { String(format: "%.6f", seconds) }

/// A `Duration` as fractional seconds, for latency columns.
func seconds(_ duration: Duration) -> Double {
    Double(duration.components.seconds) + Double(duration.components.attoseconds) / 1e18
}

/// One `conn.log` line — a completed flow with Zeek's field names and
/// semantics (ICMP type/code in the port columns, `conn_state`, history,
/// Community ID).
public struct ConnLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var proto: String
    public var service: String?
    public var duration: Double
    public var originatorBytes: Int
    public var responderBytes: Int
    public var connectionState: String
    public var history: String
    public var originatorPackets: Int
    public var originatorIPBytes: Int
    public var responderPackets: Int
    public var responderIPBytes: Int
    public var communityID: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case proto, service, duration
        case originatorBytes = "orig_bytes"
        case responderBytes = "resp_bytes"
        case connectionState = "conn_state"
        case history
        case originatorPackets = "orig_pkts"
        case originatorIPBytes = "orig_ip_bytes"
        case responderPackets = "resp_pkts"
        case responderIPBytes = "resp_ip_bytes"
        case communityID = "community_id"
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "service", "duration", "orig_bytes", "resp_bytes",
        "conn_state", "history", "orig_pkts", "orig_ip_bytes",
        "resp_pkts", "resp_ip_bytes", "community_id",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            tsvTime(ts), uid,
            originatorAddress, String(originatorPort),
            responderAddress, String(responderPort),
            proto, tsv(service),
            String(format: "%.6f", duration),
            String(originatorBytes), String(responderBytes),
            connectionState, history.isEmpty ? "-" : history,
            String(originatorPackets), String(originatorIPBytes),
            String(responderPackets), String(responderIPBytes),
            tsv(communityID),
        ].joined(separator: "\t")
    }

    public init(flow: Flow) {
        ts = flow.start.timeIntervalSince1970
        uid = flow.uid
        originatorAddress = flow.originator.address.description
        originatorPort = flow.reportedOriginatorPort
        responderAddress = flow.responder.address.description
        responderPort = flow.reportedResponderPort
        proto = flow.transport.name
        service = flow.service
        duration = flow.duration
        originatorBytes = flow.originatorBytes
        responderBytes = flow.responderBytes
        connectionState = flow.state.rawValue
        history = flow.history
        originatorPackets = flow.originatorPackets
        originatorIPBytes = flow.originatorIPBytes
        responderPackets = flow.responderPackets
        responderIPBytes = flow.responderIPBytes
        communityID = flow.communityID
    }
}

/// One `weird.log` line — a protocol anomaly.
public struct WeirdLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String?
    public var originatorPort: UInt16?
    public var responderAddress: String?
    public var responderPort: UInt16?
    /// The anomaly name (`bad_IP_checksum`, `decode_failure`, `content_gap`).
    public var name: String
    /// Optional extra context (the decoder's reason, the gap size, …).
    public var addl: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case name, addl
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "name", "addl",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            tsvTime(ts), tsv(uid),
            tsv(originatorAddress), tsv(originatorPort.map(String.init)),
            tsv(responderAddress), tsv(responderPort.map(String.init)),
            tsvEscape(name), tsv(addl),
        ].joined(separator: "\t")
    }

    public init(weird: Weird) {
        ts = weird.timestamp.timeIntervalSince1970
        uid = weird.uid
        originatorAddress = weird.source?.address.description
        originatorPort = weird.source.flatMap { $0.port == 0 ? nil : $0.port }
        responderAddress = weird.destination?.address.description
        responderPort = weird.destination.flatMap { $0.port == 0 ? nil : $0.port }
        name = weird.name
        addl = weird.detail
    }
}

/// One `files.log` line — a carved file, linked to its flow by `conn_uid`.
public struct FilesLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var fuid: String
    public var uid: String?
    public var source: String
    /// Whether the transaction's originator sent the file (Zeek `is_orig`).
    public var isOrig: Bool
    public var mimeType: String?
    public var totalBytes: Int
    public var md5: String
    public var sha256: String

    private enum CodingKeys: String, CodingKey {
        case ts, fuid
        case uid = "conn_uid"
        case source
        case isOrig = "is_orig"
        case mimeType = "mime_type"
        case totalBytes = "total_bytes"
        case md5, sha256
    }

    public static let logHeader = [
        "ts", "fuid", "conn_uid", "source", "is_orig", "mime_type",
        "total_bytes", "md5", "sha256",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            tsvTime(ts), fuid, tsv(uid), source,
            isOrig ? "T" : "F",
            tsv(mimeType), String(totalBytes), md5.isEmpty ? "-" : md5, sha256,
        ].joined(separator: "\t")
    }

    public init(event: FileEvent) {
        ts = event.time.wallClock.timeIntervalSince1970
        fuid = event.file.fuid
        uid = event.uid
        source = event.file.source
        isOrig = event.file.fromClient
        mimeType = event.file.mimeType
        totalBytes = event.file.totalBytes
        md5 = event.file.md5
        sha256 = event.file.sha256
    }
}

/// One `x509.log` line — one certificate seen in a TLS handshake, linked to
/// its connection by `uid` (Zeek emits one line per chain element too).
public struct X509LogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var fingerprint: String
    public var version: Int
    public var serial: String
    public var subject: String
    public var issuer: String
    public var notValidBefore: Double
    public var notValidAfter: Double
    public var keyAlgorithm: String
    public var signatureAlgorithm: String
    public var keyLength: Int?
    public var sanDNS: [String]

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case fingerprint
        case version = "certificate.version"
        case serial = "certificate.serial"
        case subject = "certificate.subject"
        case issuer = "certificate.issuer"
        case notValidBefore = "certificate.not_valid_before"
        case notValidAfter = "certificate.not_valid_after"
        case keyAlgorithm = "certificate.key_alg"
        case signatureAlgorithm = "certificate.sig_alg"
        case keyLength = "certificate.key_length"
        case sanDNS = "san.dns"
    }

    public static let logHeader = [
        "ts", "uid", "fingerprint",
        "certificate.version", "certificate.serial",
        "certificate.subject", "certificate.issuer",
        "certificate.not_valid_before", "certificate.not_valid_after",
        "certificate.key_alg", "certificate.sig_alg",
        "certificate.key_length", "san.dns",
    ].joined(separator: "\t")

    public var logLine: String {
        [
            tsvTime(ts), tsv(uid), fingerprint,
            String(version), tsvEscape(serial), tsvEscape(subject), tsvEscape(issuer),
            String(format: "%.6f", notValidBefore),
            String(format: "%.6f", notValidAfter),
            tsvEscape(keyAlgorithm), tsvEscape(signatureAlgorithm),
            tsv(keyLength.map(String.init)),
            sanDNS.isEmpty ? "-" : tsvEscape(sanDNS.joined(separator: ",")),
        ].joined(separator: "\t")
    }

    public init(certificate: CertificateInfo, uid: String?, date: Date) {
        ts = date.timeIntervalSince1970
        self.uid = uid
        fingerprint = certificate.sha1
        version = certificate.version
        serial = certificate.serial
        subject = certificate.subject
        issuer = certificate.issuer
        notValidBefore = certificate.notBeforeSeconds
        notValidAfter = certificate.notAfterSeconds
        keyAlgorithm = certificate.keyAlgorithm
        signatureAlgorithm = certificate.signatureAlgorithm
        keyLength = certificate.keyBits
        sanDNS = certificate.sanDNS
    }

    /// The records for a TLS or DTLS transaction's certificate chain, in wire
    /// order (leaf first); empty for events without certificates.
    public static func records(transaction: Transaction, time: CaptureTime) -> [X509LogRecord] {
        guard transaction.type == "tls" || transaction.type == "dtls" else { return [] }
        return transaction.certificates.map {
            X509LogRecord(certificate: $0, uid: transaction.uid, date: time.wallClock)
        }
    }
}
