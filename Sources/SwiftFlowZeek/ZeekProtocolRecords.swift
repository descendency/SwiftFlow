import Foundation
import SwiftFlowCore

/// One `http.log` line: a request/response paired by the HTTP analyzer,
/// linked to its connection by `uid`.
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct HTTPLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var method: String?
    public var host: String?
    public var uri: String?
    public var userAgent: String?
    public var statusCode: Int?
    public var duration: Double?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case method, host, uri
        case userAgent = "user_agent"
        case statusCode = "status_code"
        case duration
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "method", "host", "uri", "user_agent", "status_code", "duration",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(method)
        line.add(host)
        line.add(uri)
        line.add(userAgent)
        line.add(statusCode)
        line.add(seconds: duration)
        return line.text
    }

    public init?(transaction: Transaction, time: CaptureTime) {
        guard transaction.type == "http" else { return nil }
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        method = transaction.bufferText(.httpMethod)
        host = transaction.bufferText(.httpHost)
        uri = transaction.bufferText(.httpUri)
        userAgent = transaction.bufferText(.httpUserAgent)
        statusCode = transaction.bufferText(.httpStatus).flatMap(Int.init)
        duration = transaction.latency.map(seconds)
    }
}

/// One `dns.log` line. The bus carries paired DNS transactions with
/// structured answers, so this includes the query name and type, the
/// response code, and — Zeek-style — the answer rdata and TTL vectors.
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct DNSLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var proto: String
    public var query: String?
    public var queryType: String?
    public var responseCode: String?
    /// Answer rdata, in wire order, as Zeek's `answers` vector.
    public var answers: [String]?
    /// Answer TTLs, parallel to `answers` (Zeek's `TTLs`).
    public var ttls: [Double]?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case proto, query
        case queryType = "qtype"
        case responseCode = "rcode"
        case answers
        case ttls = "TTLs"
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "proto", "query", "qtype", "rcode", "answers", "TTLs",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(verbatim: proto)
        line.add(query)
        line.add(queryType)
        line.add(responseCode)
        line.add(answers)
        line.add(seconds: ttls)
        return line.text
    }

    public init?(transaction: Transaction, time: CaptureTime) {
        guard transaction.type == "dns" else { return nil }
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        proto = zeekName(transaction.transport)
        query = transaction.bufferText(.dnsQuery) ?? transaction.query
        queryType = DNSSummaryFields.queryType(fromQuerySummary: transaction.query)
        responseCode = DNSSummaryFields.responseCode(fromResponseSummary: transaction.response)
        if !transaction.dnsAnswers.isEmpty {
            answers = transaction.dnsAnswers.map(\.rdata)
            ttls = transaction.dnsAnswers.map { Double($0.ttl) }
        }
    }
}

/// One `ssl.log` line: the negotiated TLS handshake — version, cipher, SNI,
/// the ALPN protocol the server selected (Zeek's `next_protocol`), and
/// JA3/JA3S fingerprints. No decryption — handshake metadata only.
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct SSLLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var version: String?
    public var cipher: String?
    public var serverName: String?
    public var nextProtocol: String?
    public var ja3: String?
    public var ja3s: String?
    /// Leaf-certificate identity (TLS ≤ 1.2; nil when encrypted).
    public var subject: String?
    public var issuer: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case version, cipher
        case serverName = "server_name"
        case nextProtocol = "next_protocol"
        case ja3, ja3s
        case subject, issuer
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "version", "cipher", "server_name", "next_protocol", "ja3", "ja3s",
        "subject", "issuer",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(version)
        line.add(cipher)
        line.add(serverName)
        line.add(nextProtocol)
        line.add(ja3)
        line.add(ja3s)
        line.add(subject)
        line.add(issuer)
        return line.text
    }

    public init?(transaction: Transaction, time: CaptureTime) {
        guard transaction.type == "tls" || transaction.type == "dtls" else { return nil }
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        serverName = transaction.bufferText(.tlsSni)
        nextProtocol = transaction.bufferText(.tlsAlpn)
        ja3 = transaction.bufferText(.tlsJa3)
        ja3s = transaction.bufferText(.tlsJa3s)
        subject = transaction.certificates.first?.subject
        issuer = transaction.certificates.first?.issuer
        // Prefer the analyzer's typed fields; fall back to parsing the
        // rendered "version, cipher" response (skipping error-only responses
        // like "handshake_failure" which contain no version).
        version = transaction.bufferText(.tlsVersion)
        cipher = transaction.bufferText(.tlsCipher)
        if version == nil || cipher == nil,
            transaction.status != .error,
            let response = transaction.response,
            response.contains(", ")
        {
            let parts = response.components(separatedBy: ", ")
            version = version ?? parts.first
            cipher = cipher ?? (parts.count > 1 ? parts[1] : nil)
        }
    }
}

/// One `ssh.log` line: the cleartext SSH identification exchange and the
/// HASSH/HASSHServer fingerprints derived from the KEXINIT algorithm lists.
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct SSHLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var client: String?
    public var server: String?
    public var hassh: String?
    public var hasshServer: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case client, server, hassh
        case hasshServer = "hasshServer"
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "client", "server", "hassh", "hasshServer",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(client)
        line.add(server)
        line.add(hassh)
        line.add(hasshServer)
        return line.text
    }

    public init?(transaction: Transaction, time: CaptureTime) {
        guard transaction.type == "ssh" else { return nil }
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        client = transaction.bufferText(.sshClientVersion)
        server = transaction.bufferText(.sshServerVersion)
        hassh = transaction.bufferText(.sshHassh)
        hasshServer = transaction.bufferText(.sshHasshServer)
    }
}

/// One `quic.log` line: a decrypted QUIC v1/v2 Initial handshake carrying
/// version, SNI (`server_name`), ALPN (`next_protocol`), and FoxIO QUIC JA4
/// (`q13d...`).
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct QUICLogRecord: Codable, Sendable, Equatable {
    public var ts: Double
    public var uid: String?
    public var originatorAddress: String
    public var originatorPort: UInt16
    public var responderAddress: String
    public var responderPort: UInt16
    public var version: String?
    public var serverName: String?
    public var nextProtocol: String?
    public var ja4: String?

    private enum CodingKeys: String, CodingKey {
        case ts, uid
        case originatorAddress = "id.orig_h"
        case originatorPort = "id.orig_p"
        case responderAddress = "id.resp_h"
        case responderPort = "id.resp_p"
        case version
        case serverName = "server_name"
        case nextProtocol = "next_protocol"
        case ja4
    }

    public static let logHeader = [
        "ts", "uid", "id.orig_h", "id.orig_p", "id.resp_h", "id.resp_p",
        "version", "server_name", "next_protocol", "ja4",
    ].joined(separator: "\t")

    public var logLine: String {
        var line = TSVLine()
        line.addConnection(
            ts: ts, uid: uid, originator: (originatorAddress, originatorPort),
            responder: (responderAddress, responderPort))
        line.add(version)
        line.add(serverName)
        line.add(nextProtocol)
        line.add(ja4)
        return line.text
    }

    public init?(transaction: Transaction, time: CaptureTime) {
        guard transaction.type == "quic" else { return nil }
        ts = time.start(of: transaction)
        uid = transaction.uid
        originatorAddress = transaction.client.address.description
        originatorPort = transaction.client.port
        responderAddress = transaction.server.address.description
        responderPort = transaction.server.port
        version = transaction.bufferText(.tlsVersion)
        serverName = transaction.bufferText(.tlsSni)
        nextProtocol = transaction.bufferText(.tlsAlpn)
        ja4 = transaction.bufferText(.tlsJa4)
    }
}
