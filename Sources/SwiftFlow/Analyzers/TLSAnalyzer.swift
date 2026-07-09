import Foundation
import SwiftPacket

// ─────────────────────────────────────────────────────────────────────
// TLS analyzer, built on SwiftPacket's TLS decoder. The library parses
// records, hellos (SNI, ALPN, JA3/JA3S with GREASE handling), and
// TLS ≤ 1.2 certificate chains; this file accumulates each direction's
// reassembled bytes, decides when the handshake is "settled", and
// shapes the result into a neutral Transaction. This is the seam where
// SwiftPacket's TLS types stop.
// ─────────────────────────────────────────────────────────────────────

/// Accumulates one direction of a connection and re-parses it as TLS on
/// each delivery. Parsing the whole buffer again per segment is quadratic
/// in the worst case, but the buffer is capped and handshakes span only a
/// few segments.
struct TLSDirectionParser {
    enum Outcome {
        case needMore
        /// The latest parse of everything seen so far.
        case parsed(TLS)
        /// The stream isn't TLS; the caller should stop feeding us.
        case notTLS
    }

    private var buffer = Data()
    private var rejected = false

    /// Guards against unbounded buffering on non-TLS or malformed input.
    private let maxBuffer = 1 << 16

    mutating func consume(_ data: Data) -> Outcome {
        guard !rejected else { return .notTLS }
        buffer.append(data)
        if buffer.count > maxBuffer {
            rejected = true
            return .notTLS
        }
        guard buffer.count >= 5 else { return .needMore }
        guard TLSDecoder.looksLikeTLSRecord(buffer) else {
            rejected = true
            return .notTLS
        }
        guard let tls = try? TLSDecoder.parse(buffer) else {
            rejected = true
            return .notTLS
        }
        return .parsed(tls)
    }
}

/// Per-connection TLS analyzer. Reports the handshake as a transaction:
/// the ClientHello's SNI as the "query" and the ServerHello's negotiated
/// version + cipher as the "response", with JA3/JA3S, the negotiated ALPN
/// protocol, and (TLS ≤ 1.2) the server certificate chain along for the
/// ride. No decryption — only the cleartext handshake is inspected.
public struct TLSConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [443, 8443]

    /// The opening bytes look like a TLS record (handshake content type,
    /// SSL3/TLS version, nonzero length).
    public static func matchesContent(_ data: Data) -> Bool {
        TLSDecoder.looksLikeTLSRecord(data)
    }

    private let id: TCPConnectionID
    private var clientParser = TLSDirectionParser()
    private var serverParser = TLSDirectionParser()

    private var clientHello: TLSClientHello?
    private var clientHelloTime: Duration?
    private var serverHello: TLSServerHello?
    private var certificates: [X509Certificate] = []
    /// The server's flight is complete enough to report: certificates
    /// arrived, a non-handshake record followed the hello, or the
    /// negotiated version is 1.3 (whose certificates are encrypted).
    private var serverSettled = false
    private var alerted = false
    private var emitted = false

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            if clientHello == nil, !emitted,
                case let .parsed(tls) = clientParser.consume(data)
            {
                if let hello = tls.clientHello {
                    clientHello = hello
                    clientHelloTime = now
                }
            }
            return complete(at: now)

        case .data(.serverToClient, let data):
            if !serverSettled, !emitted {
                switch serverParser.consume(data) {
                case .parsed(let tls):
                    absorbServerParse(tls)
                case .needMore, .notTLS:
                    break
                }
            }
            return complete(at: now)

        case .gap:
            return []

        case .closed:
            // Whatever the server flight still owed us isn't coming.
            if !emitted, clientHello != nil, serverHello != nil {
                serverSettled = true
                return complete(at: now)
            }
            // A started-but-unfinished handshake is worth reporting.
            if !emitted, clientHello != nil, serverHello == nil, !alerted {
                emitted = true
                return [unansweredEvent()]
            }
            return []
        }
    }

    /// Updates handshake state from the latest parse of the server
    /// direction.
    private mutating func absorbServerParse(_ tls: TLS) {
        if serverHello == nil, let hello = tls.serverHello {
            serverHello = hello
        }
        if !tls.certificates.isEmpty {
            certificates = tls.certificates
        }
        if tls.records.contains(where: { $0.isAlert }) {
            alerted = true
        }
        if let hello = serverHello {
            let negotiatedTLS13 = hello.negotiatedVersion >= 0x0304
            let flightMovedOn = tls.records.contains {
                $0.isApplicationData || $0.isChangeCipherSpec
            }
            serverSettled = negotiatedTLS13 || !certificates.isEmpty || flightMovedOn
        }
    }

    /// Emits the handshake event once the picture is complete: an alert,
    /// or both hellos with the server's flight settled.
    private mutating func complete(at now: Duration) -> [Transaction] {
        guard !emitted else { return [] }

        if alerted, let client = clientHello {
            emitted = true
            return [handshakeEvent(client: client, server: nil, status: .error, at: now)]
        }
        if let client = clientHello, let server = serverHello, serverSettled {
            emitted = true
            return [handshakeEvent(client: client, server: server, status: .ok, at: now)]
        }
        return []
    }

    private func handshakeEvent(
        client: TLSClientHello,
        server: TLSServerHello?,
        status: Transaction.Status,
        at now: Duration
    ) -> Transaction {
        let query = client.serverName ?? tlsVersionName(client.legacyVersion)
        let response =
            server.map {
                "\(tlsVersionName($0.negotiatedVersion)), \(tlsCipherName($0.cipherSuite))"
            } ?? "handshake_failure"
        let start = clientHelloTime ?? now

        var buffers: [TransactionField: [UInt8]] = [:]
        if let sni = client.serverName {
            buffers[.tlsSni] = Array(sni.utf8)
        }
        buffers[.tlsJa3] = Array(client.ja3.utf8)
        if let server {
            buffers[.tlsJa3s] = Array(server.ja3s.utf8)
            buffers[.tlsVersion] = Array(tlsVersionName(server.negotiatedVersion).utf8)
            buffers[.tlsCipher] = Array(tlsCipherName(server.cipherSuite).utf8)
            if let alpn = server.alpnProtocol {
                buffers[.tlsAlpn] = Array(alpn.utf8)
            }
        }

        let chain = certificates.map(CertificateInfo.init(certificate:))
        if let leaf = chain.first {
            buffers[.tlsCertSubject] = Array(leaf.subject.utf8)
            buffers[.tlsCertIssuer] = Array(leaf.issuer.utf8)
            buffers[.tlsCertSerial] = Array(leaf.serial.utf8)
            buffers[.tlsCertFingerprint] = Array(leaf.colonSeparatedSHA1.utf8)
        }

        var event = Transaction(
            type: "tls",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: status == .ok ? now - start : nil,
            status: status,
            query: query,
            response: response,
            bytesOut: 0,
            bytesIn: 0,
            buffers: buffers
        )
        event.certificates = chain
        return event
    }

    private func unansweredEvent() -> Transaction {
        let query =
            clientHello?.serverName
            ?? clientHello.map { tlsVersionName($0.legacyVersion) }
        var buffers: [TransactionField: [UInt8]] = [:]
        if let ja3 = clientHello?.ja3 {
            buffers[.tlsJa3] = Array(ja3.utf8)
        }
        return Transaction(
            type: "tls",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: clientHelloTime ?? .zero,
            latency: nil,
            status: .unanswered,
            query: query,
            response: nil,
            bytesOut: 0,
            bytesIn: 0,
            buffers: buffers
        )
    }
}

extension CertificateInfo {
    /// The plain-value view of a parsed certificate.
    init(certificate: X509Certificate) {
        self.init(
            subject: String(describing: certificate.subject),
            issuer: String(describing: certificate.issuer),
            serial: certificate.serialNumberHex,
            version: certificate.version,
            notBeforeSeconds: certificate.notBefore.timeIntervalSince1970,
            notAfterSeconds: certificate.notAfter.timeIntervalSince1970,
            keyAlgorithm: certificate.publicKeyAlgorithm,
            signatureAlgorithm: certificate.signatureAlgorithm,
            keyBits: certificate.publicKeyBits,
            sanDNS: certificate.subjectAlternativeNames.compactMap {
                if case let .dns(name) = $0 { name } else { nil }
            },
            sha1: certificate.sha1Fingerprint,
            sha256: certificate.sha256Fingerprint,
            isCA: certificate.isCA,
            isSelfIssued: certificate.isSelfIssued
        )
    }
}

/// Human-readable TLS version name.
func tlsVersionName(_ version: UInt16) -> String {
    switch version {
    case 0x0300: "SSL 3.0"
    case 0x0301: "TLS 1.0"
    case 0x0302: "TLS 1.1"
    case 0x0303: "TLS 1.2"
    case 0x0304: "TLS 1.3"
    default: String(format: "0x%04X", version)
    }
}

/// Human-readable cipher-suite name for common suites; hex otherwise.
func tlsCipherName(_ suite: UInt16) -> String {
    switch suite {
    case 0x1301: "TLS_AES_128_GCM_SHA256"
    case 0x1302: "TLS_AES_256_GCM_SHA384"
    case 0x1303: "TLS_CHACHA20_POLY1305_SHA256"
    case 0xC02B: "ECDHE_ECDSA_AES128_GCM_SHA256"
    case 0xC02C: "ECDHE_ECDSA_AES256_GCM_SHA384"
    case 0xC02F: "ECDHE_RSA_AES128_GCM_SHA256"
    case 0xC030: "ECDHE_RSA_AES256_GCM_SHA384"
    default: String(format: "0x%04X", suite)
    }
}
