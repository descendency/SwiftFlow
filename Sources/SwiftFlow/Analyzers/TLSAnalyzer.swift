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
            release()
            return .notTLS
        }
        guard buffer.count >= 5 else { return .needMore }
        guard TLSDecoder.looksLikeTLSRecord(buffer) else {
            release()
            return .notTLS
        }
        guard let tls = try? TLSDecoder.parse(buffer) else {
            release()
            return .notTLS
        }
        // If the server sent a TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3),
        // drop its completed record(s) from the buffer so the subsequent real
        // ServerHello isn't shadowed by `TLSDecoder`'s first-ServerHello rule.
        if tls.serverHello?.isHelloRetryRequest == true {
            var consumed = 0
            for record in tls.records {
                guard record.fragment.count == record.declaredLength else { break }
                consumed += 5 + record.declaredLength
                // Stop once we've stepped past the handshake record(s) holding the HRR.
                if record.isHandshake { break }
            }
            if consumed > 0 && consumed <= buffer.count {
                buffer = Data(buffer.dropFirst(consumed))
                if buffer.count >= 5,
                    TLSDecoder.looksLikeTLSRecord(buffer),
                    let next = try? TLSDecoder.parse(buffer)
                {
                    return .parsed(next)
                }
                return .needMore
            }
        }
        return .parsed(tls)
    }

    /// Releases buffered handshake bytes once parsing is finished or abandoned,
    /// so long-lived TLS connections don't retain up to `maxBuffer` bytes.
    mutating func release() {
        buffer = Data()
        rejected = true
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
    private var alertDescription: String?
    private var emitted = false
    private var clientBytes = 0
    private var serverBytes = 0

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            if clientHello == nil, !emitted {
                clientBytes += data.count
                if case let .parsed(tls) = clientParser.consume(data), let hello = tls.clientHello {
                    clientHello = hello
                    clientHelloTime = now
                    clientParser.release()
                }
            }
            return complete(at: now)

        case .data(.serverToClient, let data):
            if !serverSettled, !emitted {
                serverBytes += data.count
                switch serverParser.consume(data) {
                case .parsed(let tls):
                    absorbServerParse(tls)
                    if serverSettled || alerted {
                        serverParser.release()
                    }
                case .needMore, .notTLS:
                    break
                }
            }
            return complete(at: now)

        case .gap(.clientToServer, _):
            if clientHello == nil { clientParser.release() }
            return []

        case .gap(.serverToClient, _):
            if !serverSettled { serverParser.release() }
            return []

        case .closed:
            clientParser.release()
            serverParser.release()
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
        // Ignore TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3) so the analyzer
        // waits for the real ServerHello that follows.
        if serverHello == nil, let hello = tls.serverHello, !hello.isHelloRetryRequest {
            serverHello = hello
        }
        if !tls.certificates.isEmpty {
            certificates = tls.certificates
        }
        if let fatal = tls.alerts.first(where: { $0.isFatal }) {
            alerted = true
            alertDescription = fatal.descriptionName
        } else if let nonCloseNotify = tls.alerts.first(where: { $0.descriptionCode != 0 }) {
            alerted = true
            alertDescription = nonCloseNotify.descriptionName
        } else if tls.alerts.isEmpty && tls.records.contains(where: { $0.isAlert }) {
            // Encrypted or non-2-byte alert record during handshake.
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
            clientParser.release()
            serverParser.release()
            return [handshakeEvent(client: client, server: serverHello, status: .error, at: now)]
        }
        if let client = clientHello, let server = serverHello, serverSettled {
            emitted = true
            clientParser.release()
            serverParser.release()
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
            } ?? alertDescription ?? "handshake_failure"
        let start = clientHelloTime ?? now

        var buffers: [TransactionField: [UInt8]] = [:]
        if let sni = client.serverName {
            buffers[.tlsSni] = Array(sni.utf8)
        }
        buffers[.tlsJa3] = Array(client.ja3.utf8)
        buffers[.tlsJa4] = Array(client.ja4.utf8)
        if let server {
            buffers[.tlsJa3s] = Array(server.ja3s.utf8)
            buffers[.tlsJa4s] = Array(server.ja4s.utf8)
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
            bytesOut: clientBytes,
            bytesIn: serverBytes,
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
        if let sni = clientHello?.serverName {
            buffers[.tlsSni] = Array(sni.utf8)
        }
        if let ja3 = clientHello?.ja3 {
            buffers[.tlsJa3] = Array(ja3.utf8)
        }
        if let ja4 = clientHello?.ja4 {
            buffers[.tlsJa4] = Array(ja4.utf8)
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
            bytesOut: clientBytes,
            bytesIn: serverBytes,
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
    case 0x1304: "TLS_AES_128_CCM_SHA256"
    case 0x1305: "TLS_AES_128_CCM_8_SHA256"
    case 0x002F: "RSA_AES_128_CBC_SHA"
    case 0x0035: "RSA_AES_256_CBC_SHA"
    case 0x003C: "RSA_AES_128_CBC_SHA256"
    case 0x003D: "RSA_AES_256_CBC_SHA256"
    case 0x009C: "RSA_AES_128_GCM_SHA256"
    case 0x009D: "RSA_AES_256_GCM_SHA384"
    case 0x009E: "DHE_RSA_AES_128_GCM_SHA256"
    case 0x009F: "DHE_RSA_AES_256_GCM_SHA384"
    case 0xC009: "ECDHE_ECDSA_AES_128_CBC_SHA"
    case 0xC00A: "ECDHE_ECDSA_AES_256_CBC_SHA"
    case 0xC013: "ECDHE_RSA_AES_128_CBC_SHA"
    case 0xC014: "ECDHE_RSA_AES_256_CBC_SHA"
    case 0xC023: "ECDHE_ECDSA_AES_128_CBC_SHA256"
    case 0xC024: "ECDHE_ECDSA_AES_256_CBC_SHA384"
    case 0xC027: "ECDHE_RSA_AES_128_CBC_SHA256"
    case 0xC028: "ECDHE_RSA_AES_256_CBC_SHA384"
    case 0xC02B: "ECDHE_ECDSA_AES128_GCM_SHA256"
    case 0xC02C: "ECDHE_ECDSA_AES256_GCM_SHA384"
    case 0xC02F: "ECDHE_RSA_AES128_GCM_SHA256"
    case 0xC030: "ECDHE_RSA_AES256_GCM_SHA384"
    case 0xCCA8: "ECDHE_RSA_CHACHA20_POLY1305"
    case 0xCCA9: "ECDHE_ECDSA_CHACHA20_POLY1305"
    case 0xCCAA: "DHE_RSA_CHACHA20_POLY1305"
    default: String(format: "0x%04X", suite)
    }
}
