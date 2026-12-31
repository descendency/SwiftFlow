import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// TLS analyzer + offline TLS 1.2 / 1.3 decryption pipeline, built on
// SwiftPacketCore's stateless `TLSDecoder`, `SSLKeyLog`,
// `TLS13TrafficKeys`, and `TLS12KeyBlock`.
// ─────────────────────────────────────────────────────────────────────

/// Accumulates one direction of a connection and parses it as TLS each time
/// another record is complete.
struct TLSDirectionParser: Sendable {
    enum Outcome {
        case needMore
        /// The latest parse of everything seen so far.
        case parsed(TLS)
        /// The stream isn't TLS; the caller should stop feeding us.
        case notTLS
    }

    private var buffer = Data()
    private var rejected = false
    /// Length of the complete records at the front of `buffer`.
    private var completeLength = 0
    /// `completeLength` at the last parse.
    private var parsedLength = 0
    private var parseCount = 0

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
        measureCompleteRecords()
        // Every parse starts over, so a handshake chopped into tiny records is
        // parsed in growing steps instead of once for each.
        guard completeLength > parsedLength,
            parseCount < 32 || completeLength - parsedLength >= parsedLength / 8
        else { return .needMore }
        return parse()
    }

    /// Parses whatever arrived since the last parse, once no more will.
    mutating func finish() -> TLS? {
        guard !rejected, buffer.count >= 5, buffer.count > parsedLength,
            case .parsed(let tls) = parse()
        else { return nil }
        return tls
    }

    private mutating func parse() -> Outcome {
        parsedLength = completeLength
        parseCount += 1
        guard let tls = try? TLSDecoder.parse(buffer) else {
            release()
            return .notTLS
        }
        // If the server sent only a TLS 1.3 HelloRetryRequest (RFC 8446 §4.1.3),
        // drop its completed record(s) from the buffer so the subsequent real
        // ServerHello arrives cleanly.
        if tls.serverHello?.isHelloRetryRequest == true {
            var consumed = 0
            for record in tls.records {
                guard record.isComplete else { break }
                consumed += record.wireLength
                if record.isHandshake { break }
            }
            if consumed > 0 && consumed <= buffer.count {
                buffer = Data(buffer.dropFirst(consumed))
                completeLength = 0
                parsedLength = 0
                return buffer.isEmpty ? .needMore : consume(Data())
            }
        }
        return .parsed(tls)
    }

    private mutating func measureCompleteRecords() {
        completeLength = buffer.withUnsafeBytes { bytes in
            var end = completeLength
            while end + 5 <= bytes.count {
                let next = end + 5 + (Int(bytes[end + 3]) << 8 | Int(bytes[end + 4]))
                guard next <= bytes.count else { break }
                end = next
            }
            return end
        }
    }

    /// Releases buffered handshake bytes once parsing is finished or abandoned.
    mutating func release() {
        buffer = Data()
        rejected = true
    }
}

/// Follows the client's records up to TLS 1.2, to see whether it accepts the
/// server's certificate: it then turns encryption on, and otherwise it sends an
/// alert in cleartext.
private struct TLSClientVerdict: Sendable {
    private(set) var isDecided = false
    private(set) var isRejection = false
    /// The record header, and the content of an alert.
    private var bytes: [UInt8] = []
    private var bytesToSkip = 0

    mutating func consume(_ data: Data) {
        var rest = data[...]
        while !isDecided, !rest.isEmpty {
            if bytesToSkip > 0 {
                let count = min(bytesToSkip, rest.count)
                bytesToSkip -= count
                rest = rest.dropFirst(count)
                continue
            }
            bytes.append(rest.removeFirst())
            guard bytes.count >= 5 else { continue }
            let length = Int(bytes[3]) << 8 | Int(bytes[4])
            switch bytes[0] {
            case 21 where length == 2:
                guard bytes.count == 7 else { continue }
                // Fatal, or a warning that the client gives up: close_notify
                // or user_canceled.
                if bytes[5] == 2 || bytes[6] == 0 || bytes[6] == 90 {
                    (isDecided, isRejection) = (true, true)
                }
            case 21, 22:
                bytesToSkip = length
            default:
                isDecided = true
            }
            bytes.removeAll(keepingCapacity: true)
        }
    }

    /// Nothing more can be learned from this direction.
    mutating func finish() { isDecided = true }
}

/// Per-direction record-framing & decryption engine for offline TLS 1.2 / 1.3
/// decryption using `SSLKeyLog`.
private struct TLSDecryptDirection: Sendable {
    enum Mode: Sendable {
        case tls13(
            secret: Data, cipherSuite: UInt16, appKeys: TLS13TrafficKeys,
            handshakeKeys: TLS13TrafficKeys?)
        case tls12(keyBlock: TLS12KeyBlock, isClient: Bool)
    }

    private var mode: Mode
    private var buffer = ByteQueue()
    private var inAppPhase = false
    private var appSeq: UInt64 = 0
    private var hsSeq: UInt64 = 0
    private var tls12Encrypted = false
    private var tls12Seq: UInt64 = 0
    private let maxBufferBytes = 4 * 1024 * 1024
    private var failed = false

    init(mode: Mode) {
        self.mode = mode
    }

    mutating func consume(_ data: Data) -> [Data] {
        guard !failed else { return [] }
        buffer.append(data)
        if buffer.count > maxBufferBytes {
            fail()
            return []
        }

        var plaintextChunks: [Data] = []
        while buffer.count >= 5 {
            let unread = buffer.unread
            let b = unread.startIndex
            let contentType = unread[b]
            let legacyVersion = UInt16(unread[b + 1]) << 8 | UInt16(unread[b + 2])
            let declaredLength = Int(unread[b + 3]) << 8 | Int(unread[b + 4])
            guard (20...23).contains(contentType), legacyVersion >> 8 == 3,
                declaredLength <= 18_432
            else {
                fail()
                return plaintextChunks
            }
            let wireLen = 5 + declaredLength
            guard unread.count >= wireLen else { break }

            let fragment = Data(unread[(b + 5)..<(b + wireLen)])
            buffer.removeFirst(wireLen)

            switch mode {
            case let .tls13(secret, cipherSuite, appKeys, handshakeKeys):
                // Plaintext ClientHello/ServerHello (22) or middlebox CCS (20)
                // do not consume encrypted record sequence numbers.
                guard contentType == 23 else { continue }
                if !inAppPhase {
                    // Attempt application-traffic key at seq 0 first so captures
                    // lacking handshake secrets skip handshake records seamlessly.
                    if let dec = appKeys.decryptRecord(
                        contentType: contentType,
                        legacyVersion: legacyVersion,
                        ciphertext: fragment,
                        sequenceNumber: 0)
                    {
                        inAppPhase = true
                        appSeq = 1
                        if dec.contentType == 23 && !dec.plaintext.isEmpty {
                            plaintextChunks.append(dec.plaintext)
                        }
                    } else if let hsKeys = handshakeKeys,
                        hsKeys.decryptRecord(
                            contentType: contentType,
                            legacyVersion: legacyVersion,
                            ciphertext: fragment,
                            sequenceNumber: hsSeq) != nil
                    {
                        hsSeq += 1
                    }
                    // Otherwise: encrypted handshake record without handshake key; skip.
                } else {
                    if let dec = appKeys.decryptRecord(
                        contentType: contentType,
                        legacyVersion: legacyVersion,
                        ciphertext: fragment,
                        sequenceNumber: appSeq)
                    {
                        appSeq += 1
                        if dec.contentType == 23 && !dec.plaintext.isEmpty {
                            plaintextChunks.append(dec.plaintext)
                        } else if dec.contentType == 22, Self.endsWithKeyUpdate(dec.plaintext) {
                            // The sender's next record uses new keys, counted
                            // from zero (RFC 8446 §7.2).
                            let next = TLS13TrafficKeys.hkdfExpandLabel(
                                prk: secret, label: "traffic upd", length: secret.count,
                                useSHA384: secret.count == 48)
                            guard
                                let keys = TLS13TrafficKeys(
                                    trafficSecret: next, cipherSuite: cipherSuite)
                            else {
                                fail()
                                return plaintextChunks
                            }
                            mode = .tls13(
                                secret: next, cipherSuite: cipherSuite, appKeys: keys,
                                handshakeKeys: handshakeKeys)
                            appSeq = 0
                        }
                    } else {
                        // Records are missing, so the sequence number is unknown.
                        fail()
                        return plaintextChunks
                    }
                }

            case let .tls12(keyBlock, isClient):
                if !tls12Encrypted {
                    if contentType == 20 {  // ChangeCipherSpec flips encryption on
                        tls12Encrypted = true
                        tls12Seq = 0
                    }
                    continue
                }
                if let plain = keyBlock.decryptRecord(
                    contentType: contentType,
                    version: legacyVersion,
                    fragment: fragment,
                    sequenceNumber: tls12Seq,
                    isClient: isClient)
                {
                    tls12Seq += 1
                    if contentType == 23 && !plain.isEmpty {
                        plaintextChunks.append(plain)
                    }
                } else {
                    fail()
                    return plaintextChunks
                }
            }
        }
        return plaintextChunks
    }

    /// Whether the last message in a decrypted handshake record is a KeyUpdate.
    private static func endsWithKeyUpdate(_ plaintext: Data) -> Bool {
        var rest = plaintext
        while rest.count >= 4 {
            let start = rest.startIndex
            let length =
                Int(rest[start + 1]) << 16 | Int(rest[start + 2]) << 8 | Int(rest[start + 3])
            if rest.count == 4 + length { return rest[start] == 24 && length == 1 }
            rest = rest.dropFirst(4 + length)
        }
        return false
    }

    /// Stops decrypting this direction: record sequence numbers cannot be
    /// recovered once bytes are missing.
    mutating func fail() {
        failed = true
        buffer.removeAll()
    }
}

/// Per-connection TLS analyzer with optional offline TLS 1.2 / 1.3 decryption.
///
/// Always reports the cleartext handshake as a `"tls"` ``Transaction`` (SNI,
/// ALPN, JA3/JA3S, JA4/JA4S, negotiated version/cipher, TLS ≤ 1.2 certificates
/// with JA4X). When constructed with an `SSLKeyLog` (or registered through
/// `AnalyzerRegistry.registerTLS(keyLog:ports:)`), it
/// also decrypts application-data records and feeds the plaintext stream into
/// an inner `HTTPConnectionAnalyzer` or `HTTP2ConnectionAnalyzer`, emitting
/// decrypted HTTP/1.x or HTTP/2 transactions and carved files transparently.
public struct TLSConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [443, 8443]

    /// The opening bytes look like a TLS record (handshake content type,
    /// SSL3/TLS version, nonzero length).
    public static func matchesContent(_ data: Data) -> Bool {
        TLSDecoder.looksLikeTLSRecord(data)
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    /// Applies to the files in decrypted HTTP.
    private let computesMD5: Bool
    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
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
    /// The server turned encryption on, so the handshake went past the
    /// certificates.
    private var serverMovedOn = false
    private var clientVerdict = TLSClientVerdict()
    /// When the server's part was complete.
    private var settledAt: Duration?
    private var alerted = false
    private var alertDescription: String?
    /// A warning the server sent. It fails the handshake only if no ServerHello
    /// follows: servers send `unrecognized_name` and then carry on.
    private var warningDescription: String?
    private var emitted = false
    /// When the server's part of the handshake last grew.
    private var lastServerTime: Duration?
    private var clientBytes = 0
    private var serverBytes = 0

    // Offline decryption state (allocated only when `keyLog != nil`).
    private var pendingClientRaw = Data()
    private var pendingServerRaw = Data()
    /// Bytes are missing from a direction's pending data, so it cannot be
    /// decrypted: a gap, or more than ``maxPendingRaw`` before the handshake
    /// completed.
    private var clientRawBroken = false
    private var serverRawBroken = false
    private static let maxPendingRaw = 262_144
    private var decryptionInitialized = false
    private var clientDecryptor: TLSDecryptDirection?
    private var serverDecryptor: TLSDecryptDirection?
    private var innerAnalyzer: (any ProtocolAnalyzer)?
    private var innerProbe = Data()
    private var innerPendingEvents: [(StreamDirection, Data, Duration)] = []

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, keyLog: nil)
    }

    init(connection: TCPConnectionID, computesMD5: Bool) {
        self.init(connection: connection, keyLog: nil, computesMD5: computesMD5)
    }

    /// Creates a TLS analyzer with optional offline decryption secrets.
    /// `computesMD5` applies to files in decrypted HTTP; see
    /// ``AnalyzerRegistry/computesMD5``.
    public init(connection: TCPConnectionID, keyLog: SSLKeyLog?, computesMD5: Bool = true) {
        self.id = connection
        self.keyLog = keyLog
        self.computesMD5 = computesMD5
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            var out: [Transaction] = []
            if clientHello == nil, !emitted {
                clientBytes += data.count
                if case let .parsed(tls) = clientParser.consume(data), let hello = tls.clientHello {
                    clientHello = hello
                    clientHelloTime = now
                    clientParser.release()
                }
            }
            if !emitted { clientVerdict.consume(data) }
            if keyLog != nil {
                if !decryptionInitialized {
                    Self.hold(data, in: &pendingClientRaw, broken: &clientRawBroken)
                } else {
                    out += feedEncrypted(data, direction: .clientToServer, at: now)
                }
            }
            out += complete(at: now)
            out += tryActivateDecryption(at: now)
            return out

        case .data(.serverToClient, let data):
            var out: [Transaction] = []
            if !serverSettled, !emitted {
                serverBytes += data.count
                lastServerTime = now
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
            if keyLog != nil {
                if !decryptionInitialized {
                    Self.hold(data, in: &pendingServerRaw, broken: &serverRawBroken)
                } else {
                    out += feedEncrypted(data, direction: .serverToClient, at: now)
                }
            }
            out += complete(at: now)
            out += tryActivateDecryption(at: now)
            return out

        case .gap(.clientToServer, let length):
            if clientHello == nil { clientParser.release() }
            clientDecryptor?.fail()
            if !decryptionInitialized { clientRawBroken = true }
            clientVerdict.finish()
            return complete(at: now)
                + (innerAnalyzer?.handle(.gap(.clientToServer, length), at: now) ?? [])

        case .gap(.serverToClient, let length):
            var out: [Transaction] = []
            if !serverSettled, !emitted { out += settle(at: now) }
            serverDecryptor?.fail()
            if !decryptionInitialized { serverRawBroken = true }
            out += innerAnalyzer?.handle(.gap(.serverToClient, length), at: now) ?? []
            return out

        case .closed(let reason):
            var out: [Transaction] = []
            clientVerdict.finish()
            if !emitted {
                out += settle(at: now)
                if !emitted, clientHello != nil {
                    if warningDescription != nil {
                        alerted = true
                        alertDescription = warningDescription
                        out += complete(at: now)
                    } else {
                        emitted = true
                        out.append(unansweredEvent())
                    }
                }
            }
            clientParser.release()
            serverParser.release()
            pendingClientRaw.removeAll(keepingCapacity: false)
            pendingServerRaw.removeAll(keepingCapacity: false)
            out += innerAnalyzer?.handle(.closed(reason), at: now) ?? []
            return out
        }
    }

    // MARK: - Offline TLS 1.2 / 1.3 decryption

    /// Keeps raw bytes until the handshake yields the keys to decrypt them.
    private static func hold(_ data: Data, in pending: inout Data, broken: inout Bool) {
        guard !broken else { return }
        if pending.count + data.count > maxPendingRaw {
            broken = true
            pending = Data()
        } else {
            pending.append(data)
        }
    }

    private mutating func tryActivateDecryption(at now: Duration) -> [Transaction] {
        guard !decryptionInitialized, let keyLog,
            let ch = clientHello, let sh = serverHello
        else { return [] }
        decryptionInitialized = true

        if sh.negotiatedVersion >= 0x0304 {
            if let cSecret = keyLog.secret(forClientRandom: ch.random, label: .clientTrafficSecret0),
                let cApp = TLS13TrafficKeys(trafficSecret: cSecret, cipherSuite: sh.cipherSuite)
            {
                let cHS = keyLog.secret(
                    forClientRandom: ch.random, label: .clientHandshakeTrafficSecret
                ).flatMap { TLS13TrafficKeys(trafficSecret: $0, cipherSuite: sh.cipherSuite) }
                clientDecryptor = TLSDecryptDirection(
                    mode: .tls13(
                        secret: cSecret, cipherSuite: sh.cipherSuite, appKeys: cApp,
                        handshakeKeys: cHS))
            }
            if let sSecret = keyLog.secret(forClientRandom: ch.random, label: .serverTrafficSecret0),
                let sApp = TLS13TrafficKeys(trafficSecret: sSecret, cipherSuite: sh.cipherSuite)
            {
                let sHS = keyLog.secret(
                    forClientRandom: ch.random, label: .serverHandshakeTrafficSecret
                ).flatMap { TLS13TrafficKeys(trafficSecret: $0, cipherSuite: sh.cipherSuite) }
                serverDecryptor = TLSDecryptDirection(
                    mode: .tls13(
                        secret: sSecret, cipherSuite: sh.cipherSuite, appKeys: sApp,
                        handshakeKeys: sHS))
            }
        } else if sh.negotiatedVersion == 0x0303 {
            if let master = keyLog.secret(forClientRandom: ch.random, label: .clientRandom),
                let block = TLS12KeyBlock.derive(
                    masterSecret: master,
                    clientRandom: ch.random,
                    serverRandom: sh.random,
                    cipherSuite: sh.cipherSuite)
            {
                clientDecryptor = TLSDecryptDirection(mode: .tls12(keyBlock: block, isClient: true))
                serverDecryptor = TLSDecryptDirection(mode: .tls12(keyBlock: block, isClient: false))
            }
        }

        if sh.alpnProtocol == "h2" {
            innerAnalyzer = HTTP2ConnectionAnalyzer(connection: id, computesMD5: computesMD5)
        } else if sh.alpnProtocol == "http/1.1" || sh.alpnProtocol == "http/1.0" {
            innerAnalyzer = HTTPConnectionAnalyzer(connection: id, computesMD5: computesMD5)
        }

        if clientRawBroken { clientDecryptor = nil }
        if serverRawBroken { serverDecryptor = nil }

        let clientBuffered = pendingClientRaw
        let serverBuffered = pendingServerRaw
        pendingClientRaw.removeAll(keepingCapacity: false)
        pendingServerRaw.removeAll(keepingCapacity: false)

        var out: [Transaction] = []
        if !clientBuffered.isEmpty {
            out += feedEncrypted(clientBuffered, direction: .clientToServer, at: now)
        }
        if !serverBuffered.isEmpty {
            out += feedEncrypted(serverBuffered, direction: .serverToClient, at: now)
        }
        return out
    }

    private mutating func feedEncrypted(
        _ data: Data, direction: StreamDirection, at now: Duration
    ) -> [Transaction] {
        let chunks: [Data]
        switch direction {
        case .clientToServer:
            chunks = clientDecryptor?.consume(data) ?? []
        case .serverToClient:
            chunks = serverDecryptor?.consume(data) ?? []
        }
        var out: [Transaction] = []
        for plaintext in chunks {
            out += dispatchDecrypted(plaintext, direction: direction, at: now)
        }
        return out
    }

    private mutating func dispatchDecrypted(
        _ plaintext: Data, direction: StreamDirection, at now: Duration
    ) -> [Transaction] {
        if let events = innerAnalyzer?.handle(.data(direction, plaintext), at: now) {
            return events
        }

        // Content-detect inner HTTP/2 vs HTTP/1.x when ALPN was absent.
        if direction == .clientToServer {
            if innerProbe.count < 64 {
                innerProbe.append(plaintext.prefix(64 - innerProbe.count))
            }
        }
        innerPendingEvents.append((direction, plaintext, now))

        var chosen: (any ProtocolAnalyzer)?
        if HTTP2Framer.looksLikeHTTP2Preface(innerProbe) {
            chosen = HTTP2ConnectionAnalyzer(connection: id, computesMD5: computesMD5)
        } else if HTTPFramer.looksLikeHTTPRequest(innerProbe) {
            chosen = HTTPConnectionAnalyzer(connection: id, computesMD5: computesMD5)
        }

        guard var analyzer = chosen else {
            if innerProbe.count >= 64 || innerPendingEvents.count > 16 {
                innerPendingEvents.removeAll(keepingCapacity: false)
            }
            return []
        }

        let replayEvents = innerPendingEvents
        innerPendingEvents.removeAll(keepingCapacity: false)
        innerProbe.removeAll(keepingCapacity: false)
        var out: [Transaction] = []
        for (dir, bytes, ts) in replayEvents {
            out += analyzer.handle(.data(dir, bytes), at: ts)
        }
        innerAnalyzer = analyzer
        return out
    }

    // MARK: - Handshake completion

    /// Updates handshake state from the latest parse of the server direction.
    private mutating func absorbServerParse(_ tls: TLS) {
        if serverHello == nil, let hello = tls.serverHello, !hello.isHelloRetryRequest {
            serverHello = hello
        }
        if !tls.certificates.isEmpty {
            certificates = tls.certificates
        }
        for record in tls.records {
            // Records after ChangeCipherSpec are encrypted: an alert there is
            // most often the close_notify of a session that worked.
            if record.isChangeCipherSpec { break }
            guard record.isAlert, record.isComplete else { continue }
            let body = record.fragment
            guard body.count == 2,
                let alert = tls.alerts.first(where: {
                    $0.level == body.first && $0.descriptionCode == body.last
                })
            else {
                alerted = true
                break
            }
            if alert.isFatal {
                alerted = true
                alertDescription = alert.descriptionName
                break
            } else if alert.descriptionCode != 0 {
                warningDescription = alert.descriptionName
            }
        }
        if let hello = serverHello {
            let negotiatedTLS13 = hello.negotiatedVersion >= 0x0304
            let flightMovedOn = tls.records.contains {
                $0.isApplicationData || $0.isChangeCipherSpec
            }
            serverMovedOn = flightMovedOn
            serverSettled = negotiatedTLS13 || !certificates.isEmpty || flightMovedOn
        }
    }

    /// Reports the handshake from what the server sent so far, because the rest
    /// was lost or will not come.
    private mutating func settle(at now: Duration) -> [Transaction] {
        if let tls = serverParser.finish() { absorbServerParse(tls) }
        serverParser.release()
        if serverHello != nil { serverSettled = true }
        return complete(at: lastServerTime ?? now)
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
            let settled = settledAt ?? now
            settledAt = settled
            // The client may still reject the certificates. TLS 1.3 encrypts
            // its answer.
            let awaitsClient =
                !certificates.isEmpty && !serverMovedOn && server.negotiatedVersion < 0x0304
            guard !awaitsClient || clientVerdict.isDecided else { return [] }
            emitted = true
            clientParser.release()
            serverParser.release()
            let status: Transaction.Status =
                awaitsClient && clientVerdict.isRejection ? .error : .ok
            return [handshakeEvent(client: client, server: server, status: status, at: settled)]
        }
        return []
    }

    private func handshakeEvent(
        client: TLSClientHello,
        server: TLSServerHello?,
        status: Transaction.Status,
        at now: Duration
    ) -> Transaction {
        let query = client.serverName ?? TLS.versionName(for: client.legacyVersion)
        let response =
            server.map {
                "\($0.negotiatedVersionName), \($0.cipherSuiteName)"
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
            buffers[.tlsVersion] = Array(server.negotiatedVersionName.utf8)
            buffers[.tlsCipher] = Array(server.cipherSuiteName.utf8)
            if let alpn = server.alpnProtocol {
                buffers[.tlsAlpn] = Array(alpn.utf8)
            }
        }

        let chain = certificates.map(CertificateInfo.init(certificate:))
        if let leaf = chain.first {
            buffers[.tlsCertSubject] = Array(leaf.subject.utf8)
            buffers[.tlsCertIssuer] = Array(leaf.issuer.utf8)
            buffers[.tlsCertSerial] = Array(leaf.serial.utf8)
            let colonSHA1 = certificates.first?.sha1FingerprintColonSeparated ?? leaf.colonSeparatedSHA1
            buffers[.tlsCertFingerprint] = Array(colonSHA1.utf8)
            if let ja4x = leaf.ja4x {
                buffers[.tlsCertJa4x] = Array(ja4x.utf8)
            }
        }

        var event = Transaction(
            type: "tls",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: status == .ok ? max(.zero, now - start) : nil,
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
            ?? clientHello.map { TLS.versionName(for: $0.legacyVersion) }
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
            isSelfIssued: certificate.isSelfIssued,
            ja4x: certificate.ja4x
        )
    }
}

/// Human-readable TLS/DTLS version name (delegates to SwiftPacket 0.4).
func tlsVersionName(_ version: UInt16) -> String {
    TLS.versionName(for: version)
}

/// The name of a TLS alert. SwiftPacket names those of the records it parses.
func tlsAlertName(_ code: UInt8) -> String {
    var parser = TLSDirectionParser()
    guard case .parsed(let tls) = parser.consume(Data([21, 3, 3, 0, 2, 2, code])),
        let alert = tls.alerts.first
    else { return "alert-\(code)" }
    return alert.descriptionName
}

/// Human-readable IANA TLS cipher-suite name (delegates to SwiftPacket 0.4).
func tlsCipherName(_ suite: UInt16) -> String {
    TLS.cipherSuiteName(for: suite)
}

extension TLSConnectionAnalyzer {
    /// Creates the analyzer that takes over a connection when its cleartext
    /// protocol switches to TLS (`STARTTLS` and equivalents), feeding it
    /// whatever either side had already sent.
    static func takingOver(
        _ connection: TCPConnectionID, keyLog: SSLKeyLog?,
        client: inout ByteQueue, server: inout ByteQueue,
        at now: Duration, into transactions: inout [Transaction]
    ) -> TLSConnectionAnalyzer {
        var tls = TLSConnectionAnalyzer(connection: connection, keyLog: keyLog)
        if !client.isEmpty {
            transactions += tls.handle(.data(.clientToServer, Data(client.unread)), at: now)
        }
        if !server.isEmpty {
            transactions += tls.handle(.data(.serverToClient, Data(server.unread)), at: now)
        }
        client.removeAll()
        server.removeAll()
        return tls
    }
}
