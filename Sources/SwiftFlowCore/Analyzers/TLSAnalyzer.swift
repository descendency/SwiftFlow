import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// TLS analyzer + offline TLS 1.2 / 1.3 decryption pipeline, built on
// SwiftPacketCore's stateless `TLSDecoder`, `SSLKeyLog`,
// `TLS13TrafficKeys`, and `TLSRecordDecryptor`.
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

/// Per-connection TLS analyzer with optional offline TLS 1.2 / 1.3 decryption.
///
/// Always reports the cleartext handshake as a `"tls"` ``Transaction`` (SNI,
/// ALPN, JA3/JA3S, JA4/JA4S, negotiated version/cipher, TLS ≤ 1.2 certificates
/// with JA4X). When constructed with an `SSLKeyLog` (or registered through
/// `AnalyzerRegistry.registerTLS(keyLog:ports:)`), it
/// also opens the records and hands their content to the analyzer of the
/// protocol inside, such as HTTP/2, DNS or IMAP. That is chosen by ALPN, then by
/// port, then by content. The handshake record then also tells what TLS 1.3
/// encrypts: the chosen protocol, the certificates and the client's refusal.
public struct TLSConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [443, 8443]

    /// The opening bytes look like a TLS record (handshake content type,
    /// SSL3/TLS version, nonzero length).
    public static func matchesContent(_ data: Data) -> Bool {
        TLSDecoder.looksLikeTLSRecord(data)
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    /// Applies to the files in decrypted HTTP.
    private let fileOptions: FileOptions
    private let id: TCPConnectionID
    private let keyLog: SSLKeyLog?
    private var clientParser = TLSDirectionParser()
    private var serverParser = TLSDirectionParser()

    private var clientHello: TLSClientHello?
    private var clientHelloTime: Duration?
    private var serverHello: TLSServerHello?
    private var certificates: [X509Certificate] = []
    /// The OCSP answers in the encrypted part of the handshake.
    private var hiddenStapled = StapledAnswers()
    /// The server's flight is complete enough to report: certificates
    /// arrived, a non-handshake record followed the hello, or the
    /// negotiated version is 1.3 (whose certificates are encrypted).
    private var serverSettled = false
    /// The server turned encryption on, so the handshake went past the
    /// certificates.
    private var serverMovedOn = false
    private var clientVerdict = TLSClientVerdict()
    private var outline = TLSHandshakeOutline()
    /// What the encrypted part of the handshake adds to ``outline``.
    private var hiddenDetails = ProtocolDetails()
    /// What happened after the handshake, for the record of the flow.
    private var laterDetails = ProtocolDetails()
    /// What the record of the handshake says.
    private var reported = ProtocolDetails()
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

    // State for a key log (used only when `keyLog != nil`).
    private var pendingClientRaw = Data()
    private var pendingServerRaw = Data()
    /// Bytes are missing from a direction's pending data, so it cannot be
    /// decrypted: a gap, or more than ``maxPendingRaw`` before the handshake
    /// completed.
    private var clientRawBroken = false
    private var serverRawBroken = false
    private static let maxPendingRaw = 262_144
    private var decryptionInitialized = false
    private var clientOpener: TLSRecordOpener?
    private var serverOpener: TLSRecordOpener?
    private var clientMessages = TLSHandshakeReader()
    private var serverMessages = TLSHandshakeReader()
    /// The randoms of a renegotiation, whose hellos are encrypted.
    private var newClientRandom: Data?
    private var clientFinished = false
    private var serverFinished = false
    /// The client refused the handshake, or the server gave it up, with an
    /// encrypted alert.
    private var hiddenRefusal = false
    /// The protocol that a TLS 1.3 server chose.
    private var hiddenProtocol: String?
    /// What the client sent before the server's answer, until that says whether
    /// it is accepted.
    private var earlyData: [(Data, Duration)] = []
    private static let maxEarlyBytes = 262_144
    /// What reads the content.
    private let contents: AnalyzerRegistry?
    private var inner: ConnectionAnalysis?
    /// The protocol that switched to TLS reads the content itself.
    private var isUpgrade = false
    private var opened: [ConnectionStreamEvent] = []

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, keyLog: nil)
    }

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, keyLog: nil, fileOptions: fileOptions)
    }

    /// Creates a TLS analyzer with optional offline decryption secrets.
    /// `fileOptions` applies to files in decrypted HTTP.
    /// `contents` analyzes what is inside, and defaults to every protocol of
    /// this library.
    public init(
        connection: TCPConnectionID, keyLog: SSLKeyLog?, fileOptions: FileOptions = FileOptions(),
        contents: AnalyzerRegistry? = nil
    ) {
        self.id = connection
        self.keyLog = keyLog
        self.fileOptions = fileOptions
        self.contents = contents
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
            if !emitted {
                clientVerdict.consume(data)
            }
            outline.consume(data, fromServer: false)
            if keyLog != nil {
                if !decryptionInitialized {
                    Self.hold(data, in: &pendingClientRaw, broken: &clientRawBroken)
                } else {
                    out += feedEncrypted(data, direction: .clientToServer, at: now)
                }
            }
            let inside = tryActivateDecryption(at: now)
            return complete(at: now) + out + inside

        case .data(.serverToClient, let data):
            var out: [Transaction] = []
            outline.consume(data, fromServer: true)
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
            let inside = tryActivateDecryption(at: now)
            return complete(at: now) + out + inside

        case .gap(.clientToServer, let length):
            if clientHello == nil { clientParser.release() }
            outline.stop()
            clientOpener?.fail()
            if !decryptionInitialized { clientRawBroken = true }
            clientVerdict.finish()
            return complete(at: now) + handleInside(.gap(.clientToServer, length), at: now)

        case .gap(.serverToClient, let length):
            outline.stop()
            var out: [Transaction] = []
            if !serverSettled, !emitted { out += settle(at: now) }
            serverOpener?.fail()
            if !decryptionInitialized { serverRawBroken = true }
            out += complete(at: now)
            out += handleInside(.gap(.serverToClient, length), at: now)
            return out

        case .closed(let reason):
            var out: [Transaction] = []
            outline.stop()
            clientVerdict.finish()
            clientOpener?.fail()
            serverOpener?.fail()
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
            out += handleInside(.closed(reason), at: now)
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
        guard !decryptionInitialized, let keyLog, let ch = clientHello, let sh = serverHello
        else { return [] }
        decryptionInitialized = true

        if sh.negotiatedVersion >= 0x0304 {
            clientOpener = TLSRecordOpener(
                keyLog: keyLog, clientRandom: ch.random, suite: sh.cipherSuite, isClient: true)
            serverOpener = TLSRecordOpener(
                keyLog: keyLog, clientRandom: ch.random, suite: sh.cipherSuite, isClient: false)
        } else if let (client, server) = Self.olderKeys(
            keyLog, ch.random, sh.random, sh.cipherSuite, sh.negotiatedVersion, sh.extensionTypes)
        {
            clientOpener = TLSRecordOpener(keys: client, isClient: true)
            serverOpener = TLSRecordOpener(keys: server, isClient: false)
        }
        clientMessages.version = sh.negotiatedVersion
        serverMessages.version = sh.negotiatedVersion
        if clientRawBroken { clientOpener = nil }
        if serverRawBroken { serverOpener = nil }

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

    /// The keys of both sides from SSL 3.0 to TLS 1.2.
    private static func olderKeys(
        _ keyLog: SSLKeyLog, _ clientRandom: Data, _ serverRandom: Data, _ suite: UInt16, _ version: UInt16,
        _ extensions: [UInt16]
    ) -> (client: TLSRecordDecryptor, server: TLSRecordDecryptor)? {
        guard let secret = keyLog.secret(forClientRandom: clientRandom, label: .clientRandom) else { return nil }
        func keys(_ isClient: Bool) -> TLSRecordDecryptor? {
            TLSRecordDecryptor(
                masterSecret: secret, clientRandom: clientRandom, serverRandom: serverRandom, cipherSuite: suite,
                version: version, isClient: isClient, encryptThenMAC: extensions.contains(22))
        }
        return keys(true).flatMap { client in keys(false).map { (client, $0) } }
    }

    private mutating func feedEncrypted(
        _ data: Data, direction: StreamDirection, at now: Duration
    ) -> [Transaction] {
        let isClient = direction == .clientToServer
        let parts = (isClient ? clientOpener?.consume(data) : serverOpener?.consume(data)) ?? []
        var out: [Transaction] = []
        for part in parts {
            switch part {
            case .data(let plain):
                out += deliverEarlyData()
                out += handleInside(.data(direction, plain), at: now)
            case .early(let plain):
                if earlyData.reduce(plain.count, { $0 + $1.0.count }) <= Self.maxEarlyBytes {
                    earlyData.append((plain, now))
                }
            case .handshake(let plain):
                let messages =
                    isClient ? clientMessages.receive(plain) : serverMessages.receive(plain)
                for message in messages { out += note(message, fromClient: isClient) }
            case .alert(let level, let code):
                // Fatal alerts end a handshake. A client can also cancel it.
                if !clientFinished, level == 2 || code == 90 {
                    hiddenRefusal = true
                    hiddenDetails.addAlert(level: level, code: code)
                } else if code != 0 {
                    laterDetails.add("tls.alert", TLSAlert.text(level: level, code: code))
                }
            }
        }
        return out
    }

    /// Notes what happens after the handshake.
    private mutating func noteLater(_ message: TLSHandshakeMessage, fromClient: Bool) {
        switch message {
        case .keyUpdate: laterDetails.add("tls.handshake", "key-update")
        case .newSessionTicket: laterDetails.add("tls.handshake", "new-session-ticket")
        case .certificateRequest where serverFinished && serverHello?.negotiatedVersion ?? 0 >= 0x0304:
            laterDetails.add("tls.handshake", "post-handshake-auth")
        case .helloRequest: laterDetails.add("tls.handshake", "hello-request")
        case .clientHello: laterDetails.add("tls.handshake", "renegotiation")
        case .certificate(_, let entries) where fromClient:
            laterDetails.add("tls.certificate", entries.isEmpty ? "client-empty" : "client")
        default: break
        }
    }

    public var connectionDetails: ProtocolDetails {
        mutating get {
            let own = outline.details.subtracting(reported).prefixed("tls.").adding(laterDetails)
            return own.adding(inner?.analyzer?.connectionDetails ?? ProtocolDetails())
        }
    }

    private mutating func deliverEarlyData() -> [Transaction] {
        guard !earlyData.isEmpty else { return [] }
        let waiting = earlyData
        earlyData = []
        return waiting.flatMap { handleInside(.data(.clientToServer, $0.0), at: $0.1) }
    }

    /// Reads an encrypted handshake message.
    private mutating func note(_ message: TLSHandshakeMessage, fromClient: Bool) -> [Transaction] {
        if !emitted {
            if hiddenDetails.isEmpty { hiddenDetails = outline.details }
            hiddenDetails.add(hidden: message, fromClient: fromClient)
        }
        noteLater(message, fromClient: fromClient)
        switch message {
        case .encryptedExtensions(let list) where !fromClient:
            var isAccepted = false
            for item in list {
                if item.type == 42 { isAccepted = true }
                if case .applicationProtocols(let names) = item.content { hiddenProtocol = names.first }
            }
            if isAccepted { return deliverEarlyData() }
            earlyData = []
        case .certificate(_, let entries) where !fromClient,
            .compressedCertificate(_, _, let entries) where !fromClient:
            if certificates.isEmpty { certificates = entries.compactMap(\.certificate) }
            if !emitted { hiddenStapled.add(entries) }
        case .finished:
            if fromClient { clientFinished = true } else { serverFinished = true }
        case .clientHello(let hello) where fromClient:
            newClientRandom = Data(hello.random)
        case .serverHello(let hello) where !fromClient:
            guard let keyLog, let random = newClientRandom, let suite = hello.cipherSuites.first,
                let (client, server) = Self.olderKeys(
                    keyLog, random, Data(hello.random), suite, serverHello?.negotiatedVersion ?? 0,
                    hello.extensions.map(\.type))
            else { break }
            newClientRandom = nil
            clientOpener?.rekey(client)
            serverOpener?.rekey(server)
        default: break
        }
        return []
    }

    /// Hands an event to the protocol inside.
    private mutating func handleInside(
        _ event: ConnectionStreamEvent, at now: Duration
    ) -> [Transaction] {
        if isUpgrade {
            if case .data = event { opened.append(event) } else if inner != nil { opened.append(event) }
            // Only marks that something was inside.
            inner = inner ?? ConnectionAnalysis()
            return []
        }
        let contents = contents ?? .everything.with(fileOptions)
        if inner == nil {
            guard case .data = event else { return [] }
            inner = contents.analysis(of: id, negotiated: serverHello?.alpnProtocol ?? hiddenProtocol)
        }
        return contents.advance(&inner!, of: id, with: event, at: now)
    }

    /// Leaves what is inside to the caller of ``takeContents()``.
    mutating func keepsContents() { isUpgrade = true }

    /// Whether a key log opens what both sides send.
    var opensContents: Bool { clientOpener?.failed == false && serverOpener?.failed == false }

    /// What was inside since the last call, for the protocol that switched to
    /// TLS.
    mutating func takeContents() -> [ConnectionStreamEvent] {
        guard !opened.isEmpty else { return [] }
        defer { opened = [] }
        return opened
    }

    /// Whether the rest of an encrypted handshake is still to come, and will be
    /// readable.
    private var awaitsSecrets: Bool {
        guard let serverHello, serverHello.negotiatedVersion >= 0x0304, !hiddenRefusal else { return false }
        if !serverFinished { return serverOpener?.opensHandshake == true }
        return !clientFinished && clientOpener?.opensHandshake == true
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
            guard !awaitsSecrets, !awaitsClient || clientVerdict.isDecided, outline.isDone || clientVerdict.isRejection
            else { return [] }
            emitted = true
            clientParser.release()
            serverParser.release()
            let status: Transaction.Status =
                hiddenRefusal || awaitsClient && clientVerdict.isRejection ? .error : .ok
            return [handshakeEvent(client: client, server: server, status: status, at: settled)]
        }
        return []
    }

    private mutating func handshakeEvent(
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
            if let alpn = server.alpnProtocol ?? hiddenProtocol {
                buffers[.tlsAlpn] = Array(alpn.utf8)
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
        event.buffers[.tlsHistory] = Array(outline.history.utf8)
        event.details = details
        reported = event.details
        event.noteCertificates(certificates)
        event.noteStapled(outline.stapled.all + hiddenStapled.all, fileOptions, at: now)
        return event
    }

    private var details: ProtocolDetails {
        var all = outline.details
        all.add(hiddenDetails)
        return all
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
        buffers[.tlsHistory] = Array(outline.history.utf8)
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
            buffers: buffers, details: details
        )
    }
}

extension Transaction {
    /// Adds the certificates of a server, its own first.
    mutating func noteCertificates(_ certificates: [X509Certificate]) {
        self.certificates = certificates.map(CertificateInfo.init(certificate:))
        guard let leaf = self.certificates.first else { return }
        for name in certificates[0].subjectAlternativeNames {
            switch name {
            case .ipv4, .ipv6: details.add("address", name.value)
            default: break
            }
        }
        buffers[.tlsCertSubject] = Array(leaf.subject.utf8)
        buffers[.tlsCertIssuer] = Array(leaf.issuer.utf8)
        buffers[.tlsCertSerial] = Array(leaf.serial.utf8)
        let colonSHA1 = certificates.first?.sha1FingerprintColonSeparated ?? leaf.colonSeparatedSHA1
        buffers[.tlsCertFingerprint] = Array(colonSHA1.utf8)
        if let ja4x = leaf.ja4x { buffers[.tlsCertJa4x] = Array(ja4x.utf8) }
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
        extras = Extras(certificate)
    }
}

/// Human-readable TLS/DTLS version name (delegates to SwiftPacket 0.4).
func tlsVersionName(_ version: UInt16) -> String {
    TLS.versionName(for: version)
}

/// The name of a TLS alert. SwiftPacket names those of the records it parses.
func tlsAlertName(_ code: UInt8) -> String { TLSAlert(level: 2, descriptionCode: code).descriptionName }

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
        tls.isUpgrade = true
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

/// A protocol that can switch its connection to TLS, as with `STARTTLS`. With a
/// key log it goes on to read what is inside.
protocol UpgradableAnalyzer: ProtocolAnalyzer {
    /// The name of the protocol among the services of a flow.
    static var service: String { get }
    var upgradedTLS: TLSConnectionAnalyzer? { get set }
    /// Reads an event of the protocol itself, before or inside TLS.
    mutating func read(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction]
}

extension UpgradableAnalyzer {
    public mutating func handle(
        _ event: ConnectionStreamEvent, at now: Duration
    ) -> [Transaction] {
        guard upgradedTLS != nil else { return read(event, at: now) }
        var out = upgradedTLS!.handle(event, at: now)
        for event in upgradedTLS!.takeContents() { out += read(event, at: now) }
        return out
    }
    public var connectionDetails: ProtocolDetails {
        mutating get { upgradedTLS?.connectionDetails ?? ProtocolDetails() }
    }
}
