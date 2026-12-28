import Foundation
import SwiftPacketCore

/// One plaintext epoch-0 DTLS handshake record fragment from a UDP datagram,
/// retained when a handshake message (such as a large Certificate chain or
/// ClientHello) spans multiple UDP datagrams.
public struct DTLSHandshakeRecordSlice: Sendable, Equatable {
    public let fragment: Data

    public init(fragment: Data) {
        self.fragment = fragment
    }
}

/// The neutral DTLS handshake facts extracted from one decoded `DTLS` layer.
public struct DTLSMessageView: Sendable, Equatable {
    public let recordVersion: UInt16?
    public let clientHelloSNI: String?
    public let clientHelloLegacyVersion: UInt16?
    public let clientHelloJA3: String?
    public let clientHelloJA4: String?
    public let serverHelloVersionName: String?
    public let serverHelloCipherName: String?
    public let serverHelloNegotiatedVersion: UInt16?
    public let serverHelloALPN: String?
    public let serverHelloJA3S: String?
    public let serverHelloJA4S: String?
    public let isHelloRetryRequest: Bool
    public let certificates: [CertificateInfo]
    public let leafColonSHA1: String?
    public let fatalAlertDescription: String?
    public let hasEncryptedAlert: Bool
    public let flightMovedOn: Bool
    /// Raw epoch-0 handshake record payloads when a handshake message was
    /// fragmented across UDP datagrams.
    public let incompleteHandshakeRecords: [DTLSHandshakeRecordSlice]

    public init(
        recordVersion: UInt16? = nil,
        clientHelloSNI: String? = nil,
        clientHelloLegacyVersion: UInt16? = nil,
        clientHelloJA3: String? = nil,
        clientHelloJA4: String? = nil,
        serverHelloVersionName: String? = nil,
        serverHelloCipherName: String? = nil,
        serverHelloNegotiatedVersion: UInt16? = nil,
        serverHelloALPN: String? = nil,
        serverHelloJA3S: String? = nil,
        serverHelloJA4S: String? = nil,
        isHelloRetryRequest: Bool = false,
        certificates: [CertificateInfo] = [],
        leafColonSHA1: String? = nil,
        fatalAlertDescription: String? = nil,
        hasEncryptedAlert: Bool = false,
        flightMovedOn: Bool = false,
        incompleteHandshakeRecords: [DTLSHandshakeRecordSlice] = []
    ) {
        self.recordVersion = recordVersion
        self.clientHelloSNI = clientHelloSNI
        self.clientHelloLegacyVersion = clientHelloLegacyVersion
        self.clientHelloJA3 = clientHelloJA3
        self.clientHelloJA4 = clientHelloJA4
        self.serverHelloVersionName = serverHelloVersionName
        self.serverHelloCipherName = serverHelloCipherName
        self.serverHelloNegotiatedVersion = serverHelloNegotiatedVersion
        self.serverHelloALPN = serverHelloALPN
        self.serverHelloJA3S = serverHelloJA3S
        self.serverHelloJA4S = serverHelloJA4S
        self.isHelloRetryRequest = isHelloRetryRequest
        self.certificates = certificates
        self.leafColonSHA1 = leafColonSHA1
        self.fatalAlertDescription = fatalAlertDescription
        self.hasEncryptedAlert = hasEncryptedAlert
        self.flightMovedOn = flightMovedOn
        self.incompleteHandshakeRecords = incompleteHandshakeRecords
    }
}

/// One UDP packet's DTLS observation.
public struct DTLSSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let message: DTLSMessageView
    public let bytes: Int
    /// The UID of the flow the packet belongs to, when known. A transaction can
    /// outlive its flow record, so the UID is taken when the packet arrives.
    public var uid: String?

    public init(
        flowKey: FlowKey,
        sourceEndpoint: FlowEndpoint,
        destinationEndpoint: FlowEndpoint,
        message: DTLSMessageView,
        bytes: Int,
        uid: String? = nil
    ) {
        self.flowKey = flowKey
        self.sourceEndpoint = sourceEndpoint
        self.destinationEndpoint = destinationEndpoint
        self.message = message
        self.bytes = bytes
        self.uid = uid
    }
}

extension DecodedSession {
    /// The DTLS sample of the current packet, or `nil` when the packet carries
    /// no decoded `DTLS` layer (or no IP/UDP 5-tuple).
    public var dtlsSample: DTLSSample? { dtlsSample(for: nil) }

    /// ``dtlsSample`` reusing an already computed identity.
    func dtlsSample(for known: Identity?) -> DTLSSample? {
        guard !overflow.isEmpty, let dtls = layer(DTLS.self), let identity = known ?? identity else { return nil }

        let ch = dtls.clientHello
        let sh = dtls.serverHello
        let certs = dtls.certificates.map(CertificateInfo.init(certificate:))
        let leafSHA1 = dtls.certificates.first?.sha1FingerprintColonSeparated
        let alertDesc =
            dtls.alerts.first(where: { $0.isFatal })?.descriptionName
            ?? dtls.alerts.first(where: { $0.descriptionCode != 0 })?.descriptionName
        let encryptedAlert =
            dtls.alerts.isEmpty && dtls.records.contains(where: { $0.isAlert })
        let movedOn = dtls.records.contains { $0.isChangeCipherSpec || $0.isApplicationData }

        let incompleteHS: [DTLSHandshakeRecordSlice]
        if dtls.isTruncated {
            incompleteHS = dtls.records
                .filter { $0.isHandshake && $0.epoch == 0 && !$0.fragment.isEmpty }
                .map { DTLSHandshakeRecordSlice(fragment: ownedData($0.fragment)) }
        } else {
            incompleteHS = []
        }

        return DTLSSample(
            flowKey: identity.key,
            sourceEndpoint: identity.source,
            destinationEndpoint: identity.destination,
            message: DTLSMessageView(
                recordVersion: dtls.records.first?.version,
                clientHelloSNI: ch?.serverName,
                clientHelloLegacyVersion: ch?.legacyVersion,
                clientHelloJA3: ch?.ja3,
                clientHelloJA4: dtls.ja4,
                serverHelloVersionName: sh?.negotiatedVersionName,
                serverHelloCipherName: sh?.cipherSuiteName,
                serverHelloNegotiatedVersion: sh?.negotiatedVersion,
                serverHelloALPN: sh?.alpnProtocol,
                serverHelloJA3S: sh?.ja3s,
                serverHelloJA4S: dtls.ja4s,
                isHelloRetryRequest: sh?.isHelloRetryRequest ?? false,
                certificates: certs,
                leafColonSHA1: leafSHA1,
                fatalAlertDescription: alertDesc,
                hasEncryptedAlert: encryptedAlert,
                flightMovedOn: movedOn,
                incompleteHandshakeRecords: incompleteHS
            ),
            bytes: byteCount
        )
    }
}

/// Per-direction reassembler for DTLS handshake messages fragmented across
/// multiple UDP datagrams (RFC 6347 §4.2.3 `message_seq` + `fragment_offset`).
private struct DTLSHandshakeReassembler: Sendable {
    private struct Slot: Sendable {
        let msgType: UInt8
        let totalLength: Int
        var buffer: [UInt8]
        var received: [Bool]
        var covered = 0
        var delivered = false

        init(msgType: UInt8, totalLength: Int) {
            self.msgType = msgType
            self.totalLength = totalLength
            self.buffer = [UInt8](repeating: 0, count: totalLength)
            self.received = [Bool](repeating: false, count: totalLength)
        }

        mutating func add(offset: Int, bytes: Data) {
            guard offset >= 0, offset + bytes.count <= totalLength else { return }
            let base = bytes.startIndex
            for i in 0..<bytes.count {
                let pos = offset + i
                if !received[pos] {
                    received[pos] = true
                    covered += 1
                }
                buffer[pos] = bytes[base + i]
            }
        }

        var isComplete: Bool { covered == totalLength }
    }

    private let maxBytes: Int
    private var totalBuffered = 0
    private var slots: [UInt16: Slot] = [:]

    init(maxBytes: Int = 65_536) {
        self.maxBytes = maxBytes
    }

    mutating func ingest(_ slices: [DTLSHandshakeRecordSlice]) -> [(msgType: UInt8, body: Data)] {
        var completed: [(UInt8, Data)] = []
        for slice in slices {
            let data = slice.fragment
            var cursor = data.startIndex
            while cursor + 12 <= data.endIndex {
                let msgType = data[cursor]
                let totalLen =
                    Int(data[cursor + 1]) << 16 | Int(data[cursor + 2]) << 8 | Int(data[cursor + 3])
                let msgSeq = UInt16(data[cursor + 4]) << 8 | UInt16(data[cursor + 5])
                let fragOffset =
                    Int(data[cursor + 6]) << 16 | Int(data[cursor + 7]) << 8 | Int(data[cursor + 8])
                let fragLen =
                    Int(data[cursor + 9]) << 16 | Int(data[cursor + 10]) << 8 | Int(data[cursor + 11])
                cursor += 12
                guard fragLen >= 0, cursor + fragLen <= data.endIndex else { break }
                let fragBytes = data[cursor..<(cursor + fragLen)]
                cursor += fragLen

                guard totalLen > 0, totalLen <= maxBytes else { continue }
                if slots[msgSeq] == nil {
                    guard totalBuffered + totalLen <= maxBytes else { continue }
                    slots[msgSeq] = Slot(msgType: msgType, totalLength: totalLen)
                    totalBuffered += totalLen
                }
                if var slot = slots[msgSeq], !slot.delivered {
                    slot.add(offset: fragOffset, bytes: fragBytes)
                    if slot.isComplete {
                        slot.delivered = true
                        completed.append((slot.msgType, Data(slot.buffer)))
                        slot.buffer.removeAll(keepingCapacity: false)
                        slot.received.removeAll(keepingCapacity: false)
                    }
                    slots[msgSeq] = slot
                }
            }
        }
        return completed
    }

    mutating func release() {
        slots.removeAll(keepingCapacity: false)
        totalBuffered = 0
    }
}

/// Stateful DTLS 1.0 / 1.2 / 1.3 handshake tracker per UDP 5-tuple, built on
/// SwiftPacket 0.4's stateless `DTLS` decoder.
///
/// Correlates ClientHello (including cookie-retry flights), ServerHello,
/// multi-datagram fragmented handshake messages (e.g. DTLS 1.2 certificate
/// chains), and fatal alerts, emitting a neutral `"dtls"` ``Transaction`` with
/// `d12...`/`d13...` JA4 & JA4S fingerprints, `JA4X` certificate fingerprints,
/// and negotiated version/cipher metadata.
public struct DTLSConnectionTracker: Sendable {
    public struct Configuration: Sendable {
        public var inactivityTimeout: Duration
        public var maxActiveConnections: Int
        public var sweepInterval: Duration
        public var maxHandshakeBufferBytes: Int

        public init(
            inactivityTimeout: Duration = .seconds(60),
            maxActiveConnections: Int = 50_000,
            sweepInterval: Duration = .seconds(1),
            maxHandshakeBufferBytes: Int = 65_536
        ) {
            self.inactivityTimeout = inactivityTimeout
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
            self.maxHandshakeBufferBytes = max(4096, maxHandshakeBufferBytes)
        }
    }

    private struct ClientInfo: Sendable {
        var sni: String?
        var legacyVersion: UInt16
        var ja3: String
        var ja4: String
    }

    private struct ServerInfo: Sendable {
        var versionName: String
        var cipherName: String
        var negotiatedVersion: UInt16
        var alpn: String?
        var ja3s: String
        var ja4s: String
    }

    private struct FlowState: Sendable {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let uid: String?
        var start: Duration
        var lastSeen: Duration
        var bytesOut: Int
        var bytesIn: Int
        var clientInfo: ClientInfo?
        var serverInfo: ServerInfo?
        var certificates: [CertificateInfo] = []
        var leafColonSHA1: String?
        var serverSettled = false
        var alerted = false
        var alertDescription: String?
        var emitted = false
        var clientReassembler: DTLSHandshakeReassembler
        var serverReassembler: DTLSHandshakeReassembler
    }

    private let configuration: Configuration
    /// Tracked flows, most recently seen first.
    private var flows = LRUMap<FlowKey, FlowState>()
    private var sweepClock = SweepClock()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var activeConnectionCount: Int { flows.count }

    /// Observes one decoded DTLS packet, emitting any completed or expired
    /// `"dtls"` transactions.
    public mutating func observe(
        _ sample: DTLSSample,
        at now: Duration
    ) -> [Transaction] {
        var emitted = sweepIfDue(at: now)
        let key = sample.flowKey

        let tracked: Transaction?? = flows.update(key) { state in
            state.lastSeen = now
            if state.emitted { return nil }
            if sample.sourceEndpoint == state.client {
                state.bytesOut += sample.bytes
                Self.absorbClient(sample.message, into: &state)
            } else {
                state.bytesIn += sample.bytes
                Self.absorbServer(sample.message, into: &state)
            }
            return Self.completeIfReady(&state, at: now)
        }
        if let completed = tracked {
            if let completed { emitted.append(completed) }
            return emitted
        }

        // Start tracking on a ClientHello (complete or fragmented).
        let msg = sample.message
        let looksLikeClientStart =
            msg.clientHelloJA4 != nil || !msg.incompleteHandshakeRecords.isEmpty
        guard looksLikeClientStart else { return emitted }

        if flows.count >= configuration.maxActiveConnections,
            let oldest = flows.popLRU()?.value,
            let tx = Self.finalizeUnsettled(oldest)
        {
            emitted.append(tx)
        }

        var state = FlowState(
            client: sample.sourceEndpoint,
            server: sample.destinationEndpoint,
            uid: sample.uid,
            start: now,
            lastSeen: now,
            bytesOut: sample.bytes,
            bytesIn: 0,
            clientInfo: nil,
            serverInfo: nil,
            clientReassembler: DTLSHandshakeReassembler(
                maxBytes: configuration.maxHandshakeBufferBytes),
            serverReassembler: DTLSHandshakeReassembler(
                maxBytes: configuration.maxHandshakeBufferBytes)
        )
        Self.absorbClient(msg, into: &state)
        // If we started from incomplete fragments and nothing parsed as client
        // yet, still keep the state so subsequent fragments complete it.
        if let tx = Self.completeIfReady(&state, at: now) {
            emitted.append(tx)
        }
        flows.upsert(key, value: state)
        return emitted
    }

    public mutating func expireIdle(at now: Duration) -> [Transaction] {
        sweepClock.noteSweep(at: now.secondsDouble)
        return sweep(at: now)
    }

    public mutating func flush(at now: Duration = .zero) -> [Transaction] {
        var out: [Transaction] = []
        for state in flows.values where !state.emitted {
            if let tx = Self.finalizeUnsettled(state) {
                out.append(tx)
            }
        }
        flows.removeAll()
        return out.sorted { $0.start < $1.start }
    }

    // MARK: - Helpers

    private static func absorbClient(_ msg: DTLSMessageView, into state: inout FlowState) {
        if let ja3 = msg.clientHelloJA3, let ja4 = msg.clientHelloJA4 {
            state.clientInfo = ClientInfo(
                sni: msg.clientHelloSNI,
                legacyVersion: msg.clientHelloLegacyVersion ?? msg.recordVersion ?? 0xFEFD,
                ja3: ja3,
                ja4: ja4)
            state.clientReassembler.release()
        } else if state.clientInfo == nil, !msg.incompleteHandshakeRecords.isEmpty {
            for (msgType, body) in state.clientReassembler.ingest(msg.incompleteHandshakeRecords) {
                if msgType == 1, let ch = TLSClientHello.parse(body, isDTLS: true) {
                    state.clientInfo = ClientInfo(
                        sni: ch.serverName,
                        legacyVersion: ch.legacyVersion,
                        ja3: ch.ja3,
                        ja4: ch.ja4(transport: .dtls))
                    state.clientReassembler.release()
                }
            }
        }
        if let desc = msg.fatalAlertDescription {
            state.alerted = true
            state.alertDescription = desc
        } else if msg.hasEncryptedAlert {
            state.alerted = true
        }
    }

    private static func absorbServer(_ msg: DTLSMessageView, into state: inout FlowState) {
        if state.serverInfo == nil,
            !msg.isHelloRetryRequest,
            let versionName = msg.serverHelloVersionName,
            let cipherName = msg.serverHelloCipherName,
            let negotiatedVersion = msg.serverHelloNegotiatedVersion,
            let ja3s = msg.serverHelloJA3S,
            let ja4s = msg.serverHelloJA4S
        {
            state.serverInfo = ServerInfo(
                versionName: versionName,
                cipherName: cipherName,
                negotiatedVersion: negotiatedVersion,
                alpn: msg.serverHelloALPN,
                ja3s: ja3s,
                ja4s: ja4s)
        }
        if state.certificates.isEmpty, !msg.certificates.isEmpty {
            state.certificates = msg.certificates
            state.leafColonSHA1 = msg.leafColonSHA1
        }
        if !msg.incompleteHandshakeRecords.isEmpty {
            for (msgType, body) in state.serverReassembler.ingest(msg.incompleteHandshakeRecords) {
                if msgType == 2, state.serverInfo == nil,
                    let sh = TLSServerHello.parse(body), !sh.isHelloRetryRequest
                {
                    state.serverInfo = ServerInfo(
                        versionName: sh.negotiatedVersionName,
                        cipherName: sh.cipherSuiteName,
                        negotiatedVersion: sh.negotiatedVersion,
                        alpn: sh.alpnProtocol,
                        ja3s: sh.ja3s,
                        ja4s: sh.ja4s(transport: .dtls))
                } else if msgType == 11, state.certificates.isEmpty {
                    let ders = parseCertificateDERs(body)
                    let parsed = ders.compactMap { try? X509Certificate(der: $0) }
                    if !parsed.isEmpty {
                        state.certificates = parsed.map(CertificateInfo.init(certificate:))
                        state.leafColonSHA1 = parsed.first?.sha1FingerprintColonSeparated
                    }
                }
            }
        }
        if let desc = msg.fatalAlertDescription {
            state.alerted = true
            state.alertDescription = desc
        } else if msg.hasEncryptedAlert {
            state.alerted = true
        }
        if let server = state.serverInfo {
            let isDTLS13 = server.negotiatedVersion == 0xFEFC || server.negotiatedVersion == 0x0304
            state.serverSettled = isDTLS13 || !state.certificates.isEmpty || msg.flightMovedOn
        }
    }

    private static func parseCertificateDERs(_ body: Data) -> [Data] {
        guard body.count >= 3 else { return [] }
        let b = body.startIndex
        let total = Int(body[b]) << 16 | Int(body[b + 1]) << 8 | Int(body[b + 2])
        guard 3 + total <= body.count else { return [] }
        var cursor = b + 3
        let end = cursor + total
        var out: [Data] = []
        while cursor + 3 <= end {
            let len = Int(body[cursor]) << 16 | Int(body[cursor + 1]) << 8 | Int(body[cursor + 2])
            cursor += 3
            guard cursor + len <= end else { break }
            out.append(Data(body[cursor..<(cursor + len)]))
            cursor += len
        }
        return out
    }

    private static func completeIfReady(_ state: inout FlowState, at now: Duration) -> Transaction? {
        guard !state.emitted, let client = state.clientInfo else { return nil }
        if state.alerted {
            state.emitted = true
            state.clientReassembler.release()
            state.serverReassembler.release()
            return makeTransaction(state, client: client, server: state.serverInfo, status: .error, at: now)
        }
        if let server = state.serverInfo, state.serverSettled {
            state.emitted = true
            state.clientReassembler.release()
            state.serverReassembler.release()
            return makeTransaction(state, client: client, server: server, status: .ok, at: now)
        }
        return nil
    }

    private static func finalizeUnsettled(_ state: FlowState) -> Transaction? {
        guard !state.emitted, let client = state.clientInfo else { return nil }
        if let server = state.serverInfo {
            return makeTransaction(state, client: client, server: server, status: .ok, at: state.lastSeen)
        }
        return makeTransaction(state, client: client, server: nil, status: .unanswered, at: state.lastSeen)
    }

    private static func makeTransaction(
        _ state: FlowState,
        client: ClientInfo,
        server: ServerInfo?,
        status: Transaction.Status,
        at now: Duration
    ) -> Transaction {
        let query = client.sni ?? TLS.versionName(for: client.legacyVersion)
        let response: String?
        if let server {
            response = "\(server.versionName), \(server.cipherName)"
        } else if status == .error {
            response = state.alertDescription ?? "handshake_failure"
        } else {
            response = nil
        }

        var buffers: [TransactionField: [UInt8]] = [
            .tlsJa3: Array(client.ja3.utf8),
            .tlsJa4: Array(client.ja4.utf8),
        ]
        if let sni = client.sni { buffers[.tlsSni] = Array(sni.utf8) }
        if let server {
            buffers[.tlsJa3s] = Array(server.ja3s.utf8)
            buffers[.tlsJa4s] = Array(server.ja4s.utf8)
            buffers[.tlsVersion] = Array(server.versionName.utf8)
            buffers[.tlsCipher] = Array(server.cipherName.utf8)
            if let alpn = server.alpn { buffers[.tlsAlpn] = Array(alpn.utf8) }
        }
        if let leaf = state.certificates.first {
            buffers[.tlsCertSubject] = Array(leaf.subject.utf8)
            buffers[.tlsCertIssuer] = Array(leaf.issuer.utf8)
            buffers[.tlsCertSerial] = Array(leaf.serial.utf8)
            let colonSHA1 = state.leafColonSHA1 ?? leaf.colonSeparatedSHA1
            buffers[.tlsCertFingerprint] = Array(colonSHA1.utf8)
            if let ja4x = leaf.ja4x { buffers[.tlsCertJa4x] = Array(ja4x.utf8) }
        }

        var tx = Transaction(
            type: "dtls",
            transport: .udp,
            client: state.client,
            server: state.server,
            start: state.start,
            latency: status == .ok ? (now >= state.start ? now - state.start : .zero) : nil,
            status: status,
            query: query,
            response: response,
            bytesOut: state.bytesOut,
            bytesIn: state.bytesIn,
            uid: state.uid,
            buffers: buffers
        )
        tx.certificates = state.certificates
        return tx
    }

    private mutating func sweepIfDue(at now: Duration) -> [Transaction] {
        let cadence = min(configuration.sweepInterval, configuration.inactivityTimeout)
        switch sweepClock.tick(
            at: now.secondsDouble, interval: cadence.secondsDouble,
            timeout: configuration.inactivityTimeout.secondsDouble)
        {
        case .notDue: return []
        case .due: break
        case .rewound:
            flows.updateAll {
                $0.start = min($0.start, now)
                $0.lastSeen = min($0.lastSeen, now)
            }
        }
        return sweep(at: now)
    }

    private mutating func sweep(at now: Duration) -> [Transaction] {
        let timeout = configuration.inactivityTimeout.secondsDouble
        let disorder = sweepClock.disorder(sweepingAt: now.secondsDouble, horizon: timeout)
        return flows.removeIdle(longerThan: timeout, disorder: disorder) {
            (now - $0.lastSeen).secondsDouble
        }
            .compactMap(Self.finalizeUnsettled)
            .sorted { $0.start < $1.start }
    }
}
