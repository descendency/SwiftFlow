import Foundation
import SwiftPacketCore

/// One decrypted QUIC `CRYPTO` frame slice (`offset` + payload bytes),
/// decoupled from SwiftPacket types so `QUICConnectionTracker` can reassemble
/// multi-datagram ClientHellos (such as post-quantum `X25519MLKEM768` key
/// shares split across UDP packets).
public struct QUICCryptoSlice: Sendable, Equatable {
    public let offset: Int
    public let data: Data

    public init(offset: Int, data: Data) {
        self.offset = offset
        self.data = data
    }
}

/// The QUIC Initial handshake facts SwiftFlow extracts from SwiftPacket's
/// `QUIC` layer — decoupled from SwiftPacket types at the public boundary.
public struct QUICMessageView: Sendable, Equatable {
    /// Raw 32-bit QUIC version (`0x00000001` = v1, `0x6b3343cf` = v2).
    public let version: UInt32
    /// Human-readable version label (`"QUIC v1"`, `"QUIC v2"`, or hex).
    public let versionName: String
    /// Lowercase hex destination connection ID.
    public let destinationConnectionID: String
    /// Lowercase hex source connection ID.
    public let sourceConnectionID: String
    /// Raw destination connection ID bytes (retained so the tracker can derive
    /// RFC 9001 / RFC 9369 Server Initial keys for the reverse direction).
    public let destinationConnectionIDBytes: Data
    /// Raw source connection ID bytes, which name the sender in later packets.
    public let sourceConnectionIDBytes: Data
    /// SNI hostname recovered from a single-packet decrypted Initial ClientHello, if any.
    public let serverName: String?
    /// Offered ALPN protocols (e.g. `["h3"]`).
    public let alpnProtocols: [String]
    /// JA3 fingerprint of the embedded ClientHello, if decrypted.
    public let ja3: String?
    /// FoxIO QUIC JA4 fingerprint (`q13d...`), if decrypted.
    public let ja4: String?
    /// CYU fingerprint derived from QUIC version + transport parameter IDs, if present.
    public let cyu: String?
    /// Decrypted client `CRYPTO` fragments (populated even when a ClientHello
    /// spans multiple UDP Initial datagrams and `serverName` is still `nil`).
    public let cryptoFragments: [QUICCryptoSlice]
    /// Raw UDP datagram payload for Initial packets whose client decryption did
    /// not yield fragments (typically a Server Initial packet that needs the
    /// client's original DCID to decrypt).
    public let rawInitialPayload: Data?

    public init(
        version: UInt32,
        versionName: String,
        destinationConnectionID: String,
        sourceConnectionID: String,
        serverName: String?,
        alpnProtocols: [String] = [],
        ja3: String? = nil,
        ja4: String? = nil,
        cyu: String? = nil,
        destinationConnectionIDBytes: Data = Data(),
        sourceConnectionIDBytes: Data = Data(),
        cryptoFragments: [QUICCryptoSlice] = [],
        rawInitialPayload: Data? = nil
    ) {
        self.version = version
        self.versionName = versionName
        self.destinationConnectionID = destinationConnectionID
        self.sourceConnectionID = sourceConnectionID
        self.destinationConnectionIDBytes = destinationConnectionIDBytes
        self.sourceConnectionIDBytes = sourceConnectionIDBytes
        self.serverName = serverName
        self.alpnProtocols = alpnProtocols
        self.ja3 = ja3
        self.ja4 = ja4
        self.cyu = cyu
        self.cryptoFragments = cryptoFragments
        self.rawInitialPayload = rawInitialPayload
    }
}

/// The QUIC Initial observation from one UDP packet.
public struct QUICSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let message: QUICMessageView
    public let bytes: Int
    /// The UID of the flow the packet belongs to, when known. A transaction can
    /// outlive its flow record, so the UID is taken when the packet arrives.
    public var uid: String?

    public init(
        flowKey: FlowKey,
        sourceEndpoint: FlowEndpoint,
        destinationEndpoint: FlowEndpoint,
        message: QUICMessageView,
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
    /// The QUIC Initial sample of the current packet, or `nil` when the packet
    /// is not a QUIC v1/v2 Initial packet (or has no IP/UDP 5-tuple).
    ///
    /// Covers single-packet Client Initials, multi-datagram split Client
    /// Initials (`cryptoFragments` without a complete `clientHello`), and
    /// Server Initials (`rawInitialPayload` for correlation with the client's
    /// original DCID in `QUICConnectionTracker`).
    public var quicSample: QUICSample? { quicSample(for: nil) }

    /// ``quicSample`` reusing an already computed identity.
    func quicSample(for known: Identity?) -> QUICSample? {
        guard hasOverflowLayers, let quic = overflowLayer(QUIC.self),
            quic.packetType == .initial,
            quic.version == QUICDecoder.version1 || quic.version == QUICDecoder.version2,
            let identity = known ?? identity
        else { return nil }

        let clientHello = quic.clientHello
        let fragments = quic.cryptoFragments.map {
            QUICCryptoSlice(offset: $0.offset, data: ownedData($0.data))
        }
        // Only copy the raw UDP payload when stateless client decryption found
        // no CRYPTO frames (the signature of a Server Initial packet).
        let rawPayload: Data? =
            (clientHello == nil && fragments.isEmpty)
            ? transportPayload.map(ownedData)
            : nil

        return QUICSample(
            flowKey: identity.key,
            sourceEndpoint: identity.source,
            destinationEndpoint: identity.destination,
            message: QUICMessageView(
                version: quic.version,
                versionName: quic.versionName,
                destinationConnectionID: quic.destinationConnectionIDHex,
                sourceConnectionID: quic.sourceConnectionIDHex,
                serverName: clientHello?.serverName,
                alpnProtocols: clientHello?.alpnProtocols ?? [],
                ja3: clientHello?.ja3,
                ja4: quic.ja4,
                cyu: quic.cyu,
                destinationConnectionIDBytes: ownedData(quic.destinationConnectionID),
                sourceConnectionIDBytes: ownedData(quic.sourceConnectionID),
                cryptoFragments: fragments,
                rawInitialPayload: rawPayload
            ),
            bytes: byteCount
        )
    }
}

extension DecodedSession {
    /// The kind of the QUIC packet with a long header, if there is one.
    var quicPacketType: QUIC.PacketType? { hasOverflowLayers ? overflowLayer(QUIC.self)?.packetType : nil }
}

/// Bounded offset-indexed reassembler for TLS handshake messages carried inside
/// QUIC `CRYPTO` frames across multiple UDP Initial datagrams.
private struct QUICCryptoReassembler: Sendable {
    private let maxBytes: Int
    private var received = SparseBuffer()

    init(maxBytes: Int = 16_384) {
        self.maxBytes = maxBytes
    }

    mutating func add(_ fragments: [QUICCryptoSlice]) {
        for fragment in fragments
        where fragment.offset >= 0 && fragment.offset <= maxBytes - fragment.data.count {
            received.insert(fragment.data, at: fragment.offset)
        }
    }

    /// Extracts the body of the first complete TLS handshake message of type
    /// `expectedType` (`1` = ClientHello, `2` = ServerHello) that `isWanted`,
    /// once its full contiguous range has arrived.
    func extractHandshakeBody(
        messageType expectedType: UInt8, where isWanted: (Data) -> Bool = { _ in true }
    ) -> Data? {
        let bytes = received.prefix
        let contiguousEnd = bytes.count
        var cursor = 0
        while cursor + 4 <= contiguousEnd {
            let msgType = bytes[cursor]
            let bodyLen =
                Int(bytes[cursor + 1]) << 16 | Int(bytes[cursor + 2]) << 8 | Int(bytes[cursor + 3])
            let msgEnd = cursor + 4 + bodyLen
            guard msgEnd <= contiguousEnd else { return nil }
            if msgType == expectedType {
                let body = Data(bytes[(cursor + 4)..<msgEnd])
                if isWanted(body) { return body }
            }
            cursor = msgEnd
        }
        return nil
    }

    mutating func release() {
        received.removeAll()
    }
}

/// Reads the facts of a QUIC handshake that its Initial packets show.
private struct QUICHandshakeOutline: Sendable {
    private(set) var details = ProtocolDetails()
    private var sides = [Side(), Side()]
    private var clientHello: TLSHandshakeHello?

    private struct Side: Sendable {
        var buffer = QUICStreamBuffer(maximumGap: 1 << 16)
        var reader = TLSHandshakeReader()
        var messages = 0
    }

    mutating func receive(_ parts: [QUICCryptoSlice], fromServer: Bool) {
        let side = fromServer ? 1 : 0
        for part in parts where part.offset >= 0 && sides[side].messages < 4 {
            let bytes = sides[side].buffer.add(part.data, at: UInt64(part.offset))
            guard !bytes.isEmpty else { continue }
            for message in sides[side].reader.receive(bytes) {
                sides[side].messages += 1
                switch message {
                case .clientHello(let hello) where !fromServer:
                    clientHello = hello
                    details.add(client: hello)
                    details.add("parameter", quicParametersOf: hello.extensions)
                case .serverHello(let hello) where fromServer:
                    details.add(server: hello, answers: clientHello)
                default: break
                }
            }
        }
    }

    mutating func release() { sides = [Side(), Side()] }
}

extension ProtocolDetails {
    mutating func add(_ name: String, quicParametersOf extensions: [TLSExtension]) {
        for item in extensions {
            guard case .quicParameters(let parameters) = item.content else { continue }
            add(name, parameters.parameterIDs.lazy.map { QUICTransportParameters.name(of: $0) ?? "0x" + String($0, radix: 16) })
        }
    }
}

/// Finds the CONNECTION_CLOSE frame with which a server refuses a handshake.
private enum QUICCloseFrame {
    /// The transport errors of RFC 9000 §20.1, by code.
    private static let transportErrors = [
        "NO_ERROR", "INTERNAL_ERROR", "CONNECTION_REFUSED", "FLOW_CONTROL_ERROR",
        "STREAM_LIMIT_ERROR", "STREAM_STATE_ERROR", "FINAL_SIZE_ERROR", "FRAME_ENCODING_ERROR",
        "TRANSPORT_PARAMETER_ERROR", "CONNECTION_ID_LIMIT_ERROR", "PROTOCOL_VIOLATION",
        "INVALID_TOKEN", "APPLICATION_ERROR", "CRYPTO_BUFFER_EXCEEDED", "KEY_UPDATE_ERROR",
        "AEAD_LIMIT_REACHED", "NO_VIABLE_PATH",
    ]

    /// The error of the first CONNECTION_CLOSE among the frames of a decrypted
    /// Initial packet: a TLS alert, or a transport error.
    static func errorName(in frames: Data) -> String? {
        var rest = frames[...]
        func number() -> UInt64? {
            guard let first = rest.first else { return nil }
            let length = 1 << Int(first >> 6)
            guard rest.count >= length else { return nil }
            let value = rest.dropFirst().prefix(length - 1).reduce(UInt64(first & 0x3F)) {
                $0 << 8 | UInt64($1)
            }
            rest = rest.dropFirst(length)
            return value
        }
        while let type = number() {
            switch type {
            case 0x00, 0x01:  // PADDING, PING
                continue
            case 0x02, 0x03:  // ACK
                guard number() != nil, number() != nil, let ranges = number(), number() != nil,
                    ranges <= 4096
                else { return nil }
                for _ in 0..<(2 * ranges + (type == 0x03 ? 3 : 0)) where number() == nil {
                    return nil
                }
            case 0x06:  // CRYPTO
                guard number() != nil, let length = number(), length <= UInt64(rest.count)
                else { return nil }
                rest = rest.dropFirst(Int(length))
            case 0x1C, 0x1D:  // CONNECTION_CLOSE
                return number().map(name)
            default:
                return nil
            }
        }
        return nil
    }

    private static func name(_ code: UInt64) -> String {
        switch code {
        case 0..<UInt64(transportErrors.count): transportErrors[Int(code)]
        case 0x100...0x1FF: tlsAlertName(UInt8(code & 0xFF))
        default: "0x" + String(code, radix: 16)
        }
    }
}

/// Stateful QUIC v1/v2 Initial handshake tracker per UDP 5-tuple.
///
/// Built on SwiftPacket 0.4's stateless Initial decryption primitives:
/// - **Multi-datagram ClientHello reassembly**: buffers `CRYPTO` fragments
///   across UDP packets (handling post-quantum `X25519MLKEM768` ClientHellos
///   that exceed one MTU) and parses the reassembled `TLSClientHello`.
/// - **Server Initial decryption & correlation**: uses the client's original
///   DCID to decrypt the reverse-direction Server Initial via
///   `QUICDecoder.decryptServerInitial`, extracting the negotiated cipher
///   suite, `TLSServerHello` latency, and QUIC `JA4S` (`q13...`).
/// - **CYU & JA4 fingerprinting**: exposes `tlsSni`, `tlsAlpn`, `tlsVersion`,
///   `tlsCipher`, `tlsJa3`, `tlsJa3s`, `tlsJa4` (`q13d...`), `tlsJa4s`
///   (`q13...`), and `quicCyu`.
/// - **Retransmission deduplication & bounded state**: emits one `quic`
///   ``Transaction`` per connection (immediately once Server Initial
///   completes, or after `handshakeTimeout` / `flush(at:)` for client-only
///   captures), capped by `maxActiveConnections`.
public struct QUICConnectionTracker: Sendable {
    public struct Configuration: Sendable {
        /// How long to remember a seen QUIC handshake to suppress Initial
        /// retransmissions for the same 5-tuple.
        public var inactivityTimeout: Duration
        /// How long to wait for a Server Initial after seeing a complete Client
        /// Initial before emitting a client-only transaction. Starts again when
        /// the server asks for a retry.
        public var handshakeTimeout: Duration
        /// Hard upper bound on tracked QUIC flows.
        public var maxActiveConnections: Int
        /// Minimum capture-time interval between expiry sweeps.
        public var sweepInterval: Duration
        /// Maximum CRYPTO reassembly bytes buffered per direction per flow.
        public var maxCryptoBufferBytes: Int
        /// The secrets of connections to open. Their HTTP/3 requests and DNS
        /// questions are then reported as well.
        public var keyLog: SSLKeyLog?
        /// What to do with files inside HTTP/3. ``FlowEngine`` takes this from
        /// its ``AnalyzerRegistry``.
        public var fileOptions = FileOptions()

        public init(
            inactivityTimeout: Duration = .seconds(60),
            handshakeTimeout: Duration = .seconds(5),
            maxActiveConnections: Int = 100_000,
            sweepInterval: Duration = .seconds(1),
            maxCryptoBufferBytes: Int = 16_384,
            keyLog: SSLKeyLog? = nil
        ) {
            self.keyLog = keyLog
            self.inactivityTimeout = inactivityTimeout
            self.handshakeTimeout = handshakeTimeout
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
            self.maxCryptoBufferBytes = max(1024, maxCryptoBufferBytes)
        }
    }

    private struct ClientHandshake: Sendable {
        let serverName: String?
        let alpnProtocols: [String]
        let ja3: String?
        let ja4: String?
        let cyu: String?
    }

    private struct ServerHandshake: Sendable {
        let cipherName: String
        let ja3s: String
        let ja4s: String
    }

    private struct FlowState: Sendable {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let uid: String?
        /// The version of the client's latest Initial. After a Version
        /// Negotiation packet the client starts over with another.
        var version: UInt32
        var versionName: String
        /// The connection ID the Initial keys derive from. A Retry makes the
        /// client start over with one chosen by the server.
        var clientDCID: Data
        /// The first of those, and what each side called itself at first.
        let firstID: Data, clientID: Data
        var serverID: Data?
        var start: Duration
        /// When the server's `handshakeTimeout` began: at `start`, and again
        /// after a Retry or a part of its handshake, such as a
        /// HelloRetryRequest, because each costs a round trip.
        var waitingSince: Duration
        var lastSeen: Duration
        var bytesOut: Int
        var bytesIn: Int
        var clientCrypto: QUICCryptoReassembler
        var serverCrypto: QUICCryptoReassembler
        var clientHello: ClientHandshake?
        var serverHello: ServerHandshake?
        /// What both sides' Initial packets say of the handshake.
        var outline = QUICHandshakeOutline()
        /// Facts about the whole connection, and those the flow does not have yet.
        var news = ProtocolDetails()
        var kinds: UInt8 = 0
        /// The error with which the server refused the handshake.
        var refusal: String?
        /// When the server answered.
        var answeredAt: Duration?
        /// What the key log shows of the rest.
        var contents: QUICContents?
        var emitted: Bool
        /// What the server calls itself in packets to it, and the flows on
        /// which the connection went on. The tracker finds the connection by
        /// either.
        var identifiers: [Data] = []
        var paths: [FlowKey] = []

        mutating func note(_ kind: QUIC.PacketType) {
            let (bit, name): (UInt8, String) =
                switch kind {
                case .initial: (1, "initial")
                case .zeroRTT: (2, "0-rtt")
                case .handshake: (4, "handshake")
                case .retry: (8, "retry")
                case .versionNegotiation: (16, "version-negotiation")
                }
            guard kinds & bit == 0 else { return }
            kinds |= bit
            news.add("quic.packet", name)
        }
    }

    private let configuration: Configuration
    /// Tracked flows, most recently seen first.
    private var flows = LRUMap<FlowKey, FlowState>()
    /// The connection of each flow that began as another one, and its server.
    private var moves: [FlowKey: (origin: FlowKey, server: FlowEndpoint)] = [:]
    /// The connection that each connection ID of a server belongs to.
    private var identifiers: [Data: FlowKey] = [:]
    /// A bit for every length that an ID has.
    private var identifierLengths: UInt32 = 0
    private var sweepClock = SweepClock()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// QUIC flows currently tracked (awaiting handshake completion or in
    /// retransmission-deduplication window).
    public var activeConnectionCount: Int { flows.count }

    /// Observes one QUIC Initial packet, returning any `quic` ``Transaction``s
    /// completed by this packet or promoted past `handshakeTimeout`.
    public mutating func observe(
        _ sample: QUICSample,
        at now: Duration
    ) -> [Transaction] {
        var emitted = sweepIfDue(at: now)
        let key = sample.flowKey
        // A connection moves only after its handshake, so this is another one.
        if !moves.isEmpty { moves[key] = nil }

        let configuration = configuration
        let tracked: Transaction?? = flows.update(key) { state in
            state.lastSeen = now
            if state.emitted {
                // Client Initials that answer the server do not decrypt on
                // their own; one that does, under a new connection ID, opens
                // another connection on the same ports.
                guard sample.sourceEndpoint == state.client,
                    state.serverHello != nil || state.refusal != nil,
                    !sample.message.cryptoFragments.isEmpty,
                    sample.message.destinationConnectionIDBytes != state.clientDCID
                else { return nil }
                if var old = state.contents {
                    emitted += Self.stamp(old.finish(at: now), state)
                }
                let (identifiers, paths) = (state.identifiers, state.paths)
                state = Self.makeState(for: sample, at: now, configuration)
                (state.identifiers, state.paths) = (identifiers, paths)
            }
            if sample.sourceEndpoint == state.client {
                state.bytesOut += sample.bytes
                Self.absorbClientSample(sample, into: &state, at: now)
            } else if sample.sourceEndpoint == state.server {
                state.bytesIn += sample.bytes
                if state.serverID == nil { state.serverID = sample.message.sourceConnectionIDBytes }
                Self.absorbServerSample(sample, into: &state, at: now)
            }
            return Self.completeIfReady(&state, at: now)
        }
        if let completed = tracked {
            if sample.message.rawInitialPayload != nil, !sample.message.sourceConnectionIDBytes.isEmpty {
                identify([sample.message.sourceConnectionIDBytes], as: key, by: sample.sourceEndpoint)
            }
            if let completed { emitted.append(completed) }
            return emitted
        }

        // Only start tracking a new QUIC flow on a client Initial (one that
        // yielded either a ClientHello or decrypted client CRYPTO fragments).
        let msg = sample.message
        guard msg.serverName != nil || msg.ja4 != nil || !msg.cryptoFragments.isEmpty else {
            return emitted
        }

        if flows.count >= configuration.maxActiveConnections, let (key, oldest) = flows.popLRU() {
            forget(oldest, key)
            if !oldest.emitted, let tx = Self.makeTransaction(oldest) {
                emitted.append(tx)
            }
            if var contents = oldest.contents {
                emitted += Self.stamp(contents.finish(at: now), oldest)
            }
        }

        var state = Self.makeState(for: sample, at: now, configuration)
        state.bytesOut = sample.bytes
        Self.absorbClientSample(sample, into: &state, at: now)
        flows.upsert(key, value: state)
        return emitted
    }

    /// Notes the kind of a packet that is not an Initial. Packets of some kinds
    /// carry nothing else that can be read without a key log.
    mutating func note(_ kind: QUIC.PacketType, of key: FlowKey) {
        flows.update(moves[key]?.origin ?? key) { $0.note(kind) }
    }

    // MARK: Connections that move

    /// Remembers what a server calls itself. Only its own packets can say so.
    private mutating func identify(_ new: [Data], as key: FlowKey, by sender: FlowEndpoint) {
        let fresh: [Data]? = flows.update(key) { state in
            guard sender == state.server else { return [] }
            let fresh = new.filter { (4...20).contains($0.count) && !state.identifiers.contains($0) }
            let kept = Array(fresh.prefix(max(0, Self.maxIdentifiers - state.identifiers.count)))
            state.identifiers += kept
            return kept
        }
        for id in fresh ?? [] where identifiers[id] == nil {
            identifiers[id] = key
            identifierLengths |= 1 << UInt32(id.count)
        }
    }
    private static let maxIdentifiers = 64
    /// Changes of the path that one connection can make.
    private static let maxPaths = 64

    private mutating func forget(_ state: FlowState, _ key: FlowKey) {
        for id in state.identifiers where identifiers[id] == key { identifiers[id] = nil }
        for path in state.paths where moves[path]?.origin == key { moves[path] = nil }
        if identifiers.isEmpty { identifierLengths = 0 }
    }

    /// Recognizes the first packet of a connection on other ports or addresses
    /// (RFC 9000 section 9), by the connection ID of its server. Returns the
    /// ID of the flow on which the connection began.
    ///
    /// The ID from the handshake shows in the clear. A client that moves on
    /// purpose takes another, which only a key log reveals beforehand.
    mutating func follow(
        _ payload: Data, from source: FlowEndpoint, to destination: FlowEndpoint, on key: FlowKey, at now: Duration
    ) -> String? {
        guard identifierLengths != 0, let first = payload.first, first & 0xC0 == 0x40, moves[key] == nil
        else { return nil }
        let isKnown: Void? = flows.update(key) { $0.lastSeen = now }
        guard isKnown == nil else { return nil }
        let rest = payload.dropFirst()
        for length in 4...20 where identifierLengths >> UInt32(length) & 1 == 1 {
            let id = Data(rest.prefix(length))
            guard let origin = identifiers[id] else { continue }
            let uid: String?? = flows.update(origin) { state in
                // One side stays where it was.
                guard state.paths.count < Self.maxPaths,
                    source.address == state.client.address || destination == state.server
                else { return nil }
                state.lastSeen = now
                state.paths.append(key)
                // A router on the way that forgot the client gives it another
                // port, and the client does not know.
                let usual = state.contents?.serverID ?? state.identifiers.first
                state.news.add("quic.path", id == usual ? "rebinding" : "migration")
                return state.uid
            }
            guard let uid = uid ?? nil else { continue }
            moves[key] = (origin, destination)
            return uid
        }
        return nil
    }

    /// What is new about the whole connection since the last call, and the ID
    /// of its flow.
    mutating func takeDetails(of path: FlowKey) -> (details: ProtocolDetails, key: FlowKey, uid: String)? {
        let key = moves[path]?.origin ?? path
        let news: (ProtocolDetails, String)?? = flows.update(key) { state in
            var news = state.news
            state.news = ProtocolDetails()
            if let inside = state.contents?.takeNews() { news.add(inside) }
            guard !news.isEmpty, let uid = state.uid else { return nil }
            return (news, uid)
        }
        return (news ?? nil).map { ($0.0, key, $0.1) }
    }

    /// Whether any connection is now on another flow than the one it began on.
    var hasMoves: Bool { !moves.isEmpty }

    /// Whether packets after the handshake are of use; see ``Configuration``.
    var opensContents: Bool { configuration.keyLog != nil }

    /// Reads the packets of one datagram with the key log. Call it after
    /// ``observe(_:at:)`` for the same datagram, which opens the connection.
    mutating func observe(
        datagram: Data, flowKey: FlowKey, source: FlowEndpoint, at now: Duration
    ) -> [Transaction] {
        let move = moves[flowKey]
        let key = move?.origin ?? flowKey
        var identifiers: [Data] = []
        var server: FlowEndpoint?
        let transactions = flows.update(key) { state -> [Transaction] in
            guard state.contents != nil else { return [] }
            state.lastSeen = now
            let inside = state.contents!.receive(
                datagram, fromServer: source == move?.server ?? state.server, at: now)
            identifiers = state.contents!.takeIdentifiers()
            server = state.server
            let handshake = Self.completeIfReady(&state, at: now)
            return (handshake.map { [$0] } ?? []) + Self.stamp(inside, state)
        }
        if let server, !identifiers.isEmpty { identify(identifiers, as: key, by: server) }
        return transactions ?? []
    }

    private static func stamp(_ transactions: [Transaction], _ state: FlowState) -> [Transaction] {
        transactions.map {
            var transaction = $0
            transaction.uid = state.uid
            return transaction
        }
    }

    /// The state of a connection whose first client Initial is `sample`, before
    /// its CRYPTO data is read.
    private static func makeState(
        for sample: QUICSample, at now: Duration, _ configuration: Configuration
    ) -> FlowState {
        let msg = sample.message
        return FlowState(
            client: sample.sourceEndpoint,
            server: sample.destinationEndpoint,
            uid: sample.uid,
            version: msg.version,
            versionName: msg.versionName,
            clientDCID: msg.destinationConnectionIDBytes,
            firstID: msg.destinationConnectionIDBytes,
            clientID: msg.sourceConnectionIDBytes,
            start: now,
            waitingSince: now,
            lastSeen: now,
            bytesOut: 0,
            bytesIn: 0,
            clientCrypto: QUICCryptoReassembler(maxBytes: configuration.maxCryptoBufferBytes),
            serverCrypto: QUICCryptoReassembler(maxBytes: configuration.maxCryptoBufferBytes),
            clientHello: nil,
            serverHello: nil,
            refusal: nil,
            contents: configuration.keyLog.map {
                QUICContents(
                    keyLog: $0, client: sample.sourceEndpoint, server: sample.destinationEndpoint,
                    fileOptions: configuration.fileOptions)
            },
            emitted: false
        )
    }

    /// Expires idle tracked flows and promotes any client-only handshakes
    /// whose `handshakeTimeout` has elapsed.
    public mutating func expireIdle(at now: Duration) -> [Transaction] {
        sweepClock.noteSweep(at: now.secondsDouble)
        return sweep(at: now)
    }

    /// Flushes all pending un-emitted QUIC handshakes at end of capture and
    /// clears tracked state.
    public mutating func flush(at now: Duration = .zero) -> [Transaction] {
        var out: [Transaction] = []
        for state in flows.values where !state.emitted {
            if let tx = Self.makeTransaction(state) {
                out.append(tx)
            }
        }
        for state in flows.values {
            if var contents = state.contents { out += Self.stamp(contents.finish(at: now), state) }
        }
        flows.removeAll()
        moves = [:]
        identifiers = [:]
        identifierLengths = 0
        return out.sorted { $0.start < $1.start }
    }

    // MARK: - Internal helpers

    private static func absorbClientSample(
        _ sample: QUICSample, into state: inout FlowState, at now: Duration
    ) {
        let msg = sample.message
        // Later client Initials address the server's connection ID but keep
        // the original keys, so they do not decrypt on their own. One that
        // does was sent after a Retry, and both sides' keys changed with it.
        if !msg.cryptoFragments.isEmpty, !msg.destinationConnectionIDBytes.isEmpty,
            msg.destinationConnectionIDBytes != state.clientDCID
        {
            state.clientDCID = msg.destinationConnectionIDBytes
            state.waitingSince = now
        }
        if !msg.cryptoFragments.isEmpty {
            state.version = msg.version
            state.versionName = msg.versionName
        }
        state.note(.initial)
        state.outline.receive(msg.cryptoFragments, fromServer: false)
        guard state.clientHello == nil else { return }
        if msg.serverName != nil || msg.ja4 != nil || msg.ja3 != nil {
            state.clientHello = ClientHandshake(
                serverName: msg.serverName,
                alpnProtocols: msg.alpnProtocols,
                ja3: msg.ja3,
                ja4: msg.ja4,
                cyu: msg.cyu)
            state.clientCrypto.release()
            return
        }
        if !msg.cryptoFragments.isEmpty {
            state.clientCrypto.add(msg.cryptoFragments)
            if let body = state.clientCrypto.extractHandshakeBody(messageType: 1),
                let parsed = TLSClientHello.parse(body)
            {
                state.clientHello = ClientHandshake(
                    serverName: parsed.serverName,
                    alpnProtocols: parsed.alpnProtocols,
                    ja3: parsed.ja3,
                    ja4: parsed.ja4(transport: .quic),
                    cyu: parsed.quicTransportParameters?.cyu(version: state.version))
                state.clientCrypto.release()
            }
        }
    }

    private static func absorbServerSample(
        _ sample: QUICSample, into state: inout FlowState, at now: Duration
    ) {
        guard state.serverHello == nil,
            !state.clientDCID.isEmpty,
            let raw = sample.message.rawInitialPayload,
            let decrypted = QUICDecoder.decryptServerInitial(
                packet: raw, clientDCID: state.clientDCID, version: sample.message.version)
        else { return }

        state.outline.receive(
            decrypted.cryptoFragments.map { QUICCryptoSlice(offset: $0.offset, data: $0.data) },
            fromServer: true)
        if let sh = decrypted.serverHello, !sh.isHelloRetryRequest {
            state.serverHello = ServerHandshake(
                cipherName: sh.cipherSuiteName,
                ja3s: sh.ja3s,
                ja4s: sh.ja4s(transport: .quic))
            state.serverCrypto.release()
            return
        }
        if !decrypted.cryptoFragments.isEmpty {
            state.waitingSince = now
            state.serverCrypto.add(
                decrypted.cryptoFragments.map { QUICCryptoSlice(offset: $0.offset, data: $0.data) })
            // A HelloRetryRequest is a ServerHello too, and comes before the
            // real one.
            let body = state.serverCrypto.extractHandshakeBody(messageType: 2) {
                TLSServerHello.parse($0)?.isHelloRetryRequest == false
            }
            if let body, let sh = TLSServerHello.parse(body) {
                state.serverHello = ServerHandshake(
                    cipherName: sh.cipherSuiteName,
                    ja3s: sh.ja3s,
                    ja4s: sh.ja4s(transport: .quic))
                state.serverCrypto.release()
            }
        }
        if state.serverHello == nil {
            state.refusal = QUICCloseFrame.errorName(in: decrypted.plaintext)
        }
    }

    private static func completeIfReady(_ state: inout FlowState, at now: Duration) -> Transaction? {
        guard !state.emitted, state.clientHello != nil,
            state.serverHello != nil || state.refusal != nil
        else { return nil }
        let answered = state.answeredAt ?? now
        state.answeredAt = answered
        // The server's certificates and the client's answer are still to come.
        guard state.refusal != nil || state.contents?.awaitsHandshake != true else { return nil }
        if state.refusal == nil { state.refusal = state.contents?.refusal }
        state.emitted = true
        state.clientCrypto.release()
        state.serverCrypto.release()
        state.outline.release()
        return makeTransaction(state)
    }

    private static func hex(_ id: Data) -> [UInt8] {
        id.flatMap { byte in [byte >> 4, byte & 15].map { $0 < 10 ? 0x30 + $0 : 0x57 + $0 } }
    }

    private static func makeTransaction(_ state: FlowState) -> Transaction? {
        guard let client = state.clientHello else { return nil }
        var buffers: [TransactionField: [UInt8]] = [
            .tlsVersion: Array(state.versionName.utf8), .quicInitialID: hex(state.firstID),
            .quicClientID: hex(state.clientID),
        ]
        if let id = state.serverID { buffers[.quicServerID] = hex(id) }
        if let sni = client.serverName {
            buffers[.tlsSni] = Array(sni.utf8)
        }
        if let alpn = client.alpnProtocols.first {
            buffers[.tlsAlpn] = Array(alpn.utf8)
        }
        if let ja3 = client.ja3 {
            buffers[.tlsJa3] = Array(ja3.utf8)
        }
        if let ja4 = client.ja4 {
            buffers[.tlsJa4] = Array(ja4.utf8)
        }
        if let cyu = client.cyu {
            buffers[.quicCyu] = Array(cyu.utf8)
        }
        if let server = state.serverHello {
            buffers[.tlsCipher] = Array(server.cipherName.utf8)
            buffers[.tlsJa3s] = Array(server.ja3s.utf8)
            buffers[.tlsJa4s] = Array(server.ja4s.utf8)
        }

        var responseParts = [state.versionName]
        if let alpn = client.alpnProtocols.first { responseParts.append(alpn) }
        if let server = state.serverHello { responseParts.append(server.cipherName) }

        let status: Transaction.Status =
            if state.refusal != nil {
                .error
            } else if state.serverHello == nil, state.bytesIn == 0 {
                .unanswered
            } else {
                .ok
            }
        var transaction = Transaction(
            type: "quic",
            transport: .udp,
            client: state.client,
            server: state.server,
            start: state.start,
            latency: state.refusal == nil ? state.answeredAt.map { max(.zero, $0 - state.start) } : nil,
            status: status,
            query: client.serverName ?? state.versionName,
            response: state.refusal ?? responseParts.joined(separator: ", "),
            bytesOut: state.bytesOut,
            bytesIn: state.bytesIn,
            uid: state.uid,
            buffers: buffers
        )
        transaction.details = state.outline.details
        transaction.details.add("version", state.versionName)
        if let hidden = state.contents?.handshakeDetails { transaction.details.add(hidden) }
        transaction.noteCertificates(state.contents?.certificates ?? [])
        if let contents = state.contents {
            transaction.noteStapled(contents.stapled.all, contents.fileOptions, at: state.answeredAt ?? state.start)
        }
        return transaction
    }

    private mutating func sweepIfDue(at now: Duration) -> [Transaction] {
        let cadence = min(
            configuration.sweepInterval,
            min(configuration.handshakeTimeout, configuration.inactivityTimeout))
        switch sweepClock.tick(
            at: now.secondsDouble, interval: cadence.secondsDouble,
            timeout: configuration.inactivityTimeout.secondsDouble)
        {
        case .notDue: return []
        case .due: break
        case .rewound:
            flows.updateAll {
                $0.start = min($0.start, now)
                $0.waitingSince = min($0.waitingSince, now)
                $0.lastSeen = min($0.lastSeen, now)
            }
        }
        return sweep(at: now)
    }

    private mutating func sweep(at now: Duration) -> [Transaction] {
        let inactivity = configuration.inactivityTimeout
        let hsTimeout = configuration.handshakeTimeout
        var emitted: [Transaction] = []

        flows.updateAll { state in
            guard !state.emitted, state.clientHello != nil, now - state.waitingSince >= hsTimeout,
                // The server answered, and a key log opens the rest when it comes.
                state.answeredAt == nil || state.contents?.awaitsHandshake != true
            else { return }
            state.emitted = true
            state.clientCrypto.release()
            state.serverCrypto.release()
            state.outline.release()
            if let tx = Self.makeTransaction(state) { emitted.append(tx) }
        }
        for state in flows.removeAll(where: { now - $0.lastSeen > inactivity }) {
            forget(state, FlowKey(transport: .udp, between: state.client, and: state.server))
            if var contents = state.contents { emitted += Self.stamp(contents.finish(at: now), state) }
            if !state.emitted, let tx = Self.makeTransaction(state) { emitted.append(tx) }
        }
        return emitted.sorted { $0.start < $1.start }
    }
}
