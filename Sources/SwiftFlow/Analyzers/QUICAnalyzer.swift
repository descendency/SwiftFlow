import Foundation
import SwiftPacket

/// The QUIC Initial handshake facts SwiftFlow extracts from SwiftPacket's
/// decrypted `QUIC` layer — decoupled from SwiftPacket types so trackers,
/// engines, and renderers stay neutral.
public struct QUICMessageView: Sendable, Equatable {
    /// Raw 32-bit QUIC version (`0x00000001` = v1, `0x6b3343cf` = v2).
    public let version: UInt32
    /// Human-readable version label (`"QUIC v1"`, `"QUIC v2"`, or hex).
    public let versionName: String
    /// Lowercase hex destination connection ID.
    public let destinationConnectionID: String
    /// Lowercase hex source connection ID.
    public let sourceConnectionID: String
    /// SNI hostname recovered from the decrypted Initial ClientHello, if any.
    public let serverName: String?
    /// Offered ALPN protocols (e.g. `["h3"]`).
    public let alpnProtocols: [String]
    /// JA3 fingerprint of the embedded ClientHello, if decrypted.
    public let ja3: String?
    /// FoxIO QUIC JA4 fingerprint (`q13d...`), if decrypted.
    public let ja4: String?

    public init(
        version: UInt32,
        versionName: String,
        destinationConnectionID: String,
        sourceConnectionID: String,
        serverName: String?,
        alpnProtocols: [String] = [],
        ja3: String? = nil,
        ja4: String? = nil
    ) {
        self.version = version
        self.versionName = versionName
        self.destinationConnectionID = destinationConnectionID
        self.sourceConnectionID = sourceConnectionID
        self.serverName = serverName
        self.alpnProtocols = alpnProtocols
        self.ja3 = ja3
        self.ja4 = ja4
    }
}

/// The QUIC handshake observation from one UDP packet.
public struct QUICSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let message: QUICMessageView
    public let bytes: Int

    public init(
        flowKey: FlowKey,
        sourceEndpoint: FlowEndpoint,
        destinationEndpoint: FlowEndpoint,
        message: QUICMessageView,
        bytes: Int
    ) {
        self.flowKey = flowKey
        self.sourceEndpoint = sourceEndpoint
        self.destinationEndpoint = destinationEndpoint
        self.message = message
        self.bytes = bytes
    }
}

extension DecodedSession {
    /// The QUIC Initial sample of the current packet, or `nil` when the packet
    /// carries no decrypted QUIC Initial ClientHello (or no IP/UDP 5-tuple).
    /// Served directly from the single decode via SwiftPacket's RFC 9001/9369
    /// Initial packet decryption.
    public var quicSample: QUICSample? {
        guard let quic = layer(QUIC.self),
            quic.packetType == .initial,
            let clientHello = quic.clientHello,
            let key = flowKey,
            let source = sourceEndpoint,
            let destination = destinationEndpoint
        else { return nil }

        let versionName: String
        switch quic.version {
        case QUICDecoder.version1: versionName = "QUIC v1"
        case QUICDecoder.version2: versionName = "QUIC v2"
        default: versionName = String(format: "0x%08x", quic.version)
        }

        let hex: (Data) -> String = { data in
            data.map { String(format: "%02x", $0) }.joined()
        }

        return QUICSample(
            flowKey: key,
            sourceEndpoint: source,
            destinationEndpoint: destination,
            message: QUICMessageView(
                version: quic.version,
                versionName: versionName,
                destinationConnectionID: hex(quic.destinationConnectionID),
                sourceConnectionID: hex(quic.sourceConnectionID),
                serverName: clientHello.serverName,
                alpnProtocols: clientHello.alpnProtocols,
                ja3: clientHello.ja3,
                ja4: quic.ja4
            ),
            bytes: byteCount
        )
    }
}

/// Tracks QUIC handshakes per UDP 5-tuple so retransmitted Initial packets
/// produce one `quic` ``Transaction`` carrying SNI, ALPN, QUIC version, and
/// `q13d` JA4 fingerprint.
///
/// Bounded by both inactivity expiry and `maxActiveConnections` so a UDP flood
/// cannot exhaust memory.
public struct QUICConnectionTracker: Sendable {
    public struct Configuration: Sendable {
        /// How long to remember a seen QUIC handshake to suppress Initial
        /// retransmissions for the same 5-tuple.
        public var inactivityTimeout: Duration
        /// Hard upper bound on tracked QUIC flows.
        public var maxActiveConnections: Int
        /// Minimum capture-time interval between expiry sweeps.
        public var sweepInterval: Duration

        public init(
            inactivityTimeout: Duration = .seconds(60),
            maxActiveConnections: Int = 100_000,
            sweepInterval: Duration = .seconds(1)
        ) {
            self.inactivityTimeout = inactivityTimeout
            self.maxActiveConnections = max(1, maxActiveConnections)
            self.sweepInterval = sweepInterval
        }
    }

    private let configuration: Configuration
    private var seen: [FlowKey: Duration] = [:]
    private var lastSweepAt: Duration?

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    /// QUIC flows currently tracked for Initial deduplication.
    public var activeConnectionCount: Int { seen.count }

    /// Observes one decrypted QUIC Initial sample, emitting a `quic`
    /// ``Transaction`` the first time a handshake is seen for that 5-tuple.
    public mutating func observe(
        _ sample: QUICSample,
        at now: Duration
    ) -> [Transaction] {
        sweepIfDue(at: now)
        if seen[sample.flowKey] != nil {
            seen[sample.flowKey] = now
            return []
        }
        if seen.count >= configuration.maxActiveConnections,
            let oldest = seen.min(by: { $0.value < $1.value })
        {
            seen.removeValue(forKey: oldest.key)
        }
        seen[sample.flowKey] = now

        let message = sample.message
        var buffers: [TransactionField: [UInt8]] = [
            .tlsVersion: Array(message.versionName.utf8)
        ]
        if let sni = message.serverName {
            buffers[.tlsSni] = Array(sni.utf8)
        }
        if let alpn = message.alpnProtocols.first {
            buffers[.tlsAlpn] = Array(alpn.utf8)
        }
        if let ja3 = message.ja3 {
            buffers[.tlsJa3] = Array(ja3.utf8)
        }
        if let ja4 = message.ja4 {
            buffers[.tlsJa4] = Array(ja4.utf8)
        }

        let response = message.alpnProtocols.first.map {
            "\(message.versionName), \($0)"
        } ?? message.versionName

        return [
            Transaction(
                type: "quic",
                transport: .udp,
                client: sample.sourceEndpoint,
                server: sample.destinationEndpoint,
                start: now,
                latency: nil,
                status: .ok,
                query: message.serverName ?? message.versionName,
                response: response,
                bytesOut: sample.bytes,
                bytesIn: 0,
                buffers: buffers
            )
        ]
    }

    /// Expires tracked QUIC flows idle longer than `inactivityTimeout`.
    public mutating func expireIdle(at now: Duration) {
        lastSweepAt = now
        sweep(at: now)
    }

    /// Clears all tracked state (end of capture).
    public mutating func flush() {
        seen.removeAll()
    }

    private mutating func sweepIfDue(at now: Duration) {
        let cadence = min(configuration.sweepInterval, configuration.inactivityTimeout)
        if let lastSweepAt, now - lastSweepAt < cadence { return }
        lastSweepAt = now
        sweep(at: now)
    }

    private mutating func sweep(at now: Duration) {
        let timeout = configuration.inactivityTimeout
        seen = seen.filter { now - $0.value <= timeout }
    }
}
