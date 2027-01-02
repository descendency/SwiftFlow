import Foundation
import SwiftPacketCore

/// A per-connection view of the reassembler's output. A `ProtocolAnalyzer`
/// is bound to one connection, so it never needs the connection id or an
/// `opened` case — the registry handles those.
public enum ConnectionStreamEvent: Sendable {
    case data(StreamDirection, Data)
    case gap(StreamDirection, Int)
    case closed(StreamCloseReason)
}

/// A protocol-specific analyzer for a single TCP connection. One instance is
/// created per connection by ``AnalyzerRegistry``, fed that connection's
/// reassembled byte streams, and emits ``Transaction``s.
///
/// Implementations are `Sendable` value types driven by injected `Duration`
/// timestamps (offsets from capture start), matching the rest of the engine,
/// so they stay deterministically testable and safe to hand across
/// concurrency domains.
public protocol ProtocolAnalyzer: Sendable {
    /// Ports this analyzer claims by default (e.g. HTTP → 80, 8080).
    static var defaultPorts: [UInt16] { get }

    /// Whether the connection's opening client bytes look like this
    /// protocol — for dynamic protocol detection when no port matched.
    /// The default returns false (port-only dispatch).
    static func matchesContent(_ data: Data) -> Bool

    /// Whether the first bytes of a connection can only be this protocol, so
    /// that it takes the connection from the analyzer of the port. Many
    /// openings are too short for that: Redis and POP3 both say `+OK`. The
    /// default returns false.
    static func claims(_ data: Data) -> Bool

    /// Creates an analyzer bound to one connection.
    init(connection: TCPConnectionID)

    /// Processes one per-connection event, emitting any completed
    /// transactions.
    mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction]

    /// What to add to the record of the flow when the connection closes: facts
    /// that no transaction has. The default is nothing.
    /// Mutating, so that nothing copies the analyzer.
    var connectionDetails: ProtocolDetails { mutating get }
}

extension ProtocolAnalyzer {
    public var connectionDetails: ProtocolDetails { ProtocolDetails() }
    public static func matchesContent(_ data: Data) -> Bool { false }
    public static func claims(_ data: Data) -> Bool { false }
}

/// Routes reassembled TCP connections to protocol analyzers, creating one
/// analyzer instance per connection and retiring it when the connection
/// closes.
///
/// Dispatch is by server port first; a connection on an unregistered port is
/// held pending until its opening client bytes arrive, then matched by
/// content (`matchesContent`) — so HTTP on 8081 or TLS on 9443 is still
/// analyzed. An opening that can only be another protocol (`claims`) overrides
/// the port, so SSH on 443 is analyzed too. Content-based dispatch is built in from day one, not bolted on
/// (design principle 7). The registry consumes the reassembler's
/// ``TCPStreamEvent``s directly, so a pipeline only has to chain
/// reassembler → registry.
public struct AnalyzerRegistry: Sendable {
    typealias Factory = @Sendable (TCPConnectionID, FileOptions) -> any ProtocolAnalyzer

    /// Maximum bytes buffered per direction while attempting content-based
    /// dynamic protocol detection on an unregistered port.
    public let maxDPDBytes: Int

    /// What to do with the files that the analyzers find. MD5 is the larger
    /// part of the cost of hashing a file, so turn it off when nothing needs
    /// it. ``FileObject/md5`` and ``FileObject/sha1`` are then empty.
    ///
    /// The factories of ``register(ports:matches:factory:)`` make their own choice.
    public var fileOptions: FileOptions
    /// Whether files get an MD5 and a SHA-1 as well as a SHA-256.
    public var computesMD5: Bool { fileOptions.computesMD5 }

    private var factories: [UInt16: Factory] = [:]
    /// Content detectors for dynamic protocol detection, in registration
    /// order: `(does this look like my protocol?, make one)`.
    private var detectors: [Detector] = []
    private struct Detector: Sendable {
        /// Nil for a custom factory.
        let type: ObjectIdentifier?
        let matches, claims: @Sendable (Data) -> Bool
        let make: Factory
    }
    /// A later registration of an analyzer takes the place of the first.
    private mutating func detect<A: ProtocolAnalyzer>(_ type: A.Type, _ make: @escaping Factory) {
        let id = ObjectIdentifier(type)
        let new = Detector(type: id, matches: { A.matchesContent($0) }, claims: { A.claims($0) }, make: make)
        if let index = detectors.firstIndex(where: { $0.type == id }) {
            detectors[index] = new
        } else {
            detectors.append(new)
        }
    }
    /// The connections fed to ``observe(_:at:)``. The engine keeps those it
    /// analyzes itself, with everything else it knows about them.
    private var connections: [TCPConnectionID: ConnectionAnalysis] = [:]

    /// Connections currently under analysis.
    public private(set) var activeConnectionCount = 0
    /// Connections on unregistered ports still awaiting content-based
    /// protocol detection.
    public private(set) var pendingConnectionCount = 0

    public init(maxDPDBytes: Int = 256, computesMD5: Bool = true) {
        self.init(maxDPDBytes: maxDPDBytes, fileOptions: FileOptions(computesMD5: computesMD5))
    }

    public init(maxDPDBytes: Int = 256, fileOptions: FileOptions) {
        self.maxDPDBytes = max(16, maxDPDBytes)
        self.fileOptions = fileOptions
    }

    /// The same analyzers with other options for files.
    func with(_ options: FileOptions) -> AnalyzerRegistry {
        var copy = self
        copy.fileOptions = options
        return copy
    }

    /// Registers `type` for its default ports, or for `ports` if given.
    /// Later registrations for the same port win. The analyzer's content
    /// detector (if any) finds its protocol on other ports. Registering a
    /// type again replaces its detector.
    public mutating func register<A: ProtocolAnalyzer>(
        _ type: A.Type,
        ports: [UInt16]? = nil
    ) {
        let make: Factory
        if let carver = A.self as? any FileCarvingAnalyzer.Type {
            make = { carver.init(connection: $0, fileOptions: $1) }
        } else {
            make = { id, _ in A(connection: id) }
        }
        for port in ports ?? A.defaultPorts {
            factories[port] = make
        }
        detect(A.self, make)
    }

    /// Registers TLS with the secrets of a key log. `contents` analyzes what is
    /// inside, and defaults to every protocol of this library. For
    /// connections that begin in cleartext, see ``registerUpgrades(keyLog:)``.
    public mutating func registerTLS(
        keyLog: SSLKeyLog?,
        ports: [UInt16]? = nil,
        contents: AnalyzerRegistry? = nil
    ) {
        let make: Factory = {
            TLSConnectionAnalyzer(connection: $0, keyLog: keyLog, fileOptions: $1, contents: contents?.with($1))
        }
        for port in ports ?? TLSConnectionAnalyzer.defaultPorts {
            factories[port] = make
        }
        detect(TLSConnectionAnalyzer.self, make)
    }

    /// Registers the protocols that can switch to TLS, so that they read on
    /// with the secrets of `keyLog`. Use this in place of ``register(_:ports:)``
    /// for them.
    public mutating func registerUpgrades(keyLog: SSLKeyLog?) {
        registerUpgrades(keyLog: keyLog, serviceKeys: ServiceKeys())
    }

    mutating func registerUpgrades(keyLog: SSLKeyLog?, serviceKeys: ServiceKeys) {
        add(SMTPConnectionAnalyzer.self) { .init(connection: $0, keyLog: keyLog, fileOptions: $1) }
        add(IMAPConnectionAnalyzer.self) { .init(connection: $0, keyLog: keyLog, fileOptions: $1) }
        add(POP3ConnectionAnalyzer.self) { .init(connection: $0, keyLog: keyLog, fileOptions: $1) }
        add(FTPConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
        add(LDAPConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog, serviceKeys: serviceKeys) }
        add(MySQLConnectionAnalyzer.self) { .init(connection: $0, keyLog: keyLog, fileOptions: $1) }
        add(PostgreSQLConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
        add(IRCConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
        add(XMPPConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
        add(RDPConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
        add(TelnetConnectionAnalyzer.self) { id, _ in .init(connection: id, keyLog: keyLog) }
    }

    /// Registers a protocol whose analyzers `make` creates.
    mutating func add<A: ProtocolAnalyzer>(
        _ type: A.Type, _ make: @escaping @Sendable (TCPConnectionID, FileOptions) -> A
    ) {
        for port in A.defaultPorts { factories[port] = make }
        detect(A.self, make)
    }

    /// Every analyzer of a protocol that can be inside TLS, on its own ports
    /// and on those that it has for TLS.
    static let everything: AnalyzerRegistry = {
        var registry = AnalyzerRegistry()
        func add<A: ProtocolAnalyzer>(_ type: A.Type, _ ports: UInt16...) {
            registry.register(type, ports: A.defaultPorts + ports)
        }
        // Both match the HTTP/2 preface, so the more exact one comes first.
        add(HTTP2ConnectionAnalyzer.self)
        add(HTTPConnectionAnalyzer.self)
        add(DNSTCPConnectionAnalyzer.self, 853)
        add(SMTPConnectionAnalyzer.self, 465)
        add(IMAPConnectionAnalyzer.self, 993)
        add(POP3ConnectionAnalyzer.self, 995)
        add(FTPConnectionAnalyzer.self, 990)
        add(LDAPConnectionAnalyzer.self, 636, 3269)
        add(SIPConnectionAnalyzer.self, 5061)
        add(SyslogConnectionAnalyzer.self, 6514)
        add(ModbusConnectionAnalyzer.self, 802)
        add(DNP3ConnectionAnalyzer.self, 19999)
        add(RESPConnectionAnalyzer.self)
        add(MySQLConnectionAnalyzer.self)
        add(PostgreSQLConnectionAnalyzer.self)
        add(SSHConnectionAnalyzer.self)
        add(KerberosConnectionAnalyzer.self)
        add(MQTTConnectionAnalyzer.self, 8883)
        add(RFBConnectionAnalyzer.self)
        add(IRCConnectionAnalyzer.self, 6697)
        add(XMPPConnectionAnalyzer.self, 5223)
        add(RDPConnectionAnalyzer.self)
        add(TelnetConnectionAnalyzer.self, 992)
        add(SOCKSConnectionAnalyzer.self)
        // For a proxy inside TLS. By content only, as the port is that of the TLS outside.
        registry.register(TLSConnectionAnalyzer.self, ports: [])
        return registry
    }()

    /// The analysis of the content of a TLS connection. `negotiated` is its
    /// ALPN protocol.
    func analysis(of id: TCPConnectionID, negotiated: String?) -> ConnectionAnalysis {
        let analyzer: (any ProtocolAnalyzer)? =
            switch negotiated {
            case "h2": HTTP2ConnectionAnalyzer(connection: id, fileOptions: fileOptions)
            case "http/1.1", "http/1.0":
                HTTPConnectionAnalyzer(connection: id, fileOptions: fileOptions)
            case "dot": DNSTCPConnectionAnalyzer(connection: id)
            case "imap": IMAPConnectionAnalyzer(connection: id, fileOptions: fileOptions)
            case "pop3": POP3ConnectionAnalyzer(connection: id, fileOptions: fileOptions)
            case "ftp": FTPConnectionAnalyzer(connection: id)
            case "postgresql": PostgreSQLConnectionAnalyzer(connection: id)
            case "sip/2": SIPConnectionAnalyzer(connection: id)
            case "mqtt": MQTTConnectionAnalyzer(connection: id)
            case "irc": IRCConnectionAnalyzer(connection: id)
            case "xmpp-client", "xmpp-server": XMPPConnectionAnalyzer(connection: id)
            default: nil
            }
        return analyzer.map { ConnectionAnalysis(analyzer: $0) } ?? analysis(of: id)
    }

    /// Registers a custom analyzer factory for `ports` and an optional DPD
    /// content detector.
    public mutating func register(
        ports: [UInt16],
        matches: @escaping @Sendable (Data) -> Bool = { _ in false },
        factory: @escaping @Sendable (TCPConnectionID) -> any ProtocolAnalyzer
    ) {
        for port in ports {
            factories[port] = { id, _ in factory(id) }
        }
        detectors.append(Detector(type: nil, matches: matches, claims: { _ in false }, make: { id, _ in factory(id) }))
    }

    /// The set of ports currently claimed by some analyzer.
    public var registeredPorts: [UInt16] {
        factories.keys.sorted()
    }

    /// Feeds one reassembler event through to the owning analyzer,
    /// returning any completed transactions.
    public mutating func observe(
        _ event: TCPStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        let id = event.connection
        guard let streamEvent = event.streamEvent else {
            count(connections.updateValue(analysis(of: id), forKey: id), by: -1)
            count(connections[id], by: 1)
            return []
        }
        guard let index = connections.index(forKey: id) else { return [] }
        // Taken out of the dictionary: `advance` reads this registry, and
        // changing an entry meanwhile would copy the whole dictionary. The
        // swap leaves one reference to the analyzer's buffers.
        var analysis = ConnectionAnalysis()
        swap(&analysis, &connections.values[index])
        count(analysis, by: -1)
        let transactions = advance(&analysis, of: id, with: streamEvent, at: now)
        if case .closed = streamEvent {
            connections.remove(at: index)
        } else {
            count(analysis, by: 1)
            swap(&analysis, &connections.values[index])
        }
        return transactions
    }

    private mutating func count(_ analysis: ConnectionAnalysis?, by change: Int) {
        if analysis?.analyzer != nil { activeConnectionCount += change }
        if analysis?.probe != nil { pendingConnectionCount += change }
    }

    /// How many proxies can be inside each other. Zeek enters one.
    static let maxProxies: UInt8 = 4

    /// Reads on with what is inside a connection that a proxy has made.
    private func enter(
        _ tunnel: OpenedTunnel, _ analysis: inout ConnectionAnalysis, of id: TCPConnectionID, at now: Duration
    ) -> [Transaction] {
        let proxies = analysis.proxies + 1
        guard proxies < Self.maxProxies else {
            analysis = ConnectionAnalysis()
            (analysis.proxies, analysis.isTooDeep) = (proxies, true)
            return tunnel.ended
        }
        analysis = self.analysis(of: id, port: tunnel.port)
        analysis.proxies = proxies
        var out = tunnel.ended
        for event in tunnel.rest { out += advance(&analysis, of: id, with: event, at: now) }
        return out
    }

    /// The analysis of a connection that just opened. `port` is that of the target of a proxy.
    func analysis(of id: TCPConnectionID) -> ConnectionAnalysis { analysis(of: id, port: id.server.port) }
    private func analysis(of id: TCPConnectionID, port: UInt16?) -> ConnectionAnalysis {
        if let port, let factory = factories[port] {
            return ConnectionAnalysis(analyzer: factory(id, fileOptions), isUnproven: true)
        }
        // Decide by content across the opening bytes.
        return ConnectionAnalysis(probe: detectors.isEmpty ? nil : .init())
    }

    /// The registered TLS analyzer, with its key log.
    func tlsAnalyzer(of id: TCPConnectionID) -> TLSConnectionAnalyzer? {
        let hello = Data([0x16, 3, 1, 0, 1, 1])
        return detectors.lazy.filter { $0.claims(hello) }.compactMap { $0.make(id, fileOptions) as? TLSConnectionAnalyzer }.first
    }

    /// Feeds one event to a connection's analysis.
    func advance(
        _ analysis: inout ConnectionAnalysis, of id: TCPConnectionID,
        with event: ConnectionStreamEvent, at now: Duration
    ) -> [Transaction] {
        if analysis.isUnproven {
            analysis.isUnproven = false
            if case .data(_, let data) = event, let analyzer = analysis.analyzer,
                !type(of: analyzer).claims(data),
                let make = detectors.first(where: { $0.claims(data) })?.make
            {
                analysis.analyzer = make(id, fileOptions)
            }
        }
        guard analysis.probe != nil else {
            guard let out = analysis.analyzer?.handle(event, at: now), !out.isEmpty else { return [] }
            guard out.contains(where: \.mayOpenTunnel),
                let tunnel = (analysis.analyzer as? any TunnelingAnalyzer)?.openedTunnel(at: now)
            else { return out }
            return out + enter(tunnel, &analysis, of: id, at: now)
        }
        guard case .data(let direction, let data) = event else {
            // The opening bytes were lost, or there are none to come.
            analysis.probe = nil
            return []
        }
        // Accumulate a bounded opening probe in each direction (handling both
        // fragmented client opening segments and server-speaks-first
        // protocols like SSH), match by content, and replay every buffered
        // delivery once matched.
        let sample = analysis.probe!.add(data, direction, at: now, limit: maxDPDBytes)
        if let make = detectors.first(where: { $0.matches(sample) })?.make {
            let held = analysis.probe!.events
            var emitted: [Transaction] = []
            (analysis.analyzer, analysis.probe) = (make(id, fileOptions), nil)
            for (bufferedEvent, at) in held { emitted += advance(&analysis, of: id, with: bufferedEvent, at: at) }
            return emitted
        }
        // Abandon detection once enough bytes went by without a match, so
        // unrecognized traffic doesn't hold probe buffers.
        if analysis.probe!.isExhausted(limit: maxDPDBytes) { analysis.probe = nil }
        return []
    }
}

/// What analyzes one connection: its analyzer, the opening bytes that will
/// choose one, or nothing when none claims it.
struct ConnectionAnalysis: Sendable {
    struct Probe: Sendable {
        private var client = Data()
        private var server = Data()
        private(set) var events: [(event: ConnectionStreamEvent, at: Duration)] = []
        private var bufferedBytes = 0

        /// Adds a delivery, and returns the opening bytes of its direction.
        mutating func add(
            _ data: Data, _ direction: StreamDirection, at now: Duration, limit: Int
        ) -> Data {
            events.append((.data(direction, data), now))
            bufferedBytes += data.count
            if direction == .clientToServer {
                Self.extend(&client, with: data, limit: limit)
                return client
            }
            Self.extend(&server, with: data, limit: limit)
            return server
        }

        private static func extend(_ opening: inout Data, with data: Data, limit: Int) {
            if opening.isEmpty {
                opening = data.prefix(limit)
            } else if opening.count < limit {
                opening.append(data.prefix(limit - opening.count))
            }
        }

        func isExhausted(limit: Int) -> Bool {
            client.count >= limit || bufferedBytes >= limit * 4
        }
    }

    var analyzer: (any ProtocolAnalyzer)?
    var probe: Probe?
    /// Only the port chose the analyzer, and no byte has arrived yet.
    var isUnproven = false
    /// The proxies around it, and whether there are more than are followed. The
    /// engine clears that once it has reported it.
    var proxies: UInt8 = 0
    var isTooDeep = false
}

extension TCPStreamEvent {
    /// The connection the event is about.
    var connection: TCPConnectionID {
        switch self {
        case .opened(let id), .data(let id, _, _), .gap(let id, _, _), .closed(let id, _): id
        }
    }

    /// The event as the connection's analyzer gets it, or `nil` for `opened`.
    var streamEvent: ConnectionStreamEvent? {
        switch self {
        case .opened: nil
        case .data(_, let direction, let data): .data(direction, data)
        case .gap(_, let direction, let length): .gap(direction, length)
        case .closed(_, let reason): .closed(reason)
        }
    }
}
