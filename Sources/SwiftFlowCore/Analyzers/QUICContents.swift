import Foundation
import SwiftPacketCore

/// Opens the packets of one QUIC connection with a key log, and reads the
/// HTTP/3 requests or DNS questions inside.
struct QUICContents: Sendable {
    private var connection: QUICConnection
    private var web: HTTP3Connection?
    private var exchanges: WebExchanges
    private var questions: [UInt64: (client: Data, server: Data)] = [:]
    private var dns = DNSTransactionTracker()
    private let client: FlowEndpoint
    private let server: FlowEndpoint

    private let keyLog: SSLKeyLog
    let fileOptions: FileOptions
    /// Whether the key log opens the handshake. `nil` before the ClientHello.
    private var opensHandshake: Bool?
    private var clientFinished = false
    /// The server's certificates, which are encrypted.
    private(set) var certificates: [X509Certificate] = []
    private(set) var stapled = StapledAnswers()
    /// The alert with which the client refused the handshake.
    private(set) var refusal: String?

    /// What the encrypted part of the handshake says.
    private(set) var handshakeDetails = ProtocolDetails()
    /// Facts about the whole connection, and how many of them were taken.
    private var facts = ProtocolDetails()
    private var news = ProtocolDetails()
    private var frameKinds: UInt64 = 0
    private var serverIDs = Set<Data>()
    /// The ID with which the client last addressed the server.
    private(set) var serverID: Data?
    /// IDs that the server gave itself since the last call.
    private var newIDs: [Data] = []
    mutating func takeIdentifiers() -> [Data] {
        guard !newIDs.isEmpty else { return [] }
        defer { newIDs = [] }
        return newIDs
    }

    /// Streams of DNS questions to collect at once.
    private static let maxQuestions = 1024

    init(keyLog: SSLKeyLog, client: FlowEndpoint, server: FlowEndpoint, fileOptions: FileOptions) {
        self.keyLog = keyLog
        self.client = client
        self.server = server
        self.fileOptions = fileOptions
        connection = QUICConnection(keyLog: keyLog)
        exchanges = WebExchanges(
            type: "http3", transport: .udp, client: client, server: server,
            fileOptions: fileOptions)
    }

    /// Whether the rest of the handshake is still to come, and will be
    /// readable.
    var awaitsHandshake: Bool { opensHandshake == true && !clientFinished && refusal == nil }

    /// Reads the payload of one datagram.
    mutating func receive(_ datagram: Data, fromServer: Bool, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        for packet in connection.receive(datagram, fromServer: fromServer) {
            note(packet, fromServer: fromServer)
            guard packet.isOpened else { continue }
            for message in packet.handshakeMessages { note(message, fromServer: fromServer) }
            if packet.kind == .zeroRTT, earlyIsAccepted != true {
                // The server has not said yet whether it takes early data.
                if earlyIsAccepted == nil, early.count < Self.maxEarlyParts {
                    early += packet.streams.map { ($0, now) }
                }
                continue
            }
            if !early.isEmpty, earlyIsAccepted == true || packet.kind == .oneRTT && fromServer {
                let waiting = early
                early = []
                for (part, at) in waiting { out += read(part, fromServer: false, at: at) }
            }
            for part in packet.streams { out += read(part, fromServer: fromServer, at: now) }
            for frame in packet.frames {
                note(frame, fromServer: fromServer)
                switch frame {
                case .resetStream(let id, let error, _), .stopSending(let id, let error):
                    // With H3_NO_ERROR, a server only declines the rest of an
                    // upload that it has answered.
                    guard error != 0x100 else { continue }
                    let push = pushes[id].map(Self.pushed)
                    out += exchanges.reset(
                        push ?? id, HTTP3ErrorCode(rawValue: error).description, fromServer: fromServer,
                        at: now)
                case .connectionClose(let error, _, _):
                    if !fromServer, !clientFinished { refusal = error.alert?.descriptionName }
                    out += finish(at: now)
                case .applicationClose:
                    out += finish(at: now)
                default: break
                }
            }
        }
        return out
    }

    /// What the client sent before the server's answer.
    private var early: [(QUICPacket.StreamData, Duration)] = []
    private var earlyIsAccepted: Bool?
    private static let maxEarlyParts = 256

    private mutating func read(
        _ part: QUICPacket.StreamData, fromServer: Bool, at now: Duration
    ) -> [Transaction] {
        connection.applicationProtocol?.hasPrefix("doq") == true
            ? question(part, fromServer: fromServer, at: now)
            : request(part, fromServer: fromServer, at: now)
    }

    private mutating func note(_ message: TLSHandshakeMessage, fromServer: Bool) {
        // The Initial packets have shown the rest.
        switch message {
        case .clientHello(let hello): if hello[42] != nil { handshakeDetails.add("handshake", "early-data") }
        case .encryptedExtensions(let list):
            handshakeDetails.add(hidden: message, fromClient: !fromServer)
            handshakeDetails.add("serverParameter", quicParametersOf: list)
            for case .quicParameters(let parameters) in list.map(\.content) where fromServer {
                if let address = parameters.preferredAddress { newIDs.append(Data(address.connectionID)) }
            }
        case .certificate, .compressedCertificate: handshakeDetails.add(hidden: message, fromClient: !fromServer)
        case .newSessionTicket: fact("quic.ticket", "new")
        default: break
        }
        switch message {
        case .encryptedExtensions(let list) where fromServer:
            let isAccepted = list.contains { $0.type == 42 }
            earlyIsAccepted = isAccepted
            if !isAccepted { early = [] }
        case .clientHello(let hello) where !fromServer:
            opensHandshake =
                keyLog.secret(
                    forClientRandom: Data(hello.random), label: .clientHandshakeTrafficSecret) != nil
        case .certificate(_, let entries) where fromServer,
            .compressedCertificate(_, _, let entries) where fromServer:
            if certificates.isEmpty { certificates = entries.compactMap(\.certificate) }
            if stapled.all.isEmpty { stapled.add(entries) }
        case .finished where !fromServer: clientFinished = true
        default: break
        }
    }

    /// The number of a pushed answer among the requests.
    private static func pushed(_ id: UInt64) -> UInt64 { id << 1 | 1 }

    private mutating func request(
        _ part: QUICPacket.StreamData, fromServer: Bool, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        if web == nil { web = HTTP3Connection() }
        let events = web!.receive(
            part.bytes, streamID: part.streamID, fromServer: fromServer, isFinal: part.isFinal)
        // Counted with the first event.
        var bytes = part.bytes.count
        for event in events {
            note(event)
            guard let stream = stream(of: event) else { continue }
            defer { bytes = 0 }
            switch event.content {
            case .frame(.headers(let section)):
                out += event.fromServer
                    ? exchanges.response(section.headers, on: stream, ends: false, bytes: bytes, at: now)
                    : exchanges.request(section.headers, on: stream, ends: false, bytes: bytes, at: now)
            case .frame(.pushPromise(let id, let section)):
                out += exchanges.promise(section.headers, on: Self.pushed(id), at: now)
            case .frame(.cancelPush(let id)):
                out += exchanges.reset(
                    Self.pushed(id), "H3_REQUEST_CANCELLED", fromServer: event.fromServer, at: now)
            case .data(let data):
                out += exchanges.data(
                    data, on: stream, fromServer: event.fromServer, ends: false, bytes: bytes, at: now)
            case .ended:
                out += exchanges.data(
                    Data(), on: stream, fromServer: event.fromServer, ends: true, bytes: bytes, at: now)
            default: break
            }
        }
        return out
    }

    /// The push number of each stream that carries one.
    private var pushes: [UInt64: UInt64] = [:]

    /// The request that an event belongs to.
    private mutating func stream(of event: HTTP3Connection.Event) -> UInt64? {
        if case .opened(.push(let id)) = event.content { pushes[event.streamID] = id }
        switch event.streamID & 3 {
        case 0: return event.streamID
        case 3:
            if let id = pushes[event.streamID] { return Self.pushed(id) }
            fallthrough
        default:
            // The frames of the control streams name their request.
            if case .frame(.cancelPush) = event.content { return 0 }
            return nil
        }
    }

    /// One question, with its answer, has each stream of DNS over QUIC.
    private mutating func question(
        _ part: QUICPacket.StreamData, fromServer: Bool, at now: Duration
    ) -> [Transaction] {
        guard part.streamID & 3 == 0, questions[part.streamID] != nil || questions.count < Self.maxQuestions
        else { return [] }
        var state = questions.removeValue(forKey: part.streamID) ?? (Data(), Data())
        if fromServer { state.server += part.bytes } else { state.client += part.bytes }
        guard part.isFinal, case .message(let message, let size)? = try? DNSTCPFramer.parse(fromServer ? state.server : state.client)
        else {
            if state.client.count + state.server.count <= 1 << 17 { questions[part.streamID] = state }
            return []
        }
        if !fromServer { questions[part.streamID] = state }
        // All of them have the number zero, so the stream stands in for it.
        return dns.observe(
            DNSSample(
                flowKey: FlowKey(transport: .udp, between: client, and: server),
                sourceEndpoint: fromServer ? server : client,
                message: DNSMessageView(
                    dns: message, transactionID: UInt16(truncatingIfNeeded: part.streamID >> 2)),
                bytes: size),
            at: now)
    }

    /// Reports what stays without an answer.
    mutating func finish(at now: Duration) -> [Transaction] {
        exchanges.finish(at: now) + dns.flush(at: now)
    }

    // MARK: - Facts about the connection

    private mutating func fact(_ name: String, _ value: String) {
        guard !facts.has(name, value) else { return }
        facts.add(name, value)
        news.add(name, value)
    }

    /// The facts since the last call.
    mutating func takeNews() -> ProtocolDetails? {
        guard !news.isEmpty else { return nil }
        defer { news = ProtocolDetails() }
        return news
    }

    private mutating func note(_ packet: QUICPacket, fromServer: Bool) {
        switch packet.kind {
        case .initial: break
        case .zeroRTT: fact("quic.packet", "0-rtt")
        case .handshake: fact("quic.packet", "handshake")
        case .oneRTT:
            if packet.keyPhase, connection.keyUpdateCounts.contains(where: { $0 > 0 }) {
                fact("quic.keys", "updated")
            }
            if frameKinds >> 62 & 1 == 0 {
                frameKinds |= 1 << 62
                fact("quic.packet", "1-rtt")
            }
            if !fromServer { serverID = packet.destinationConnectionID }
            if !fromServer, !serverIDs.isEmpty, serverIDs.contains(packet.destinationConnectionID) {
                fact("quic.path", "new-id")
            }
        case .statelessReset:
            fact("quic.packet", "stateless-reset")
            fact("quic.close", "stateless-reset")
        case .retry: fact("quic.packet", "retry")
        case .versionNegotiation: fact("quic.packet", "version-negotiation")
        }
    }

    private static func applicationError(_ code: UInt64, isWeb: Bool) -> String {
        isWeb ? HTTP3ErrorCode(rawValue: code).description : "0x" + String(code, radix: 16)
    }

    private mutating func note(_ frame: QUICFrame, fromServer: Bool) {
        let (number, name): (UInt64, String) =
            switch frame {
            case .padding: (0, "PADDING")
            case .ping: (1, "PING")
            case .acknowledgment(let item): item.congestion == nil ? (2, "ACK") : (3, "ACK_ECN")
            case .resetStream: (4, "RESET_STREAM")
            case .stopSending: (5, "STOP_SENDING")
            case .crypto: (6, "CRYPTO")
            case .newToken: (7, "NEW_TOKEN")
            case .stream: (8, "STREAM")
            case .maxData: (9, "MAX_DATA")
            case .maxStreamData: (10, "MAX_STREAM_DATA")
            case .maxStreams: (11, "MAX_STREAMS")
            case .dataBlocked: (12, "DATA_BLOCKED")
            case .streamDataBlocked: (13, "STREAM_DATA_BLOCKED")
            case .streamsBlocked: (14, "STREAMS_BLOCKED")
            case .newConnectionID: (15, "NEW_CONNECTION_ID")
            case .retireConnectionID: (16, "RETIRE_CONNECTION_ID")
            case .pathChallenge: (17, "PATH_CHALLENGE")
            case .pathResponse: (18, "PATH_RESPONSE")
            case .connectionClose, .applicationClose: (19, "CONNECTION_CLOSE")
            case .handshakeDone: (20, "HANDSHAKE_DONE")
            case .datagram: (21, "DATAGRAM")
            }
        if frameKinds >> number & 1 == 0 {
            frameKinds |= 1 << number
            fact("quic.frame", name)
        }
        let isWeb = connection.applicationProtocol?.hasPrefix("h3") == true
        switch frame {
        case .resetStream(_, let error, _), .stopSending(_, let error):
            fact("quic.error", Self.applicationError(error, isWeb: isWeb))
        case .newConnectionID(_, _, let id, _):
            if fromServer, serverIDs.count < 64, serverIDs.insert(Data(id)).inserted { newIDs.append(Data(id)) }
        case .connectionClose(let error, _, let reason):
            fact("quic.close", error.description)
            if let alert = error.alert { fact("quic.alert", alert.descriptionName) }
            if !reason.isEmpty { fact("quic.reason", reason) }
        case .applicationClose(let error, let reason):
            let name = Self.applicationError(error, isWeb: isWeb)
            fact("quic.close", name)
            fact("quic.error", name)
            if !reason.isEmpty { fact("quic.reason", reason) }
        case .datagram(let bytes):
            if let datagram = try? HTTP3Datagram.parse(bytes), tunnels.contains(datagram.streamID) {
                fact("http3.tunnel", "udp")
            }
        default: break
        }
    }

    private mutating func note(_ event: HTTP3Connection.Event) {
        switch event.content {
        case .opened(let kind):
            switch kind {
            case .control: fact("http3.stream", "control")
            case .qpackEncoder: fact("http3.stream", "qpack-encoder")
            case .qpackDecoder: fact("http3.stream", "qpack-decoder")
            case .push: fact("http3.stream", "push")
            case .other: fact("http3.stream", "unknown")
            case .request: break
            }
        case .data: noteWebFrame(0, "DATA")
        case .frame(let frame):
            switch frame {
            case .headers(let section):
                noteWebFrame(1, "HEADERS")
                if !event.fromServer, tunnels.count < 64, section[":protocol"] == "connect-udp" {
                    tunnels.insert(event.streamID)
                }
            case .pushPromise: noteWebFrame(2, "PUSH_PROMISE")
            case .cancelPush: noteWebFrame(3, "CANCEL_PUSH")
            case .settings(let list):
                noteWebFrame(4, "SETTINGS")
                for setting in list {
                    let name = setting.name ?? "unknown 0x" + String(setting.identifier, radix: 16)
                    fact("http3.setting", "\(name) \(setting.value)")
                }
            case .goAway:
                noteWebFrame(5, "GOAWAY")
                fact("http3.connection", "shutdown")
            case .maxPushID: noteWebFrame(6, "MAX_PUSH_ID")
            case .priorityUpdate: noteWebFrame(7, "PRIORITY_UPDATE")
            case .other: noteWebFrame(8, "unknown")
            }
        default: break
        }
    }
    private var webFrameKinds: UInt16 = 0
    private mutating func noteWebFrame(_ number: UInt16, _ name: String) {
        guard webFrameKinds >> number & 1 == 0 else { return }
        webFrameKinds |= 1 << number
        fact("http3.frame", name)
    }
    /// Requests for the relay of UDP (RFC 9298).
    private var tunnels = Set<UInt64>()
}
