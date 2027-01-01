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
    /// Whether the key log opens the handshake. `nil` before the ClientHello.
    private var opensHandshake: Bool?
    private var clientFinished = false
    /// The server's certificates, which are encrypted.
    private(set) var certificates: [X509Certificate] = []
    /// The alert with which the client refused the handshake.
    private(set) var refusal: String?

    /// Streams of DNS questions to collect at once.
    private static let maxQuestions = 1024

    init(keyLog: SSLKeyLog, client: FlowEndpoint, server: FlowEndpoint, computesMD5: Bool) {
        self.keyLog = keyLog
        self.client = client
        self.server = server
        connection = QUICConnection(keyLog: keyLog)
        exchanges = WebExchanges(
            type: "http3", transport: .udp, client: client, server: server,
            computesMD5: computesMD5)
    }

    /// Whether the rest of the handshake is still to come, and will be
    /// readable.
    var awaitsHandshake: Bool { opensHandshake == true && !clientFinished && refusal == nil }

    /// Reads the payload of one datagram.
    mutating func receive(_ datagram: Data, fromServer: Bool, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        for packet in connection.receive(datagram, fromServer: fromServer) where packet.isOpened {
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
                switch frame {
                case .resetStream(let id, let error, _), .stopSending(let id, let error):
                    // With H3_NO_ERROR, a server only declines the rest of an
                    // upload that it has answered.
                    guard error != 0x100 else { continue }
                    let push = pushes[id].map(Self.pushed)
                    out += exchanges.reset(push ?? id, at: now)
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
                out += exchanges.reset(Self.pushed(id), at: now)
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
        let view = DNSMessageView(dns: message)
        return dns.observe(
            DNSSample(
                flowKey: FlowKey(transport: .udp, between: client, and: server),
                sourceEndpoint: fromServer ? server : client,
                message: DNSMessageView(
                    transactionID: UInt16(truncatingIfNeeded: part.streamID >> 2),
                    isResponse: view.isResponse, questionSummary: view.questionSummary,
                    queryName: view.queryName, responseSummary: view.responseSummary,
                    isError: view.isError, answers: view.answers),
                bytes: size),
            at: now)
    }

    /// Reports what stays without an answer.
    mutating func finish(at now: Duration) -> [Transaction] {
        exchanges.finish(at: now) + dns.flush(at: now)
    }
}
