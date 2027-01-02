import Foundation
import SwiftPacketCore

/// Per-connection SSH analyzer. Reports the handshake as a transaction: the
/// client's version banner as the "query", the server's as the "response",
/// with HASSH / HASSHServer fingerprints and the server's host key.
///
/// With the secrets of a key log it also reports each login (`ssh-auth`), each
/// channel (`ssh-channel`), each forwarding of a port (`ssh-forward`), and each
/// file operation (`sftp`). Passwords never go into a record.
public struct SSHConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [22]

    public static func matchesContent(_ data: Data) -> Bool {
        data.hasPrefix("SSH-")
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    private let id: TCPConnectionID
    private var connection: SSHConnection
    /// What goes on inside the encryption, if there is a key log.
    private var session: SSHSessionReader?
    /// The algorithms that each side named first, the client's in front.
    private var offers: [SSHKEXInit?] = [nil, nil]
    /// Whether each side named its algorithms, or will not any more.
    private var isReady = [false, false]
    /// The server's host key came, or cannot come any more.
    private var hasKey = false
    private var emitted = false
    /// A part of one side is missing, so its packets have no known start.
    private var isLost = [false, false]
    /// When both sides had named their algorithms.
    private var negotiatedAt: Duration?
    private var firstSeen: Duration?
    private var byteCounts = [0, 0]
    /// The start of a server that sends no version.
    private var greeting = Data()
    private var notes = ProtocolDetails()

    public init(connection: TCPConnectionID) { self.init(connection: connection, keyLog: nil) }

    public init(connection: TCPConnectionID, keyLog: SSHKeyLog?, fileOptions: FileOptions = FileOptions()) {
        id = connection
        self.connection = SSHConnection(keyLog: keyLog ?? SSHKeyLog())
        session = keyLog.map { _ in SSHSessionReader(id: connection, fileOptions: fileOptions) }
    }

    public var connectionDetails: ProtocolDetails {
        var details = session.map { notes.adding($0.notes) } ?? notes
        if connection.keyExchangeCount > 1 { details.add("ssh.keyExchanges", String(connection.keyExchangeCount)) }
        guard !emitted else { return details }
        // A connection without a record still tells who spoke.
        details.add("ssh.clientVersion", connection.clientIdentification?.raw)
        details.add("ssh.serverVersion", connection.serverIdentification?.raw)
        if connection.serverIdentification == nil {
            details.add("ssh.greeting", lines(of: greeting))
        }
        return details
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let direction, let data):
            if firstSeen == nil { firstSeen = now }
            let side = direction == .clientToServer ? 0 : 1
            guard !isLost[side] else { return [] }
            if !isReady[side] { byteCounts[side] += data.count }
            if side == 1, connection.serverIdentification == nil, greeting.count < 256 {
                greeting.append(data.prefix(256 - greeting.count))
            }
            var out: [Transaction] = []
            for packet in connection.receive(data, fromServer: side == 1) {
                follow(packet, side)
                // The record of the handshake comes first.
                if !emitted { out += complete(at: now) }
                if let message = packet.message {
                    out += session?.read(message, side: side, bytes: packet.payload.count, at: now) ?? []
                }
            }
            if connection.isSealed(fromServer: side == 1) {
                isReady[side] = true
                if side == 1 { hasKey = true }
            }
            return emitted ? out : out + complete(at: now)
        case .gap(let direction, _):
            let side = direction == .clientToServer ? 0 : 1
            isLost[side] = true
            session?.lose(side)
            let wasReady = isReady[side]
            isReady[side] = true
            if side == 1 { hasKey = true }
            return wasReady && negotiatedAt != nil ? complete(at: now) : []
        case .closed:
            var out: [Transaction] = []
            // Emit whatever we recovered if we at least saw both banners.
            if !emitted, connection.clientIdentification != nil, connection.serverIdentification != nil {
                emitted = true
                out.append(makeEvent(at: negotiatedAt ?? now))
            }
            return out + (session?.close(at: now) ?? [])
        }
    }

    private mutating func follow(_ packet: SSHPacket, _ side: Int) {
        switch packet.message {
        case .keyExchangeInit(let offer):
            if offers[side] == nil { offers[side] = offer }
            isReady[side] = true
            return
        case .disconnect(let reason, let text):
            notes.add("ssh.disconnect", reason.description)
            notes.add("ssh.disconnectText", text)
            if side == 1 { hasKey = true }
        case .newKeys: if side == 1 { hasKey = true }
        case .ignore, .debug, .unimplemented, .extensions: return
        default: break
        }
        if side == 1, connection.hostKey != nil { hasKey = true }
        // Nothing else comes before the algorithms.
        isReady[side] = true
    }

    private mutating func complete(at now: Duration) -> [Transaction] {
        guard !emitted, isReady[0], isReady[1] else { return [] }
        guard connection.clientIdentification != nil || connection.serverIdentification != nil else { return [] }
        let negotiated = negotiatedAt ?? now
        negotiatedAt = negotiated
        // The key comes one round trip later.
        guard hasKey || offers[1] == nil else { return [] }
        emitted = true
        return [makeEvent(at: negotiated)]
    }

    private func lines(of data: Data) -> [String] {
        String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline).map(String.init)
    }

    private func makeEvent(at now: Duration) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        func set(_ field: TransactionField, _ text: String?) { if let text { buffers[field] = Array(text.utf8) } }
        set(.sshClientVersion, connection.clientIdentification?.raw)
        set(.sshServerVersion, connection.serverIdentification?.raw)
        set(.sshHassh, offers[0]?.hassh)
        set(.sshHasshServer, offers[1]?.hasshServer)
        if let key = connection.hostKey {
            // The first one of the client that the server has too (RFC 4253 §7.1).
            // It says more than the type of the key: `rsa-sha2-256` uses a key of
            // type `ssh-rsa`.
            let agreed = offers[0]?.serverHostKeyAlgorithms.first {
                offers[1]?.serverHostKeyAlgorithms.contains($0) == true
            }
            set(.sshHostKeyAlgorithm, agreed ?? key.hostKeyAlgorithm)
            set(.sshHostKeyFingerprint, key.sha256Fingerprint)
        }
        var details = ProtocolDetails()
        if let algorithms = connection.algorithms {
            details.add("kex", algorithms.keyExchange)
            details.add("cipher", algorithms.ciphers)
            details.add("mac", algorithms.macs)
            details.add("compression", algorithms.compressions.filter { $0 != "none" })
            if connection.isStrict { details.add("kexOption", "strict") }
        }
        if let isRight = connection.isGuessRight { details.add("kexGuess", isRight ? "right" : "wrong") }
        details.add("greeting", connection.greeting)
        let start = firstSeen ?? now
        return Transaction(
            type: "ssh",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: max(.zero, now - start),
            status: .ok,
            query: connection.clientIdentification?.raw,
            response: connection.serverIdentification?.raw,
            bytesOut: byteCounts[0],
            bytesIn: byteCounts[1],
            buffers: buffers,
            details: details
        )
    }
}
