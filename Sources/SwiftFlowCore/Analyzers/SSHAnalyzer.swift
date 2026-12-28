import Foundation
import SwiftPacketCore

/// Parses one direction of an SSH connection: the cleartext identifier
/// banner (`SSH-2.0-OpenSSH_9.6`) and the KEXINIT algorithm lists, from
/// which the HASSH fingerprint is derived. Everything after key exchange is
/// encrypted and ignored.
///
/// The *stateless* pieces — banner parsing and KEXINIT payload decoding
/// (with the HASSH/HASSHServer fingerprints) — are SwiftPacket's
/// `SSHIdentification` and `SSHKEXInit`; this type owns the stateful
/// accumulation: waiting for a complete banner line and framing the SSH
/// binary packet so an incomplete packet is distinguished from a malformed
/// one.
struct SSHDirectionParser {
    private(set) var version: String?
    private(set) var hassh: String?
    private(set) var hostKeyAlgorithm: String?
    private(set) var hostKeyFingerprint: String?
    private var buffer: [UInt8] = []
    private var bannerDone = false
    private var kexDone = false

    /// Guards against unbounded buffering on non-SSH or malformed input.
    private let maxBuffer = 1 << 16

    /// Feeds bytes; `isClient` picks the c2s vs s2c algorithm lists for
    /// HASSH. Returns true once both the banner and KEXINIT are parsed.
    mutating func consume(_ data: Data, isClient: Bool) -> Bool {
        guard !(bannerDone && kexDone) else { return true }
        buffer.append(contentsOf: data)
        if buffer.count > maxBuffer {
            release()
            return false
        }

        if !bannerDone { parseBanner() }
        if bannerDone, !kexDone { parseBinaryPackets(isClient: isClient) }
        if bannerDone && kexDone {
            buffer.removeAll(keepingCapacity: false)
        }
        return bannerDone && kexDone
    }

    mutating func release() {
        buffer.removeAll(keepingCapacity: false)
        bannerDone = true
        kexDone = true
    }

    /// Parses the RFC 4253 §4.2 identification string (skipping any printable
    /// pre-banner lines) using SwiftPacket 0.4's `SSHIdentification.parse`.
    private mutating func parseBanner() {
        guard let identification = SSHIdentification.parse(Data(buffer)) else {
            if buffer.count > 4096 { release() }
            return
        }
        version = identification.raw
        if identification.bytesConsumed <= buffer.count {
            buffer.removeFirst(identification.bytesConsumed)
        }
        bannerDone = true
    }

    /// Frames SSH binary packets via SwiftPacket 0.4's `SSHBinaryPacket.parse`,
    /// skipping RFC 4253 ignorable messages (`IGNORE`, `DEBUG`, `UNIMPLEMENTED`,
    /// `EXT_INFO`) that may precede `SSH_MSG_KEXINIT`, and opportunistically
    /// capturing a coalesced `SSH_MSG_KEXDH_REPLY` server host key.
    private mutating func parseBinaryPackets(isClient: Bool) {
        while !buffer.isEmpty {
            switch SSHBinaryPacket.parse(Data(buffer), maximumPacketLength: maxBuffer) {
            case .incomplete:
                return
            case .malformed:
                kexDone = true
                return
            case let .packet(messageCode, payload, bytesConsumed):
                buffer.removeFirst(bytesConsumed)
                if SSHMessageCode.isIgnorable(messageCode) {
                    continue
                }
                if messageCode == SSHMessageCode.kexInit {
                    if let kexInit = SSHKEXInit.parsePayload(payload) {
                        hassh = isClient ? kexInit.hassh : kexInit.hasshServer
                    }
                    // Opportunistically check if a server KEXDH_REPLY is already
                    // coalesced right after KEXINIT in the same buffer.
                    if !isClient {
                        parseOpportunisticHostKey()
                    }
                    kexDone = true
                    return
                }
                if !isClient, messageCode == SSHMessageCode.kexDHReply,
                    let reply = SSHKEXDHReply.parsePayload(payload)
                {
                    hostKeyAlgorithm = reply.hostKeyAlgorithm
                    hostKeyFingerprint = reply.sha256Fingerprint
                    continue
                }
                // Any other non-ignorable message before KEXINIT: give up on KEXINIT.
                kexDone = true
                return
            }
        }
    }

    private mutating func parseOpportunisticHostKey() {
        while !buffer.isEmpty {
            switch SSHBinaryPacket.parse(Data(buffer), maximumPacketLength: maxBuffer) {
            case .incomplete, .malformed:
                return
            case let .packet(messageCode, payload, bytesConsumed):
                buffer.removeFirst(bytesConsumed)
                if SSHMessageCode.isIgnorable(messageCode) { continue }
                if messageCode == SSHMessageCode.kexDHReply,
                    let reply = SSHKEXDHReply.parsePayload(payload)
                {
                    hostKeyAlgorithm = reply.hostKeyAlgorithm
                    hostKeyFingerprint = reply.sha256Fingerprint
                }
                return
            }
        }
    }
}

/// Per-connection SSH analyzer. Reports the handshake as a transaction: the
/// client's version banner as the "query", the server's as the "response",
/// with HASSH / HASSHServer fingerprints (and server host-key algorithm /
/// SHA-256 fingerprint when `SSH_MSG_KEXDH_REPLY` is observed). No decryption.
public struct SSHConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [22]

    public static func matchesContent(_ data: Data) -> Bool {
        SSHIdentification.looksLikeSSH(data)
    }

    private let id: TCPConnectionID
    private var clientParser = SSHDirectionParser()
    private var serverParser = SSHDirectionParser()
    private var clientReady = false
    private var serverReady = false
    private var emitted = false
    private var firstSeen: Duration?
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
            if firstSeen == nil { firstSeen = now }
            if !clientReady {
                clientBytes += data.count
                clientReady = clientParser.consume(data, isClient: true)
            }
            return complete(at: now)
        case .data(.serverToClient, let data):
            if firstSeen == nil { firstSeen = now }
            if !serverReady {
                serverBytes += data.count
                serverReady = serverParser.consume(data, isClient: false)
            }
            return complete(at: now)
        case .gap(.clientToServer, _):
            if !clientReady {
                clientParser.release()
                clientReady = true
            }
            return []
        case .gap(.serverToClient, _):
            if !serverReady {
                serverParser.release()
                serverReady = true
            }
            return []
        case .closed:
            clientParser.release()
            serverParser.release()
            // Emit whatever we recovered if we at least saw both banners.
            if !emitted, clientParser.version != nil, serverParser.version != nil {
                emitted = true
                return [makeEvent(at: now)]
            }
            return []
        }
    }

    private mutating func complete(at now: Duration) -> [Transaction] {
        guard !emitted, clientReady, serverReady else { return [] }
        guard clientParser.version != nil || serverParser.version != nil else { return [] }
        emitted = true
        return [makeEvent(at: now)]
    }

    private func makeEvent(at now: Duration) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if let version = clientParser.version {
            buffers[.sshClientVersion] = Array(version.utf8)
        }
        if let version = serverParser.version {
            buffers[.sshServerVersion] = Array(version.utf8)
        }
        if let hassh = clientParser.hassh { buffers[.sshHassh] = Array(hassh.utf8) }
        if let hassh = serverParser.hassh { buffers[.sshHasshServer] = Array(hassh.utf8) }
        if let alg = serverParser.hostKeyAlgorithm {
            buffers[.sshHostKeyAlgorithm] = Array(alg.utf8)
        }
        if let fp = serverParser.hostKeyFingerprint {
            buffers[.sshHostKeyFingerprint] = Array(fp.utf8)
        }
        let start = firstSeen ?? now
        return Transaction(
            type: "ssh",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: max(.zero, now - start),
            status: .ok,
            query: clientParser.version,
            response: serverParser.version,
            bytesOut: clientBytes,
            bytesIn: serverBytes,
            buffers: buffers
        )
    }
}
