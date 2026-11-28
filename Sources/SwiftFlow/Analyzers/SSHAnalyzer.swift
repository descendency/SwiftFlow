import Foundation
import SwiftPacket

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
        if bannerDone, !kexDone { parseKexInit(isClient: isClient) }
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

    /// The banner is the first CRLF- (or LF-) terminated line beginning
    /// with `SSH-`. SSH allows pre-banner lines, so scan for the marker at
    /// line start (RFC 4253 §4.2).
    private mutating func parseBanner() {
        guard let start = firstIndexOfSSH() else {
            if buffer.count > 512 { release() }  // not SSH after all
            return
        }
        guard let identification = SSHIdentification.parse(Data(buffer[start...]))
        else { return }  // no line terminator yet — need more
        version = identification.raw
        // Consume through the banner's LF.
        if let lineEnd = indexOfLF(from: start) {
            buffer.removeFirst(lineEnd + 1)
        }
        bannerDone = true
    }

    /// Frames the first SSH binary packet (uint32 packet_length, byte
    /// padding_length, payload, padding) and hands its payload to
    /// SwiftPacket's KEXINIT parser.
    private mutating func parseKexInit(isClient: Bool) {
        guard buffer.count >= 5 else { return }  // need the packet header
        let packetLength = Int(buffer[0]) << 24 | Int(buffer[1]) << 16
            | Int(buffer[2]) << 8 | Int(buffer[3])
        let paddingLength = Int(buffer[4])
        guard packetLength >= paddingLength + 1, packetLength <= maxBuffer else {
            kexDone = true  // implausible framing: give up on this direction
            return
        }
        let payloadLength = packetLength - paddingLength - 1
        guard buffer.count >= 5 + payloadLength else { return }  // need more

        let payload = Data(buffer[5..<(5 + payloadLength)])
        if let kexInit = SSHKEXInit.parsePayload(payload) {
            hassh = isClient ? kexInit.hassh : kexInit.hasshServer
        }
        kexDone = true
    }

    /// Finds `"SSH-"` at the start of `buffer` or immediately after `\n`.
    private func firstIndexOfSSH() -> Int? {
        let marker: [UInt8] = Array("SSH-".utf8)
        guard buffer.count >= marker.count else { return nil }
        var i = 0
        while i <= buffer.count - marker.count {
            if (i == 0 || buffer[i - 1] == 10),
                buffer[i..<(i + marker.count)].elementsEqual(marker)
            {
                return i
            }
            i += 1
        }
        return nil
    }

    private func indexOfLF(from start: Int) -> Int? {
        var i = start
        while i < buffer.count {
            if buffer[i] == 10 { return i }
            i += 1
        }
        return nil
    }
}

/// Per-connection SSH analyzer. Reports the handshake as a transaction: the
/// client's version banner as the "query", the server's as the "response",
/// with HASSH / HASSHServer fingerprints. No decryption.
public struct SSHConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [22]

    public static func matchesContent(_ data: Data) -> Bool {
        data.starts(with: Array("SSH-".utf8))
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
        let start = firstSeen ?? now
        return Transaction(
            type: "ssh",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: start,
            latency: now - start,
            status: .ok,
            query: clientParser.version,
            response: serverParser.version,
            bytesOut: clientBytes,
            bytesIn: serverBytes,
            buffers: buffers
        )
    }
}
