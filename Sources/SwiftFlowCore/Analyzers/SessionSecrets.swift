import Foundation
import SwiftPacketCore

/// The secrets of a capture, for reading what is inside its encrypted
/// connections.
public struct SessionSecrets: Sendable {
    public var tls: SSLKeyLog?
    public var ssh: SSHKeyLog?
    /// The keys of SMB sessions by the number of the session.
    public var smb: [UInt64: Data]
    /// The secret that the devices and the servers of TACACS+ share.
    public var tacacs: String?

    public init(
        tls: SSLKeyLog? = nil, ssh: SSHKeyLog? = nil, smb: [UInt64: Data] = [:], tacacs: String? = nil
    ) {
        (self.tls, self.ssh, self.smb, self.tacacs) = (tls, ssh, smb, tacacs)
    }

    /// Reads one file with the secrets of every protocol, a line for each:
    ///
    /// - the lines of `SSLKEYLOGFILE`, for TLS, DTLS and QUIC;
    /// - `<cookie> SHARED_SECRET <secret>`, as Wireshark reads for SSH;
    /// - `SMB_SESSION <session ID> <session key>`, the ID with its first byte
    ///   on the wire first, as Wireshark shows it;
    /// - `TACACS_SECRET <text>`.
    ///
    /// Everything but the last is hexadecimal. Other lines are ignored.
    public static func parse(_ text: String) -> SessionSecrets {
        var secrets = SessionSecrets(tls: .parse(text), ssh: .parse(text))
        if secrets.tls?.entries.isEmpty == true { secrets.tls = nil }
        var hasSSH = false
        for line in text.split(whereSeparator: \.isNewline) {
            let parts = line.split(separator: " ", maxSplits: 2)
            if parts.count == 3, parts[1] == "SHARED_SECRET" { hasSSH = true }
            switch parts.first {
            case "TACACS_SECRET" where parts.count > 1:
                secrets.tacacs = String(line.dropFirst("TACACS_SECRET ".count))
            case "SMB_SESSION" where parts.count == 3:
                guard let id = bytes(parts[1]), id.count == 8, let key = bytes(parts[2]), key.count >= 16 else { continue }
                secrets.smb[id.reversed().reduce(0) { $0 << 8 | UInt64($1) }] = key
            default: break
            }
        }
        if !hasSSH { secrets.ssh = nil }
        return secrets
    }

    private static func bytes(_ digits: Substring) -> Data? {
        let values = digits.compactMap(\.hexDigitValue)
        guard values.count == digits.count, values.count % 2 == 0 else { return nil }
        return Data(stride(from: 0, to: values.count, by: 2).map { UInt8(values[$0] << 4 | values[$0 + 1]) })
    }
}

extension AnalyzerRegistry {
    /// Registers every protocol that the secrets can open: TLS, those that can
    /// switch to TLS, SMB, SSH and, with its secret, TACACS+. QUIC has its own
    /// place for a key log, in ``QUICConnectionTracker/Configuration``.
    ///
    /// Do not register the same protocols again afterwards: the last
    /// registration counts.
    public mutating func register(secrets: SessionSecrets) {
        registerTLS(keyLog: secrets.tls)
        registerUpgrades(keyLog: secrets.tls)
        let (smb, computesMD5) = (secrets.smb, computesMD5)
        add(SMB2ConnectionAnalyzer.self) { .init(connection: $0, sessionKeys: smb, computesMD5: computesMD5) }
        let ssh = secrets.ssh
        add(SSHConnectionAnalyzer.self) { .init(connection: $0, keyLog: ssh, computesMD5: computesMD5) }
        if let tacacs = secrets.tacacs { registerTACACS(secret: Data(tacacs.utf8)) }
    }
}
