import Foundation
import SwiftPacketCore

/// What an administrator knows: the keys that services have in their key
/// tables, and the password hashes of users.
struct ServiceKeys: Sendable {
    var kerberos: [KerberosKey] = []
    var ntlm: [Data] = []
}

/// A login with Kerberos or NTLM, and what it protects afterwards. Without the
/// right key everything but a sealed message can still be read.
struct ServiceLogin: Sendable {
    private let keys: ServiceKeys
    private var challenge: Data?
    private var kerberos: KerberosSecurityContext?
    private var ntlm: NTLMSecurityContext?
    /// The cipher of the client's proof, which everybody can see. The service
    /// seldom picks another one.
    private var offered: Int32?
    /// The user, if the messages of the login tell.
    private(set) var user: String?

    init(_ keys: ServiceKeys) { self.keys = keys }

    /// Whether a sealed message can be opened.
    var opens: Bool { kerberos != nil || ntlm != nil }

    /// The cipher that protects messages, by its name in RFC 3961 and later.
    var cipher: String? {
        if ntlm != nil || challenge != nil { return "ntlm" }
        return (kerberos?.encryptionType ?? offered).flatMap(KerberosKey.name(of:))
    }

    /// What a login with a negotiation uses in the end.
    static func mechanism(_ token: Data) -> String? {
        let inner = SPNEGOToken.parse(token)?.token ?? token
        if NTLMMessage.parse(inner) != nil { return "NTLM" }
        return KerberosMessage.parse(token: inner) != nil ? "Kerberos" : nil
    }

    /// Reads one message of the login, which may be wrapped for a negotiation.
    mutating func read(_ token: Data) {
        guard !token.isEmpty else { return }
        let inner = SPNEGOToken.parse(token)?.token ?? token
        if let message = NTLMMessage.parse(inner) {
            switch message {
            case .challenge: challenge = Data(inner)
            case .authenticate(let domain, let name, _, _, _, _):
                if let name, !name.isEmpty { user = domain.map { "\($0)\\\(name)" } ?? name }
                guard let challenge, !keys.ntlm.isEmpty else { return }
                ntlm = NTLMSecurityContext(challenge: challenge, authenticate: inner, passwordHashes: keys.ntlm)
            default: break
            }
            return
        }
        switch KerberosMessage.parse(token: inner)?.contents {
        case .application(let request)?:
            offered = request.authenticator.encryptionType
            guard !keys.kerberos.isEmpty else { return }
            kerberos = KerberosSecurityContext(request: request, serviceKeys: keys.kerberos)
            user = kerberos?.client ?? user
        case .applicationReply(let reply)?: kerberos?.receive(reply)
        default: break
        }
    }

    /// The message in a token that the login protects, or `nil` if it is sealed
    /// and no key fits.
    mutating func open(_ token: Data, fromServer: Bool) -> (message: Data, isSealed: Bool)? {
        if let token = GSSWrapToken(token) {
            if !token.isSealed { return token.signedMessage.map { ($0, false) } }
            return kerberos?.unwrap(token).map { ($0, true) }
        }
        if token.starts(with: [1, 0, 0, 0]) {
            let content = Data(token.dropFirst(16))
            if let message = ntlm?.unwrap(token, fromServer: fromServer) { return (message, message != content) }
            // NTLM does not tell whether it sealed a message.
            guard content.first == 0x30, let first = BERGuard.first(in: content),
                first.content.endIndex <= content.endIndex
            else { return nil }
            return (content, false)
        }
        // The RC4 format of RFC 4757 tells its cipher after the mechanism.
        guard let place = token.prefix(64).firstRange(of: [2, 1, 0x11, 0] as [UInt8]) else { return nil }
        let start = token[place.upperBound...].prefix(2)
        if start.elementsEqual([0xFF, 0xFF]) {
            return token[place.lowerBound...].count > 33 ? (Data(token[place.lowerBound...].dropFirst(32).dropLast()), false) : nil
        }
        return kerberos?.unwrap(token).map { ($0, true) }
    }

    /// Whether the first bytes of a token belong to a format that is known.
    static func isKnown(_ start: [UInt8]) -> Bool {
        start.starts(with: [5, 4]) || start == [1, 0, 0, 0] || start.first == 0x60
    }

    /// Whether the first bytes alone tell that a message is sealed.
    static func isSealed(_ start: [UInt8]) -> Bool { start.starts(with: [5, 4]) && start[2] & 2 != 0 }
}
