import Foundation
import SwiftPacketCore

/// Opens the records of one direction of an SSL 3.0 to TLS 1.3 connection with the
/// secrets of an ``SSLKeyLog``.
struct TLSRecordOpener: Sendable {
    enum Part: Sendable {
        case data(Data)
        /// Data that a client sent before the server's answer. The server may
        /// refuse it.
        case early(Data)
        case handshake(Data)
        case alert(level: UInt8, code: UInt8)
    }

    /// The keys of one part of a TLS 1.3 connection, in the order of use.
    private struct Stage: Sendable {
        enum Kind { case early, handshake, application }
        let kind: Kind
        var secret: Data
        var keys: TLS13TrafficKeys
    }

    private enum Mode: Sendable {
        case modern(stages: [Stage], suite: UInt16)
        /// The keys in use, if encryption is on, and those of the next
        /// ChangeCipherSpec.
        case classic(current: TLSRecordDecryptor?, next: TLSRecordDecryptor?)
    }

    private var mode: Mode
    private let isClient: Bool
    /// The stage in use, and the number of the next record.
    private var stage = 0
    private var sequence: UInt64 = 0
    private var buffer = ByteQueue()
    private let maxBufferBytes = 4 * 1024 * 1024
    private(set) var failed = false

    /// SSL 3.0 to TLS 1.2. The keys start with the first ChangeCipherSpec.
    init(keys: TLSRecordDecryptor, isClient: Bool) {
        mode = .classic(current: nil, next: keys)
        self.isClient = isClient
    }

    /// TLS 1.3, or `nil` if the key log does not have this connection.
    init?(keyLog: SSLKeyLog, clientRandom: Data, suite: UInt16, isClient: Bool) {
        let labels: [(Stage.Kind, SSLKeyLogLabel)] =
            isClient
            ? [
                (.early, .clientEarlyTrafficSecret), (.handshake, .clientHandshakeTrafficSecret),
                (.application, .clientTrafficSecret0),
            ]
            : [(.handshake, .serverHandshakeTrafficSecret), (.application, .serverTrafficSecret0)]
        let stages = labels.compactMap { kind, label -> Stage? in
            guard let secret = keyLog.secret(forClientRandom: clientRandom, label: label),
                let keys = TLS13TrafficKeys(trafficSecret: secret, cipherSuite: suite)
            else { return nil }
            return Stage(kind: kind, secret: secret, keys: keys)
        }
        guard !stages.isEmpty else { return nil }
        mode = .modern(stages: stages, suite: suite)
        self.isClient = isClient
    }

    /// Whether the encrypted part of the handshake can be read.
    var opensHandshake: Bool {
        if failed { return false }
        switch mode {
        case .modern(let stages, _): return stages.contains { $0.kind == .handshake }
        case .classic: return true
        }
    }

    /// The keys that follow the next ChangeCipherSpec, for a renegotiation.
    mutating func rekey(_ keys: TLSRecordDecryptor) {
        if case .classic(let current, _) = mode { mode = .classic(current: current, next: keys) }
    }

    mutating func consume(_ data: Data) -> [Part] {
        guard !failed else { return [] }
        buffer.append(data)
        guard buffer.count <= maxBufferBytes else {
            fail()
            return []
        }
        var parts: [Part] = []
        while !failed, buffer.count >= 5 {
            let unread = buffer.unread
            let b = unread.startIndex
            let type = unread[b]
            let version = UInt16(unread[b + 1]) << 8 | UInt16(unread[b + 2])
            let length = Int(unread[b + 3]) << 8 | Int(unread[b + 4])
            guard (20...23).contains(type), version >> 8 == 3, length <= 18_432 else {
                fail()
                return parts
            }
            guard unread.count >= 5 + length else { break }
            let fragment = Data(unread[(b + 5)..<(b + 5 + length)])
            buffer.removeFirst(5 + length)
            switch mode {
            case .modern(var stages, let suite):
                // The ClientHello and ServerHello, and the ChangeCipherSpec for
                // middleboxes, are not encrypted and not counted.
                guard type == 23 else { continue }
                openModern(fragment, version, &stages, suite, into: &parts)
            case .classic(let current, let next):
                guard var current else {
                    if type == 20, let next { mode = .classic(current: next, next: nil) }
                    continue
                }
                // Old ciphers change with every record.
                mode = .classic(current: nil, next: next)
                guard let plain = current.decrypt(contentType: type, version: version, fragment: fragment) else {
                    fail()
                    return parts
                }
                mode = .classic(current: current, next: next)
                if type == 20 {
                    // A renegotiation without known secrets.
                    guard let next else {
                        fail()
                        return parts
                    }
                    mode = .classic(current: next, next: nil)
                } else {
                    Self.add(type, plain, .application, to: &parts)
                }
            }
        }
        return parts
    }

    private mutating func openModern(
        _ fragment: Data, _ version: UInt16, _ stages: inout [Stage], _ suite: UInt16,
        into parts: inout [Part]
    ) {
        // A record that no stage opens belongs to a part whose secret the key
        // log lacks. After the handshake it means that records are missing, and
        // then the number of the next one is unknown.
        for index in stage..<stages.count {
            let number = index == stage ? sequence : 0
            guard
                let record = stages[index].keys.decryptRecord(
                    contentType: 23, legacyVersion: version, ciphertext: fragment,
                    sequenceNumber: number)
            else { continue }
            (stage, sequence) = (index, number + 1)
            if record.contentType == 22, stages[index].kind == .application,
                Self.endsWithKeyUpdate(record.plaintext)
            {
                // The sender's next record uses new keys, counted from zero
                // (RFC 8446 §7.2).
                let secret = stages[index].secret
                let next = TLS13TrafficKeys.hkdfExpandLabel(
                    prk: secret, label: "traffic upd", length: secret.count,
                    useSHA384: secret.count == 48)
                guard let keys = TLS13TrafficKeys(trafficSecret: next, cipherSuite: suite) else {
                    fail()
                    return
                }
                stages[index].secret = next
                stages[index].keys = keys
                mode = .modern(stages: stages, suite: suite)
                sequence = 0
            }
            Self.add(record.contentType, record.plaintext, stages[index].kind, to: &parts)
            return
        }
        if stages[stage].kind == .application, sequence > 0 { fail() }
    }

    private static func add(
        _ type: UInt8, _ plain: Data, _ kind: Stage.Kind, to parts: inout [Part]
    ) {
        guard !plain.isEmpty else { return }
        switch type {
        case 21:
            if plain.count == 2 {
                parts.append(.alert(level: plain[plain.startIndex], code: plain[plain.startIndex + 1]))
            }
        case 22: parts.append(.handshake(plain))
        case 23: parts.append(kind == .early ? .early(plain) : .data(plain))
        default: break
        }
    }

    /// Whether the last message in a decrypted handshake record is a KeyUpdate.
    private static func endsWithKeyUpdate(_ plaintext: Data) -> Bool {
        var rest = plaintext
        while rest.count >= 4 {
            let start = rest.startIndex
            let length =
                Int(rest[start + 1]) << 16 | Int(rest[start + 2]) << 8 | Int(rest[start + 3])
            if rest.count == 4 + length { return rest[start] == 24 && length == 1 }
            rest = rest.dropFirst(4 + length)
        }
        return false
    }

    /// Stops opening this direction: record numbers cannot be recovered once
    /// bytes are missing.
    mutating func fail() {
        failed = true
        buffer.removeAll()
    }
}
