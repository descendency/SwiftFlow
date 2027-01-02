import Foundation
import SwiftPacketCore

/// Reads the facts of a cleartext TLS handshake that the record does not
/// have as fields: extensions, the key exchange and how the session resumed.
struct TLSHandshakeOutline: Sendable {
    private(set) var details = ProtocolDetails()
    /// The messages in order, by their letters in ``TransactionField/tlsHistory``.
    private(set) var history = ""
    private(set) var stapled = StapledAnswers()
    private var sides = [Side(), Side()]
    private var clientHello: TLSHandshakeHello?
    private var hasServerHello = false
    private var isResumed = false

    private struct Side: Sendable {
        /// Records, until encryption starts.
        var bytes = ByteQueue()
        /// Handshake messages.
        var messages = ByteQueue()
        var toSkip = 0
        var isDone = false
    }
    private static let maxBytes = 1 << 17

    mutating func consume(_ data: Data, fromServer: Bool) {
        let side = fromServer ? 1 : 0
        guard !sides[side].isDone else { return }
        sides[side].bytes.append(data)
        while !sides[side].isDone, let record = TLSRecord.parse(sides[side].bytes.unread) {
            sides[side].bytes.removeFirst(record.wireLength)
            switch record.contentType {
            case 22: read(record.fragment, side)
            case 21 where record.fragment.count == 2:
                add("L", side)
                note(level: record.fragment.first!, code: record.fragment.last!)
            // After a HelloRetryRequest, one of these may mean nothing.
            case 20:
                add("I", side)
                if hasServerHello, !hasModernVersion { sides[side].isDone = true }
            case 23: sides[side].isDone = true
            default: break
            }
        }
        if sides[side].bytes.count > Self.maxBytes { sides[side].isDone = true }
        if sides[side].isDone { release(side) }
    }

    /// Whether nothing more of the handshake will be read.
    var isDone: Bool { sides[0].isDone && sides[1].isDone }

    private mutating func add(_ letter: Character, _ side: Int) {
        guard history.utf8.count < 64 else { return }
        history += side == 0 ? String(letter) : letter.lowercased()
    }
    /// By the number of the message.
    private static let letters: [UInt8: Character] = [
        0: "H", 1: "C", 2: "S", 3: "V", 4: "T", 11: "X", 12: "K", 13: "R", 14: "N", 15: "Y", 16: "G", 20: "F",
        21: "W", 22: "U", 23: "A",
    ]

    private var hasModernVersion: Bool { version >= 0x0304 }
    private var version: UInt16 = 0

    private mutating func release(_ side: Int) {
        sides[side].bytes.removeAll()
        sides[side].messages.removeAll()
    }

    mutating func stop() {
        for side in 0...1 {
            sides[side].isDone = true
            release(side)
        }
    }

    private mutating func read(_ fragment: Data, _ side: Int) {
        let skipped = min(sides[side].toSkip, fragment.count)
        sides[side].toSkip -= skipped
        if skipped < fragment.count { sides[side].messages.append(fragment.dropFirst(skipped)) }
        while sides[side].messages.count >= 4 {
            let bytes = sides[side].messages.unread
            let head = [UInt8](bytes.prefix(4))
            let size = 4 + (Int(head[1]) << 16 | Int(head[2]) << 8 | Int(head[3]))
            // Certificates are large, and read elsewhere.
            let needed = head[0] == 11 ? min(size, 8) : size
            guard bytes.count >= needed else { return }
            note(head[0], Data(bytes.prefix(needed)), side)
            let present = min(size, bytes.count)
            sides[side].messages.removeFirst(present)
            sides[side].toSkip = size - present
        }
    }

    private mutating func note(_ type: UInt8, _ message: Data, _ side: Int) {
        if type != 2, let letter = Self.letters[type] { add(letter, side) }
        switch type {
        case 0: details.add("handshake", "hello-request")
        case 1, 2:
            var reader = TLSHandshakeReader()
            for item in reader.receive(message) { note(item) }
        case 4: details.add("handshake", "new-session-ticket")
        case 11 where side == 0: details.addClientCertificate(isEmpty: message.count < 8)
        case 12: noteKeyExchange(message.dropFirst(4))
        case 22:
            details.add("certificate", "ocsp-stapling")
            var reader = TLSHandshakeReader()
            for case .certificateStatus(let status) in reader.receive(message) where side == 1 { stapled.add(status) }
        default: break
        }
    }

    private mutating func noteKeyExchange(_ body: Data) {
        // An elliptic curve with a name (RFC 8422 §5.4).
        let bytes = [UInt8](body.prefix(3))
        guard details["exchange"].contains("ecdhe"), bytes.count == 3, bytes[0] == 3 else { return }
        details.add("group", TLSGroup.name(UInt16(bytes[1]) << 8 | UInt16(bytes[2])))
    }

    private mutating func note(_ message: TLSHandshakeMessage) {
        switch message {
        case .clientHello(let hello):
            clientHello = hello
            details.add(client: hello)
        case .serverHello(let hello):
            details.add(server: hello, answers: clientHello)
            add(hello.isRetryRequest ? "J" : "S", 1)
            if hello.isRetryRequest { return }
            hasServerHello = true
            version = hello.chosenVersion
            // Only with a session ID do both sides pretend to change keys (RFC 8446 §D.4).
            if hasModernVersion, hello.sessionID.isEmpty { stop() }
        default: break
        }
    }

    private mutating func note(level: UInt8, code: UInt8) {
        guard code != 0 else { return }
        details.addAlert(level: level, code: code)
    }
}

extension TLSAlert {
    static func text(level: UInt8, code: UInt8) -> String {
        tlsAlertName(code) + (level == 1 ? " (warning)" : "")
    }
}

enum TLSGroup {
    static func name(_ group: UInt16) -> String {
        switch group {
        case 23: "secp256r1"
        case 24: "secp384r1"
        case 25: "secp521r1"
        case 29: "x25519"
        case 30: "x448"
        case 256...260: "ffdhe\([2048, 3072, 4096, 6144, 8192][Int(group) - 256])"
        case 0x11EB: "secp256r1-mlkem768"
        case 0x11EC: "x25519-mlkem768"
        case 0x11ED: "secp384r1-mlkem1024"
        default: "0x" + String(group, radix: 16)
        }
    }
}

extension ProtocolDetails {
    mutating func add(client hello: TLSHandshakeHello) {
        add("extension", hello.extensions.lazy.map { $0.name ?? String($0.type) })
        if hello[42] != nil { add("handshake", "early-data") }
    }

    /// What the server chose from the offer of the client.
    mutating func add(server hello: TLSHandshakeHello, answers offer: TLSHandshakeHello?) {
        if hello.isRetryRequest {
            if hello[44] != nil { add("extension", "cookie") }
            return add("handshake", "hello-retry")
        }
        add("serverExtension", hello.extensions.lazy.map { $0.name ?? String($0.type) })
        if hello[18] != nil { add("certificate", "transparency") }
        if hello.chosenVersion >= 0x0304 {
            let isResumed = hello[41] != nil
            if case .keyShares(let shares)? = hello[51]?.content, let share = shares.first {
                add("group", TLSGroup.name(share.group))
                add("exchange", isResumed ? "psk-ecdhe" : "ecdhe")
            } else {
                add("exchange", "psk")
            }
            add("handshake", isResumed ? "resume.psk" : "full")
            return
        }
        if !hello.sessionID.isEmpty, hello.sessionID == offer?.sessionID {
            if case .sessionTicket(let ticket)? = offer?[35]?.content, !ticket.isEmpty {
                add("handshake", "resume.ticket")
            } else {
                add("handshake", "resume.session-id")
            }
            return
        }
        add("handshake", "full")
        switch hello.cipherSuites.first.map(TLSCipherSuite.keyExchange) {
        case .ecdhe: add("exchange", "ecdhe")
        case .dhe: add("exchange", "dhe")
        case .rsa: add("exchange", "rsa")
        case .psk: add("exchange", "psk")
        default: break
        }
    }

    mutating func addAlert(level: UInt8, code: UInt8) {
        add("alert", TLSAlert.text(level: level, code: code))
    }

    mutating func addClientCertificate(isEmpty: Bool) { add("certificate", isEmpty ? "client-empty" : "client") }

    /// What only the encrypted part of a TLS 1.3 handshake tells.
    mutating func add(hidden message: TLSHandshakeMessage, fromClient: Bool) {
        switch message {
        case .encryptedExtensions(let list):
            add("serverExtension", list.lazy.map { $0.name ?? String($0.type) })
            if self["handshake"].contains("early-data") {
                add("earlyData", list.contains { $0.type == 42 } ? "accepted" : "rejected")
            }
        case .certificate(_, let entries):
            if fromClient { addClientCertificate(isEmpty: entries.isEmpty) } else { add(entries) }
        case .compressedCertificate(_, _, let entries):
            add("certificate", "compressed")
            add(entries)
        default: break
        }
    }
    private mutating func add(_ entries: [TLSCertificateEntry]) {
        for item in entries.first?.extensions ?? [] {
            if case .status = item.content { add("certificate", "ocsp-stapling") }
            if case .certificateTimestamps = item.content { add("certificate", "transparency") }
        }
    }
}
