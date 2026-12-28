import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Offline TLS 1.3 decryption with a key log, against records sealed here
/// with the same traffic secrets.
@Suite("TLS decryption")
struct TLSDecryptionTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443))

    /// Seals application data for one direction, counting records.
    private struct Sealer {
        var secret: Data
        var keys: TLS13TrafficKeys
        var sequence: UInt64 = 0

        init(secret: Data) {
            self.secret = secret
            keys = TLS13TrafficKeys(trafficSecret: secret, cipherSuite: 0x1301)!
        }

        /// A KeyUpdate record, after which this side uses new keys.
        mutating func updateKeys() throws -> Data {
            let record = try seal(Data([24, 0, 0, 1, 0]), contentType: 22)
            self = Sealer(
                secret: TLS13TrafficKeys.hkdfExpandLabel(
                    prk: secret, label: "traffic upd", length: 32))
            return record
        }

        mutating func seal(_ text: String) throws -> Data {
            try seal(Data(text.utf8), contentType: 23)
        }

        private mutating func seal(_ content: Data, contentType: UInt8) throws -> Data {
            let plaintext = content + [contentType]
            let length = plaintext.count + 16
            let header = Data([23, 3, 3, UInt8(length >> 8), UInt8(length & 0xFF)])
            var nonce = [UInt8](keys.iv)
            for index in 0..<8 {
                nonce[11 - index] ^= UInt8(truncatingIfNeeded: sequence >> (8 * UInt64(index)))
            }
            sequence += 1
            let box = try AES.GCM.seal(
                plaintext, using: SymmetricKey(data: keys.key), nonce: AES.GCM.Nonce(data: nonce),
                authenticating: header)
            return header + box.ciphertext + box.tag
        }
    }

    private let clientSecret = Data(repeating: 0xC1, count: 32)
    private let serverSecret = Data(repeating: 0x5E, count: 32)
    private var keyLog: SSLKeyLog {
        let random = Data(repeating: 0, count: 32)  // the fixture's ClientHello random
        return SSLKeyLog(entries: [
            SSLKeyLogEntry(label: .clientTrafficSecret0, clientRandom: random, secret: clientSecret),
            SSLKeyLogEntry(label: .serverTrafficSecret0, clientRandom: random, secret: serverSecret),
        ])
    }
    private let clientHello = Data(TLSFixture.clientHello(serverName: "secret.example"))
    private let serverHello = Data(TLSFixture.serverHello())

    private func request(_ path: String) -> String { "GET \(path) HTTP/1.1\r\nHost: a\r\n\r\n" }
    private let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi"

    @Test("HTTP inside TLS is recovered however the records are split", arguments: [1, 7, 100, 10_000])
    func decryptsAcrossSplits(size: Int) throws {
        var client = Sealer(secret: clientSecret), server = Sealer(secret: serverSecret)
        var analyzer = TLSConnectionAnalyzer(connection: id, keyLog: keyLog)
        var out: [Transaction] = []
        func send(_ direction: StreamDirection, _ data: Data) {
            var rest = data[...]
            while !rest.isEmpty {
                out += analyzer.handle(.data(direction, rest.prefix(size)), at: .zero)
                rest = rest.dropFirst(size)
            }
        }
        send(.clientToServer, clientHello)
        send(.serverToClient, serverHello)
        for path in ["/a", "/b"] {
            send(.clientToServer, try client.seal(request(path)))
            send(.serverToClient, try server.seal(response))
        }
        #expect(out.map(\.type) == ["tls", "http", "http"])
        #expect(out.map(\.query) == ["secret.example", "GET /a", "GET /b"])
    }

    @Test("Decryption continues after a KeyUpdate")
    func keyUpdate() throws {
        var client = Sealer(secret: clientSecret), server = Sealer(secret: serverSecret)
        var analyzer = TLSConnectionAnalyzer(connection: id, keyLog: keyLog)
        var out = analyzer.handle(.data(.clientToServer, clientHello), at: .zero)
        out += analyzer.handle(.data(.serverToClient, serverHello), at: .zero)
        for path in ["/a", "/b", "/c"] {
            out += analyzer.handle(.data(.clientToServer, try client.seal(request(path))), at: .zero)
            out += analyzer.handle(.data(.serverToClient, try server.seal(response)), at: .zero)
            out += analyzer.handle(.data(.clientToServer, try client.updateKeys()), at: .zero)
            if path == "/b" {
                out += analyzer.handle(.data(.serverToClient, try server.updateKeys()), at: .zero)
            }
        }
        #expect(out.map(\.query) == ["secret.example", "GET /a", "GET /b", "GET /c"])
        #expect(out.map(\.status) == [.ok, .ok, .ok, .ok])
    }

    @Test("Early records wait for the keys; a gap among them stops only that direction")
    func pendingRecords() throws {
        for loseBytes in [false, true] {
            var client = Sealer(secret: clientSecret), server = Sealer(secret: serverSecret)
            var analyzer = TLSConnectionAnalyzer(connection: id, keyLog: keyLog)
            var out = analyzer.handle(.data(.clientToServer, clientHello), at: .zero)
            // Client records seen before the ServerHello that yields the keys.
            out += analyzer.handle(
                .data(.clientToServer, try client.seal(request("/early"))), at: .zero)
            if loseBytes { out += analyzer.handle(.gap(.clientToServer, 50), at: .zero) }
            out += analyzer.handle(
                .data(.clientToServer, try client.seal(request("/next"))), at: .zero)
            out += analyzer.handle(
                .data(.serverToClient, serverHello + (try server.seal(response + response))),
                at: .zero)
            out += analyzer.handle(.closed(.finished), at: .zero)
            #expect(
                out.filter { $0.type == "http" }.map(\.query)
                    == (loseBytes ? [] : ["GET /early", "GET /next"]))
            #expect(out.first?.type == "tls")
        }
    }

    @Test("A ClientHello sent before the STARTTLS reply still reaches the TLS analyzer")
    func eagerClientHello() {
        func play<A: ProtocolAnalyzer>(
            _ type: A.Type, greeting: String, command: String, reply: String
        ) -> [String] {
            var analyzer = A(connection: id)
            var out = analyzer.handle(.data(.serverToClient, Data(greeting.utf8)), at: .zero)
            out += analyzer.handle(
                .data(.clientToServer, Data(command.utf8) + clientHello.prefix(20)), at: .zero)
            out += analyzer.handle(.data(.clientToServer, clientHello.dropFirst(20)), at: .zero)
            out += analyzer.handle(
                .data(.serverToClient, Data(reply.utf8) + serverHello), at: .zero)
            return out.map(\.type)
        }
        #expect(
            play(
                SMTPConnectionAnalyzer.self, greeting: "220 a\r\n", command: "STARTTLS\r\n",
                reply: "220 go\r\n") == ["smtp", "tls"])
        #expect(
            play(
                IMAPConnectionAnalyzer.self, greeting: "* OK a\r\n", command: "A STARTTLS\r\n",
                reply: "A OK go\r\n") == ["imap", "tls"])
        #expect(
            play(
                POP3ConnectionAnalyzer.self, greeting: "+OK a\r\n", command: "STLS\r\n",
                reply: "+OK go\r\n") == ["pop3", "tls"])
        #expect(
            play(
                FTPConnectionAnalyzer.self, greeting: "220 a\r\n", command: "AUTH TLS\r\n",
                reply: "234 go\r\n") == ["ftp", "tls"])
    }
}
