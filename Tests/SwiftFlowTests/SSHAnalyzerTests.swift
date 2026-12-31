import Foundation
import Testing

@testable import SwiftFlow

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@Suite("SSH analyzer")
struct SSHAnalyzerTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
        server: FlowEndpoint(address: IPAddress("1.2.3.4")!, port: 22)
    )

    /// Builds a KEXINIT SSH binary packet from the ten algorithm lists.
    private func kexInit(_ lists: [String]) -> [UInt8] {
        precondition(lists.count == 10)
        var payload: [UInt8] = [20]  // SSH_MSG_KEXINIT
        payload += [UInt8](repeating: 0, count: 16)  // cookie
        for list in lists {
            let bytes = Array(list.utf8)
            payload += [
                UInt8(bytes.count >> 24), UInt8((bytes.count >> 16) & 0xFF),
                UInt8((bytes.count >> 8) & 0xFF), UInt8(bytes.count & 0xFF),
            ]
            payload += bytes
        }
        payload += [0]  // first_kex_packet_follows
        payload += [0, 0, 0, 0]  // reserved
        return packet(payload)
    }

    private func packet(_ payload: [UInt8]) -> [UInt8] {
        let paddingLength = 4
        let packetLength = 1 + payload.count + paddingLength
        var packet: [UInt8] = [
            UInt8(packetLength >> 24), UInt8((packetLength >> 16) & 0xFF),
            UInt8((packetLength >> 8) & 0xFF), UInt8(packetLength & 0xFF),
            UInt8(paddingLength),
        ]
        packet += payload
        packet += [UInt8](repeating: 0, count: paddingLength)
        return packet
    }

    /// The ten lists a client might send.
    private let clientLists = [
        "curve25519-sha256", "ssh-ed25519",
        "aes128-ctr", "aes256-ctr",  // enc c2s / s2c
        "hmac-sha2-256", "hmac-sha2-512",  // mac c2s / s2c
        "none", "none",  // comp c2s / s2c
        "", "",
    ]

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [Transaction] {
        var analyzer = SSHConnectionAnalyzer(connection: id)
        var events: [Transaction] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    private func md5Hex(_ text: String) -> String {
        Insecure.MD5.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    @Test("A banner + KEXINIT exchange yields one ssh event with versions and HASSH")
    func handshake() throws {
        var clientBytes = Array("SSH-2.0-OpenSSH_9.6\r\n".utf8)
        clientBytes += kexInit(clientLists)
        var serverBytes = Array("SSH-2.0-OpenSSH_8.9p1\r\n".utf8)
        serverBytes += kexInit(clientLists)  // same lists for simplicity

        let events = run([
            (.data(.clientToServer, Data(clientBytes)), 0),
            (.data(.serverToClient, Data(serverBytes)), 0.01), (.closed(.finished), 1),
        ])
        #expect(events.count == 1)
        let event = events[0]
        #expect(event.type == "ssh")
        #expect(event.bufferText(.sshClientVersion) == "SSH-2.0-OpenSSH_9.6")
        #expect(event.bufferText(.sshServerVersion) == "SSH-2.0-OpenSSH_8.9p1")

        // HASSH = MD5(kex;enc_c2s;mac_c2s;comp_c2s).
        let expected = md5Hex("curve25519-sha256;aes128-ctr;hmac-sha2-256;none")
        #expect(event.bufferText(.sshHassh) == expected)
    }

    @Test("The host key is read from a reply that comes one round trip later")
    func laterHostKey() {
        func string(_ bytes: [UInt8]) -> [UInt8] { [0, 0, 0, UInt8(bytes.count)] + bytes }
        let key = string(Array("ssh-rsa".utf8)) + string([UInt8](repeating: 7, count: 32))
        var lists = clientLists
        lists[1] = "ssh-ed25519,rsa-sha2-256"
        let client = Data(Array("SSH-2.0-cli\r\n".utf8) + kexInit(lists))
        lists[1] = "rsa-sha2-512,rsa-sha2-256"
        let server = Data(Array("SSH-2.0-srv\r\n".utf8) + kexInit(lists))
        // A group exchange answers twice, first without a key.
        let group = packet([31] + string([0, 0xFF, 0xFF, 0xFF, 0xFF]) + string([2]))
        for reply in [packet([31] + string(key)), group + packet([33] + string(key))] {
            let events = run([
                (.data(.clientToServer, client), 0), (.data(.serverToClient, server), 0.01),
                (.data(.serverToClient, Data(reply[..<20])), 0.02),
                (.data(.serverToClient, Data(reply[20...])), 0.03), (.closed(.finished), 1),
            ])
            #expect(events.count == 1)
            #expect(events.first?.bufferText(.sshHostKeyAlgorithm) == "rsa-sha2-256")
            #expect(events.first?.bufferText(.sshHostKeyFingerprint)?.hasPrefix("SHA256:") == true)
            #expect(events.first?.latency == .milliseconds(10))
        }
        // Encryption starts without a key, or the reply is lost.
        for ending in [ConnectionStreamEvent.data(.serverToClient, Data(packet([21]))), .gap(.serverToClient, 9)] {
            let events = run([
                (.data(.clientToServer, client), 0), (.data(.serverToClient, server), 0.01),
                (ending, 0.02),
            ])
            #expect(events.count == 1)
            #expect(events.first?.buffers[.sshHostKeyFingerprint] == nil)
        }
    }

    @Test("HASSHServer uses the server-to-client algorithm lists")
    func hasshServer() throws {
        let packet = kexInit(clientLists)
        let clientBytes = Array("SSH-2.0-cli\r\n".utf8) + packet
        let serverBytes = Array("SSH-2.0-srv\r\n".utf8) + packet
        let events = run([
            (.data(.clientToServer, Data(clientBytes)), 0),
            (.data(.serverToClient, Data(serverBytes)), 0.01), (.closed(.finished), 1),
        ])
        // The server HASSH uses the s2c lists: enc_s2c, mac_s2c, comp_s2c.
        let expectedServer = md5Hex("curve25519-sha256;aes256-ctr;hmac-sha2-512;none")
        #expect(events[0].bufferText(.sshHasshServer) == expectedServer)
    }

    @Test("A split banner across two chunks still parses")
    func splitBanner() {
        var analyzer = SSHConnectionAnalyzer(connection: id)
        let first = analyzer.handle(
            .data(.clientToServer, Data("SSH-2.0-".utf8)), at: .seconds(0))
        #expect(first.isEmpty)
        _ = analyzer.handle(
            .data(.clientToServer, Data(Array("OpenSSH_9.6\r\n".utf8) + kexInit(clientLists))),
            at: .seconds(0))
        let serverBytes = Array("SSH-2.0-srv\r\n".utf8) + kexInit(clientLists)
        _ = analyzer.handle(.data(.serverToClient, Data(serverBytes)), at: .seconds(0.01))
        let out = analyzer.handle(.closed(.finished), at: .seconds(1))
        #expect(out.first?.bufferText(.sshClientVersion) == "SSH-2.0-OpenSSH_9.6")
    }

    @Test("A KEXINIT split across deliveries still fingerprints")
    func splitKexInit() {
        let packet = kexInit(clientLists)
        let mid = packet.count / 2
        var analyzer = SSHConnectionAnalyzer(connection: id)
        _ = analyzer.handle(
            .data(.clientToServer, Data(Array("SSH-2.0-cli\r\n".utf8) + packet[0..<mid])),
            at: .seconds(0))
        _ = analyzer.handle(
            .data(.clientToServer, Data(packet[mid...])), at: .seconds(0))
        let serverBytes = Array("SSH-2.0-srv\r\n".utf8) + kexInit(clientLists)
        _ = analyzer.handle(.data(.serverToClient, Data(serverBytes)), at: .seconds(0.01))
        let out = analyzer.handle(.closed(.finished), at: .seconds(1))
        let expected = md5Hex("curve25519-sha256;aes128-ctr;hmac-sha2-256;none")
        #expect(out.first?.bufferText(.sshHassh) == expected)
    }

    @Test("Both banners with no KEXINIT still report at close")
    func bannersOnlyAtClose() {
        let events = run([
            (.data(.clientToServer, Data("SSH-2.0-cli\r\n".utf8)), 0),
            (.data(.serverToClient, Data("SSH-2.0-srv\r\n".utf8)), 0.01),
            (.closed(.captureEnded), 1),
        ])
        #expect(events.count == 1)
        #expect(events[0].query == "SSH-2.0-cli")
        #expect(events[0].response == "SSH-2.0-srv")
        #expect(events[0].buffers[.sshHassh] == nil)
    }

    @Test("Pre-banner lines containing SSH- mid-line do not fool banner parsing")
    func preBannerWithMidLineSSH() {
        let serverBanner = "Welcome to MySSH-Server\r\nSSH-2.0-OpenSSH_9.6\r\n"
        let events = run([
            (.data(.serverToClient, Data(serverBanner.utf8)), 0),
            (.data(.clientToServer, Data("SSH-2.0-cli\r\n".utf8)), 0.01),
            (.closed(.finished), 0.02),
        ])
        #expect(events.count == 1)
        #expect(events[0].response == "SSH-2.0-OpenSSH_9.6")
    }
}
