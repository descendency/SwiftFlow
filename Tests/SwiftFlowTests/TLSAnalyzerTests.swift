import Foundation
import Testing

@testable import SwiftFlow

@Suite("TLS analyzer")
struct TLSAnalyzerTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
        server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 443)
    )

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [Transaction] {
        var analyzer = TLSConnectionAnalyzer(connection: id)
        var events: [Transaction] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    @Test("A ClientHello/ServerHello handshake yields one ok event with SNI")
    func handshake() throws {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (
                .data(
                    .serverToClient,
                    Data(TLSFixture.serverHello(cipher: 0x1301, negotiatedVersion: 0x0304))),
                0.03
            ),
        ])
        try #require(events.count == 1)
        let event = events[0]
        #expect(event.type == "tls")
        #expect(event.status == .ok)
        #expect(event.query == "example.com")
        #expect(event.response == "TLS 1.3, TLS_AES_128_GCM_SHA256")
        #expect(event.latency == .milliseconds(30))
        #expect(event.buffers[.tlsSni] == Array("example.com".utf8))
    }

    @Test("The negotiated cipher and version are read from the ServerHello")
    func cipherAndVersion() throws {
        // TLS 1.2: the analyzer waits past the ServerHello for a certificate
        // message; the ChangeCipherSpec says none is coming.
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "test.internal"))), 0),
            (
                .data(
                    .serverToClient,
                    Data(
                        TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
                            + TLSFixture.changeCipherSpecRecord())),
                0.01
            ),
            (.data(.clientToServer, Data(TLSFixture.changeCipherSpecRecord())), 0.02),
        ])
        try #require(events.count == 1)
        #expect(events[0].response == "TLS 1.2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")
    }

    @Test("A TLS 1.2 certificate chain rides on the transaction")
    func certificateChain() throws {
        let serverFlight =
            TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
            + TLSFixture.certificateRecord()
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "test.swiftpacket.example"))), 0),
            (.data(.serverToClient, Data(serverFlight)), 0.01),
            (.data(.clientToServer, Data(TLSFixture.changeCipherSpecRecord())), 0.05),
            (.data(.serverToClient, Data(TLSFixture.changeCipherSpecRecord())), 0.06),
        ])
        try #require(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].bufferText(.tlsHistory) == "CsxIi")
        #expect(events[0].latency == .milliseconds(10))
        let leaf = try #require(events[0].certificates.first)
        #expect(leaf.subject.contains("test.swiftpacket.example"))
        #expect(leaf.isSelfIssued)
        #expect(leaf.sanDNS.contains("test.swiftpacket.example"))
        #expect(leaf.sha1.count == 40)
        // The colon-separated fingerprint buffer matches the leaf.
        #expect(
            events[0].bufferText(.tlsCertFingerprint)
                == leaf.colonSeparatedSHA1)
    }

    @Test("A certificate that the client rejects makes the handshake fail")
    func rejectedCertificate() throws {
        let hello = Data(TLSFixture.clientHello(serverName: "a.example"))
        let flight = Data(
            TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
                + TLSFixture.certificateRecord())
        func warning(_ code: UInt8) -> [UInt8] { [21, 3, 3, 0, 2, 1, code] }
        func outcome(_ answer: [UInt8], split: Int) -> Transaction? {
            let events = run([
                (.data(.clientToServer, hello), 0), (.data(.serverToClient, flight), 0.01),
                (.data(.clientToServer, Data(answer[..<split])), 0.02),
                (.data(.clientToServer, Data(answer[split...])), 0.03), (.closed(.finished), 1),
            ])
            #expect(events.count == 1)
            return events.first
        }
        for split in 0...7 {
            let event = outcome(TLSFixture.alertRecord(), split: split)
            #expect(event?.status == .error)
            #expect(event?.certificates.count == 1)
        }
        #expect(outcome(warning(90) + warning(0), split: 3)?.status == .error)
        // `no_certificate` only answers a request for the client's.
        let answer = warning(41) + TLSFixture.changeCipherSpecRecord() + TLSFixture.alertRecord()
        #expect(outcome(answer, split: 9)?.status == .ok)
        let silent = run([
            (.data(.clientToServer, hello), 0), (.data(.serverToClient, flight), 0.01),
            (.closed(.finished), 1),
        ])
        #expect(silent.map(\.status) == [.ok])
        #expect(silent.first?.latency == .milliseconds(10))
    }

    @Test("A certificate with an absurd version number is skipped, not a crash")
    func oversizedCertificateVersion() throws {
        // [0] { INTEGER 2 } becomes [0] { INTEGER 0xFFFFFFFFFFFFFFFF }.
        var der = [UInt8](TLSFixture.testCertificateDER)
        try #require(der[0..<2] == [0x30, 0x82] && der[4..<6] == [0x30, 0x82])
        try #require(der[8..<13] == [0xA0, 3, 2, 1, 2])
        der.replaceSubrange(8..<13, with: [0xA0, 10, 2, 8] + [UInt8](repeating: 0xFF, count: 8))
        for offset in [2, 6] {  // the two lengths around it
            let length = Int(der[offset]) << 8 + Int(der[offset + 1]) + 7
            der[offset] = UInt8(length >> 8)
            der[offset + 1] = UInt8(length & 0xFF)
        }

        var analyzer = TLSConnectionAnalyzer(connection: id)
        let hello = Data(TLSFixture.clientHello(serverName: "example.com"))
        let flight = Data(
            TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303)
                + TLSFixture.certificateRecord(ders: [Data(der)]))
        var events = analyzer.handle(.data(.clientToServer, hello), at: .zero)
        events += analyzer.handle(.data(.serverToClient, flight), at: .zero)
        events += analyzer.handle(.closed(.finished), at: .zero)
        let transaction = try #require(events.first)
        try #require(events.count == 1)
        #expect(transaction.bufferText(.tlsSni) == "example.com")
        #expect(transaction.certificates.isEmpty)
    }

    @Test("A TLS 1.2 handshake with only a ServerHello settles at close")
    func settlesAtClose() throws {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "late.example"))), 0),
            (
                .data(
                    .serverToClient,
                    Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303))),
                0.01
            ),
            (.closed(.finished), 1),
        ])
        try #require(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query == "late.example")
    }

    @Test("The handshake event carries JA3, JA3S, and version fields")
    func fingerprintFields() throws {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (
                .data(
                    .serverToClient,
                    Data(TLSFixture.serverHello(cipher: 0x1301, negotiatedVersion: 0x0304))),
                0.03
            ),
        ])
        try #require(events.count == 1)
        let event = events[0]
        // JA3/JA3S are 32-hex-digit MD5s; exact values depend on the
        // fixture's offered lists, so shape-check them.
        let ja3 = event.bufferText(.tlsJa3)
        let ja3s = event.bufferText(.tlsJa3s)
        #expect(ja3?.count == 32)
        #expect(ja3s?.count == 32)
        #expect(ja3 != ja3s)
        #expect(event.bufferText(.tlsVersion) == "TLS 1.3")
        #expect(event.bufferText(.tlsCipher) == "TLS_AES_128_GCM_SHA256")
        #expect(event.bufferText(.tlsJa4)?.hasPrefix("t") == true)
        #expect(event.bufferText(.tlsJa4s)?.hasPrefix("t") == true)
        #expect(event.bytesOut > 0)
        #expect(event.bytesIn > 0)
    }

    @Test("A fatal alert is reported as an error")
    func alert() throws {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.data(.serverToClient, Data(TLSFixture.alertRecord())), 0.01),
        ])
        try #require(events.count == 1)
        #expect(events[0].status == .error)
        #expect(events[0].query == "example.com")
    }

    @Test("A ClientHello with no ServerHello is unanswered at close")
    func incompleteHandshake() throws {
        let events = run([
            (.data(.clientToServer, Data(TLSFixture.clientHello(serverName: "example.com"))), 0),
            (.closed(.timedOut), 5),
        ])
        try #require(events.count == 1)
        #expect(events[0].status == .unanswered)
        #expect(events[0].query == "example.com")
        #expect(events[0].bufferText(.tlsSni) == "example.com")
        #expect(events[0].bufferText(.tlsJa4)?.hasPrefix("t") == true)
    }

    @Test("A ClientHello split across two data events still parses")
    func splitClientHello() throws {
        let hello = TLSFixture.clientHello(serverName: "split.example")
        let mid = hello.count / 2
        let events = run([
            (.data(.clientToServer, Data(hello[0..<mid])), 0),
            (.data(.clientToServer, Data(hello[mid...])), 0),
            (.data(.serverToClient, Data(TLSFixture.serverHello())), 0.02),
        ])
        try #require(events.count == 1)
        #expect(events[0].query == "split.example")
    }

    @Test("Non-TLS bytes on the port produce no event")
    func nonTLS() {
        let events = run([
            (.data(.clientToServer, Data("GET / HTTP/1.1\r\n\r\n".utf8)), 0),
            (.closed(.finished), 1),
        ])
        #expect(events.isEmpty)
    }
}

@Suite("Analyzer registry dispatch")
struct AnalyzerRegistryTests {
    private func offset(_ seconds: Double) -> Duration { .seconds(seconds) }

    private func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    @Test("Connections route to analyzers by server port")
    func portDispatch() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)

        let httpID = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 80))
        let tlsID = TCPConnectionID(
            client: endpoint("10.0.0.2", 40001), server: endpoint("1.2.3.4", 443))

        var events: [Transaction] = []
        // Interleave two connections of different protocols.
        events += registry.observe(.opened(httpID), at: offset(0))
        events += registry.observe(.opened(tlsID), at: offset(0))
        events += registry.observe(
            .data(httpID, .clientToServer, Data("GET / HTTP/1.1\r\nHost: a\r\n\r\n".utf8)),
            at: offset(0)
        )
        events += registry.observe(
            .data(tlsID, .clientToServer, Data(TLSFixture.clientHello(serverName: "secure.example"))),
            at: offset(0)
        )
        events += registry.observe(
            .data(tlsID, .serverToClient, Data(TLSFixture.serverHello())),
            at: offset(0.01)
        )
        events += registry.observe(
            .data(httpID, .serverToClient, Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)),
            at: offset(0.02)
        )

        let http = events.first { $0.type == "http" }
        let tls = events.first { $0.type == "tls" }
        #expect(http?.query == "GET /")
        #expect(tls?.query == "secure.example")
        #expect(events.count == 2)
    }

    @Test("Connections on unregistered ports are ignored without DPD match")
    func unregisteredPort() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000),
            server: endpoint("1.2.3.4", 9999)  // not registered
        )
        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: offset(0))
        events += registry.observe(
            .data(id, .clientToServer, Data("anything".utf8)),
            at: offset(0)
        )
        events += registry.observe(.closed(id, .finished), at: offset(1))
        #expect(events.isEmpty)
        #expect(registry.activeConnectionCount == 0)
    }

    @Test("Custom port registration overrides defaults")
    func customPorts() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self, ports: [8081])
        #expect(registry.registeredPorts.contains(8081))
        #expect(!registry.registeredPorts.contains(80))
    }
}

/// F4: dynamic protocol detection routes off-port connections by content.
@Suite("Dynamic protocol detection")
struct DPDTests {
    private func endpoint(_ address: String, _ port: UInt16) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    @Test("HTTP on a non-standard port is detected by content")
    func httpOffPort() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)

        // Port 8081 is not in HTTP's default ports.
        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 8081))
        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        events += registry.observe(
            .data(id, .clientToServer, Data("GET /x HTTP/1.1\r\nHost: h\r\n\r\n".utf8)),
            at: .seconds(0)
        )
        events += registry.observe(
            .data(id, .serverToClient, Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)),
            at: .seconds(0.01)
        )
        #expect(events.contains { $0.type == "http" && $0.query == "GET /x" })
    }

    /// Sends one opening to a port and returns the analyzer types that reported it.
    private func types(port: UInt16, client: String, server: String) -> [String] {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)
        registry.register(SSHConnectionAnalyzer.self)
        registry.register(RESPConnectionAnalyzer.self)
        registry.register(POP3ConnectionAnalyzer.self)
        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", port))
        var events = registry.observe(.opened(id), at: .zero)
        events += registry.observe(.data(id, .clientToServer, Data(client.utf8)), at: .zero)
        events += registry.observe(
            .data(id, .serverToClient, Data(server.utf8)), at: .milliseconds(10))
        events += registry.observe(.closed(id, .finished), at: .milliseconds(20))
        return events.map(\.type)
    }

    @Test("An opening that can only be one protocol overrides the port")
    func claimedPort() {
        let http = ("GET /x HTTP/1.1\r\nHost: h\r\n\r\n", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        #expect(types(port: 443, client: http.0, server: http.1) == ["http"])
        #expect(types(port: 22, client: http.0, server: http.1) == ["http"])
        #expect(
            types(port: 443, client: "SSH-2.0-a\r\n", server: "SSH-2.0-b\r\n").allSatisfy { $0 == "ssh" })
        #expect(!types(port: 443, client: "SSH-2.0-a\r\n", server: "SSH-2.0-b\r\n").isEmpty)
    }

    @Test("A command that two protocols share stays with the port")
    func sharedOpening() {
        #expect(types(port: 6379, client: "GET x\r\n", server: "+OK\r\n") == ["redis"])
    }

    @Test("TLS on a non-standard port is detected by content")
    func tlsOffPort() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(TLSConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 9443))
        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        events += registry.observe(
            .data(id, .clientToServer, Data(TLSFixture.clientHello(serverName: "off.port"))),
            at: .seconds(0)
        )
        events += registry.observe(
            .data(id, .serverToClient, Data(TLSFixture.serverHello())),
            at: .seconds(0.01)
        )
        #expect(events.contains { $0.type == "tls" && $0.query == "off.port" })
    }

    @Test("SSH on a non-standard port is detected by its banner")
    func sshOffPort() {
        var registry = AnalyzerRegistry()
        registry.register(SSHConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000),
            server: endpoint("1.2.3.4", 2222)  // off-port SSH
        )
        _ = registry.observe(.opened(id), at: .seconds(0))
        _ = registry.observe(
            .data(id, .clientToServer, Data("SSH-2.0-client\r\n".utf8)),
            at: .seconds(0)
        )
        // The connection was claimed by the SSH analyzer.
        #expect(registry.activeConnectionCount == 1)
    }

    @Test("Non-protocol content on an unknown port is left alone")
    func unknownContentIgnored() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 12345))
        _ = registry.observe(.opened(id), at: .seconds(0))
        _ = registry.observe(.data(id, .clientToServer, Data("random junk".utf8)), at: .seconds(0))
        #expect(registry.activeConnectionCount == 0)
    }

    @Test("DPD detects HTTP when the opening method is split across TCP segments")
    func fragmentedOpeningDPD() {
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 8081))
        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        events += registry.observe(.data(id, .clientToServer, Data("GE".utf8)), at: .seconds(0))
        events += registry.observe(
            .data(id, .clientToServer, Data("T /split HTTP/1.1\r\nHost: h\r\n\r\n".utf8)),
            at: .seconds(0.01))
        events += registry.observe(
            .data(id, .serverToClient, Data("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".utf8)),
            at: .seconds(0.02))
        #expect(events.count == 1)
        #expect(events[0].query == "GET /split")
    }

    @Test("DPD detects server-speaks-first off-port SSH without dropping the server banner")
    func serverFirstOffPortSSH() {
        var registry = AnalyzerRegistry()
        registry.register(SSHConnectionAnalyzer.self)

        let id = TCPConnectionID(
            client: endpoint("10.0.0.2", 40000), server: endpoint("1.2.3.4", 2222))
        var events: [Transaction] = []
        events += registry.observe(.opened(id), at: .seconds(0))
        // Server speaks first on off-port SSH.
        events += registry.observe(
            .data(id, .serverToClient, Data("SSH-2.0-OpenSSH_9.6\r\n".utf8)), at: .seconds(0.01))
        events += registry.observe(
            .data(id, .clientToServer, Data("SSH-2.0-client\r\n".utf8)), at: .seconds(0.02))
        events += registry.observe(.closed(id, .finished), at: .seconds(0.03))
        #expect(events.count == 1)
        #expect(events[0].type == "ssh")
        #expect(events[0].query == "SSH-2.0-client")
        #expect(events[0].response == "SSH-2.0-OpenSSH_9.6")
    }
}
