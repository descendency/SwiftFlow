import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// RADIUS, SNMP, and the NTLM logins inside other protocols.
@Suite("Access and management")
struct AccessAnalyzerTests {
    // MARK: Bytes

    private func ber(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] {
        body.count < 128
            ? [tag, UInt8(body.count)] + body : [tag, 0x82, UInt8(body.count >> 8), UInt8(body.count & 0xFF)] + body
    }
    private func utf16(_ text: String) -> [UInt8] { text.utf16.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] } }

    /// The messages of NTLM (MS-NLMP section 2.2.1).
    private func field(_ bytes: [UInt8], at offset: Int) -> [UInt8] {
        let count = UInt8(bytes.count)
        return [count, 0, count, 0, UInt8(offset & 0xFF), UInt8(offset >> 8), 0, 0]
    }
    private var offer: [UInt8] {
        Array("NTLMSSP\0".utf8) + [1, 0, 0, 0, 1, 0, 0, 0] + [UInt8](repeating: 0, count: 16)
    }
    private var challenge: [UInt8] {
        func item(_ id: UInt8, _ text: String) -> [UInt8] { [id, 0, UInt8(text.count * 2), 0] + utf16(text) }
        let target = utf16("CORP")
        let information =
            joined(
                item(2, "CORP"), item(1, "FILES"), item(4, "corp.test"), item(3, "files.corp.test"),
                item(5, "root.test"), [0, 0, 0, 0])
        return joined(
            Array("NTLMSSP\0".utf8), [2, 0, 0, 0], field(target, at: 48), [1, 0, 0x80, 0],
            [UInt8](repeating: 7, count: 8), [UInt8](repeating: 0, count: 8),
            field(information, at: 48 + target.count), target, information)
    }
    private func proof(_ domain: String, _ user: String, _ host: String) -> [UInt8] {
        let (domain, user, host) = (utf16(domain), utf16(user), utf16(host))
        let response = [UInt8](repeating: 9, count: 40)
        var (head, body) = (Array("NTLMSSP\0".utf8) + [3, 0, 0, 0], [UInt8]())
        for part in [[], response, domain, user, host, []] {
            head += field(part, at: 64 + body.count)
            body += part
        }
        return head + [1, 0, 0, 0] + body
    }

    private func play<A: ProtocolAnalyzer>(_ type: A.Type, _ steps: [(client: Bool, bytes: [UInt8])], port: UInt16)
        -> [Transaction]
    {
        var analyzer = A(
            connection: TCPConnectionID(
                client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
                server: FlowEndpoint(address: IPAddress("10.0.0.3")!, port: port)))
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            out += analyzer.handle(
                .data(step.client ? .clientToServer : .serverToClient, Data(step.bytes)), at: .seconds(index))
        }
        return out + analyzer.handle(.closed(.finished), at: .seconds(steps.count))
    }
    private func line(_ transaction: Transaction) -> String {
        "\(transaction.query ?? "-") = \(transaction.response ?? "-") (\(transaction.status.rawValue))"
    }

    // MARK: NTLM

    private func request(_ header: String) -> (Bool, [UInt8]) {
        (true, Array("GET / HTTP/1.1\r\nHost: a\r\n\(header)\r\n\r\n".utf8))
    }
    private func answer(_ status: Int, _ header: String = "X: y") -> (Bool, [UInt8]) {
        (false, Array("HTTP/1.1 \(status) X\r\n\(header)\r\nContent-Length: 0\r\n\r\n".utf8))
    }
    private func base64(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }

    @Test("An NTLM login over HTTP is a transaction beside the requests")
    func http() throws {
        let all = play(
            HTTPConnectionAnalyzer.self,
            [
                request("X: y"), answer(401, "WWW-Authenticate: NTLM"),
                request("Authorization: NTLM \(base64(offer))"), answer(401, "WWW-Authenticate: NTLM \(base64(challenge))"),
                request("Authorization: NTLM \(base64(proof("CORP", "ann", "PC1")))"), answer(404),
                request("X: y"), answer(200),
            ], port: 80)
        #expect(all.map(\.type) == ["http", "http", "http", "ntlm", "http"])
        let login = try #require(all.first { $0.type == "ntlm" })
        // The page is missing, but the server knows the user.
        #expect(line(login) == "CORP\\ann = accepted (ok)")
        #expect((login.start, login.latency) == (.seconds(2), .seconds(3)))
        #expect(login.bufferText(.ntlmServer) == "files.corp.test")
        #expect(login.bufferText(.ntlmWorkstation) == "PC1")
        #expect(login.details.values["carrier"] == ["http"])
        #expect(login.details.values["forest"] == ["root.test"])
        #expect(login.facts.first?["serverComputer"] == "FILES")
        // Nothing said so in the negotiation.
        #expect(login.facts.first?["isAccepted"] == nil)
    }

    @Test("A proxy and a server have logins of their own, and both can refuse")
    func proxy() {
        let all = play(
            HTTPConnectionAnalyzer.self,
            [
                request("Proxy-Authorization: Negotiate \(base64(offer))"),
                answer(407, "Proxy-Authenticate: Negotiate \(base64(challenge))"),
                request("Proxy-Authorization: Negotiate \(base64(proof("CORP", "bob", "PC1")))"), answer(200),
                request("Authorization: NTLM \(base64(offer))"), answer(401, "WWW-Authenticate: NTLM \(base64(challenge))"),
                request("Authorization: NTLM \(base64(proof("CORP", "eve", "PC2")))"), answer(401, "WWW-Authenticate: NTLM"),
                request("Authorization: NTLM \(base64(offer))"),
            ], port: 8080)
        #expect(
            all.filter { $0.type == "ntlm" }.map(line) == [
                "CORP\\bob = accepted (ok)", "CORP\\eve = refused (error)", "- = - (unanswered)",
            ])
    }

    @Test("Other tokens in the headers of HTTP are not NTLM")
    func otherTokens() {
        for header in ["Basic YTpi", "NTLM", "NTLM ????", "Negotiate YIIB", "NTLM " + base64(Array("NTLMSSP\0".utf8))] {
            let all = play(
                HTTPConnectionAnalyzer.self, [request("Authorization: \(header)"), answer(401, "WWW-Authenticate: \(header)")],
                port: 80)
            #expect(all.map(\.type) == ["http"])
        }
    }

    private func ldap(_ client: Bool, _ id: UInt8, _ operation: [UInt8]) -> (Bool, [UInt8]) {
        (client, ber(0x30, ber(2, [id]) + operation))
    }

    @Test("LDAP carries NTLM in SASL and in Microsoft's own way", arguments: [true, false])
    func ldap(isSASL: Bool) {
        func bind(_ id: UInt8, _ token: [UInt8]) -> (Bool, [UInt8]) {
            let credentials =
                isSASL ? ber(0xA3, ber(4, Array("GSS-SPNEGO".utf8)) + ber(4, token)) : ber(id % 2 == 1 ? 0x8A : 0x8B, token)
            return ldap(true, id, ber(0x60, ber(2, [3]) + ber(4, []) + credentials))
        }
        func result(_ id: UInt8, _ code: UInt8, _ token: [UInt8] = []) -> (Bool, [UInt8]) {
            let text = ber(4, isSASL ? [] : token) + ber(4, [])
            return ldap(false, id, ber(0x61, ber(0x0A, [code]) + text + (isSASL && !token.isEmpty ? ber(0x87, token) : [])))
        }
        let all = play(
            LDAPConnectionAnalyzer.self,
            [
                bind(1, offer), result(1, isSASL ? 14 : 0, challenge), bind(2, proof("CORP", "ann", "PC1")), result(2, 0),
                bind(3, offer), result(3, isSASL ? 14 : 0, challenge), bind(4, proof("CORP", "eve", "")), result(4, 49),
                bind(5, offer),
            ], port: 389)
        #expect(all.filter { $0.type == "ldap" }.count == 5)
        let logins = all.filter { $0.type == "ntlm" }
        #expect(logins.map(line) == ["CORP\\ann = accepted (ok)", "CORP\\eve = refused (error)", "- = - (unanswered)"])
        #expect(logins.prefix(2).map { $0.bufferText(.ntlmServer) } == ["files.corp.test", "files.corp.test"])
        #expect(logins.map { $0.details.values["code"] } == [["0"], ["49"], nil])
    }

    private func smb(_ id: UInt8, _ status: UInt32? = nil, _ body: [UInt8]) -> (Bool, [UInt8]) {
        var message: [UInt8] = [0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0]
        message += (0..<4).map { UInt8(truncatingIfNeeded: (status ?? 0) >> (8 * $0)) }
        message += [1, 0, 1, 0, status == nil ? 0 : 1, 0, 0, 0, 0, 0, 0, 0]
        message += [id, 0, 0, 0, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 8)
        message += [5, 0, 0, 0, 0, 0, 0, 0] + [UInt8](repeating: 0, count: 16) + body
        return (status == nil, [0, 0, UInt8(message.count >> 8), UInt8(message.count & 0xFF)] + message)
    }

    @Test("SMB says how a login ended, also with the body of an error")
    func smb() {
        func setup(_ id: UInt8, _ token: [UInt8]) -> (Bool, [UInt8]) {
            smb(
                id, nil,
                [25, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0, UInt8(token.count & 0xFF), UInt8(token.count >> 8)]
                    + [UInt8](repeating: 0, count: 8) + token)
        }
        func reply(_ id: UInt8, _ status: UInt32, _ token: [UInt8]) -> (Bool, [UInt8]) {
            smb(id, status, [9, 0, 0, 0, 72, 0, UInt8(token.count & 0xFF), UInt8(token.count >> 8)] + token)
        }
        let accepted = ber(0xA1, ber(0x30, ber(0xA0, ber(0x0A, [0]))))
        let all = play(
            SMB2ConnectionAnalyzer.self,
            [
                setup(1, offer), reply(1, 0xC000_0016, challenge), setup(2, proof("CORP", "ann", "PC1")), reply(2, 0, accepted),
                setup(3, offer), reply(3, 0xC000_0016, challenge), setup(4, proof("CORP", "eve", "PC1")),
                smb(4, 0xC000_006D, [9, 0, 0, 0, 0, 0, 0, 0, 0]),
                setup(5, offer), reply(5, 0xC000_0016, challenge), setup(6, proof("", "", "")), reply(6, 0, []),
                setup(7, offer), reply(7, 0xC000_0016, challenge),
            ], port: 445)
        #expect(all.filter { $0.type == "smb" }.count == 7)
        let logins = all.filter { $0.type == "ntlm" }
        #expect(
            logins.map(line) == [
                "CORP\\ann = accepted (ok)", "CORP\\eve = refused (error)", "anonymous = accepted (ok)", "- = - (unanswered)",
            ])
        #expect(logins.map { $0.details.values["code"] } == [["0x00000000"], ["0xc000006d"], ["0x00000000"], nil])
        #expect(logins.map { $0.facts.first?["isAccepted"] } == ["T", nil, nil, nil])
    }

    // MARK: Datagrams

    private func datagrams(_ steps: [(client: Bool, bytes: [UInt8])], port: UInt16) throws -> [Transaction] {
        var tracker = DatagramTracker()
        var out: [Transaction] = []
        for (index, step) in steps.enumerated() {
            let (client, server) = (IPv4Address(10, 0, 0, 2), IPv4Address(10, 0, 0, 3))
            let frame = try serializeLayers(
                [
                    Ethernet(
                        destination: MACAddress([0, 1, 2, 3, 4, 5])!, source: MACAddress([6, 7, 8, 9, 10, 11])!,
                        etherType: .ipv4),
                    IPv4(
                        proto: .udp, sourceAddress: step.client ? client : server,
                        destinationAddress: step.client ? server : client),
                    UDP(sourcePort: step.client ? 50000 : port, destinationPort: step.client ? port : 50000),
                    Payload(Data(step.bytes)),
                ], options: .init(fixLengths: true, computeChecksums: true))
            var session = DecodedSession()
            session.decode(PcapFixture.captured(Array(frame)))
            if let sample = session.datagramSample { out += tracker.observe(sample, at: .seconds(index)) }
        }
        return out + tracker.flush(at: .seconds(steps.count))
    }

    private func radius(_ code: UInt8, _ id: UInt8, seed: UInt8 = 1, _ attributes: [(UInt8, [UInt8])]) -> [UInt8] {
        let body = attributes.flatMap { [$0.0, UInt8($0.1.count + 2)] + $0.1 }
        return [code, id, 0, UInt8(20 + body.count)] + [UInt8](repeating: seed, count: 16) + body
    }

    @Test("RADIUS pairs access and accounting with their answers, on old ports too", arguments: [1812, 1645] as [UInt16])
    func radius(port: UInt16) throws {
        let ann = (UInt8(1), Array("ann".utf8))
        let first = radius(1, 7, [ann, (2, [UInt8](repeating: 0x41, count: 16)), (31, Array("00-10-A4-23-19-C0".utf8))])
        let all = try datagrams(
            [
                (true, first), (true, first), (false, radius(11, 7, [(18, Array("Code?".utf8)), (24, [1])])),
                (true, radius(1, 8, seed: 2, [ann, (24, [1])])), (false, radius(2, 8, [(8, [10, 9, 9, 9])])),
                (true, radius(1, 9, seed: 3, [(1, Array("eve".utf8)), (31, Array("5551234".utf8))])), (false, radius(3, 9, [])),
                (true, radius(4, 10, seed: 4, [ann, (40, [0, 0, 0, 2]), (42, [0, 0, 0, 5]), (52, [0, 0, 0, 1])])),
                (false, radius(5, 10, [])), (true, radius(1, 11, seed: 5, [ann])),
            ], port: port)
        #expect(
            all.map(line) == [
                "Access-Request ann = Access-Challenge (ok)", "Access-Request ann = Access-Accept (ok)",
                "Access-Request eve = Access-Reject (error)", "Accounting-Request Stop ann = Accounting-Response (ok)",
                "Access-Request ann = - (unanswered)",
            ])
        #expect(all.allSatisfy { $0.type == "radius" })
        #expect(all.map { $0.bufferText(.radiusStation) } == ["00:10:a4:23:19:c0", nil, "5551234", nil, nil])
        #expect(all[0].details.values["method"] == ["PAP"])
        #expect(all[0].bufferText(.radiusMessage) == "Code?")
        #expect(all[1].bufferText(.radiusAddress) == "10.9.9.9")
        #expect(all[3].details.values["octetsIn"] == ["4294967301"])
        // The request, its copy and the answer.
        #expect(all[0].facts.map { $0["kind"] } == ["Access-Request", "Access-Request", "Access-Challenge"])
        // Nothing has the encrypted password.
        #expect(!"\(all)".contains("AAAA"))
    }

    private func oid(_ tail: [UInt8]) -> [UInt8] { ber(6, [0x2B, 6, 1] + tail) }
    private func snmp(_ version: UInt8, _ community: String, _ kind: UInt8, _ id: UInt8, error: UInt8 = 0, _ bindings: [[UInt8]])
        -> [UInt8]
    {
        ber(
            0x30,
            ber(2, [version]) + ber(4, Array(community.utf8))
                + ber(
                    kind, joined(
                        ber(2, [id]), ber(2, [error]), ber(2, [error == 0 ? 0 : 1]),
                        ber(0x30, bindings.flatMap { ber(0x30, $0) }))))
    }

    @Test("SNMP is found on any port, and hides a community that can be a secret", arguments: [161, 4161] as [UInt16])
    func snmp(port: UInt16) throws {
        let (description, uptime) = (oid([2, 1, 1, 1, 0]), oid([2, 1, 1, 3, 0]))
        let trap = ber(6, [0x2B, 6, 1, 6, 3, 1, 1, 4, 1, 0]) + ber(6, [0x2B, 6, 1, 6, 3, 1, 1, 5, 3])
        let all = try datagrams(
            [
                (true, snmp(1, "s3cret", 0xA0, 1, [description + [5, 0], uptime + [5, 0]])),
                (false, snmp(1, "s3cret", 0xA2, 1, [description + ber(4, Array("Router".utf8)), uptime + ber(0x43, [1, 0])])),
                (true, snmp(0, "public", 0xA3, 2, [description + ber(4, [0x41])])),
                (false, snmp(0, "public", 0xA2, 2, error: 2, [description + ber(4, [0x41])])),
                (true, snmp(1, "public", 0xA7, 3, [uptime + ber(0x43, [1]), trap])),
                (true, snmp(1, "public", 0xA1, 4, [uptime + [5, 0]])),
            ], port: port)
        #expect(
            all.map(line) == [
                "GetRequest 1.3.6.1.2.1.1.1.0, 1 more = noError, 2 binding(s) (ok)",
                "SetRequest 1.3.6.1.2.1.1.1.0 = noSuchName at 1 (error)", "SNMPv2-Trap linkDown = - (ok)",
                "GetNextRequest 1.3.6.1.2.1.1.3.0 = - (unanswered)",
            ])
        #expect(all.map { $0.bufferText(.snmpCommunity) } == ["<hidden>", "public", "public", "public"])
        #expect(all[0].bufferText(.snmpDescription) == "Router" && all[1].bufferText(.snmpDescription) == nil)
        #expect(all.map { $0.bufferText(.snmpOperation) } == ["GetRequest", "SetRequest", "SNMPv2-Trap", "GetNextRequest"])
        #expect(all[0].bufferText(.snmpObject) == "1.3.6.1.2.1.1.1.0")
        let facts = all[0].facts
        #expect(facts.map { $0["community"] } == ["s3cret", "s3cret"])
        #expect(facts.map { $0["uptime"] } == [nil, "256"])
        #expect(facts.map { $0["bindings"] } == ["2", "2"])
    }

    @Test("SNMP version 3 tells the user, and its reports answer requests")
    func snmp3() throws {
        func message(_ id: UInt8, flags: UInt8, user: String, _ data: [UInt8]) -> [UInt8] {
            let security = ber(0x30, joined(
                ber(4, [0x80, 1]), ber(2, [1]), ber(2, [2]), ber(4, Array(user.utf8)), ber(4, []), ber(4, [])))
            return ber(
                0x30,
                joined(
                    ber(2, [3]), ber(0x30, joined(ber(2, [id]), ber(2, [0x7F]), ber(4, [flags]), ber(2, [3]))),
                    ber(4, security), data))
        }
        func plain(_ kind: UInt8, _ binding: [UInt8]) -> [UInt8] {
            ber(0x30, joined(
                ber(4, [0x80, 1]), ber(4, []),
                ber(kind, joined(
                ber(2, [0]), ber(2, [0]), ber(2, [0]), ber(0x30, binding)))))
        }
        func counter(_ number: UInt8) -> [UInt8] {
            ber(0x30, ber(6, [0x2B, 6, 1, 6, 3, 15, 1, 1, number, 0]) + ber(0x41, [1]))
        }
        let all = try datagrams(
            [
                (true, message(1, flags: 4, user: "", plain(0xA0, []))), (false, message(1, flags: 0, user: "", plain(0xA8, counter(4)))),
                (true, message(2, flags: 7, user: "ann", ber(4, [1, 2, 3]))), (false, message(2, flags: 3, user: "ann", ber(4, [4, 5]))),
                (true, message(3, flags: 7, user: "eve", ber(4, [1, 2, 3]))), (false, message(3, flags: 0, user: "eve", plain(0xA8, counter(3)))),
            ], port: 161)
        #expect(
            all.map(line) == [
                "GetRequest = Report usmStatsUnknownEngineIDs (ok)", "encrypted = encrypted (ok)",
                "encrypted = Report usmStatsUnknownUserNames (error)",
            ])
        #expect(all.map { $0.bufferText(.snmpUser) } == [nil, "ann", "eve"])
        #expect(all[1].details.values["security"] == ["authPriv"])
    }
}
