import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// The bytes of DCE-RPC (C706 chapter 12) and NTLM (MS-NLMP section 2.2.1).
enum RPCBytes {
    static func le(_ value: Int, _ count: Int) -> [UInt8] { (0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * $0)) } }
    static func be(_ value: Int, _ count: Int) -> [UInt8] { le(value, count).reversed() }
    static func utf16(_ text: String) -> [UInt8] { text.utf16.flatMap { (unit: UInt16) -> [UInt8] in le(Int(unit), 2) } }

    static let srvsvc: [UInt8] = [
        0xC8, 0x4F, 0x32, 0x4B, 0x70, 0x16, 0xD3, 0x01, 0x12, 0x78, 0x5A, 0x47, 0xBF, 0x6E, 0xE1, 0x88, 3, 0, 0, 0,
    ]
    static let unknown: [UInt8] = [UInt8](repeating: 0xAB, count: 16) + [1, 0, 0, 0]
    static let ndr: [UInt8] = [
        0x04, 0x5D, 0x88, 0x8A, 0xEB, 0x1C, 0xC9, 0x11, 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60, 2, 0, 0, 0,
    ]

    /// `auth` is the token of the login, sealed or signed as `level` says.
    static func message(_ type: UInt8, id: Int = 1, flags: UInt8 = 3, _ body: [UInt8], auth: [UInt8] = [], level: UInt8 = 6) -> [UInt8] {
        var trailer: [UInt8] = []
        if !auth.isEmpty {
            let padding = (4 - body.count % 4) % 4
            trailer = joined([UInt8](repeating: 0, count: padding), [10, level, UInt8(padding), 0, 0, 0, 0, 0], auth)
        }
        let length = 16 + body.count + trailer.count
        return joined([5, 0, type, flags, 0x10, 0, 0, 0], le(length, 2), le(auth.count, 2), le(id, 4), body, trailer)
    }
    static func bind(_ contexts: [(Int, [UInt8])], id: Int = 1, isChange: Bool = false, auth: [UInt8] = []) -> [UInt8] {
        var body = joined([0xB8, 0x10, 0xB8, 0x10, 0, 0, 0, 0], [UInt8(contexts.count), 0, 0, 0])
        for (number, interface) in contexts { body += joined(le(number, 2), [1, 0], interface, ndr) }
        return message(isChange ? 14 : 11, id: id, body, auth: auth)
    }
    static func bound(_ results: [(Int, Int)], id: Int = 1, address: String = "\\PIPE\\srvsvc", isChange: Bool = false, auth: [UInt8] = []) -> [UInt8] {
        var body = joined([0xB8, 0x10, 0xB8, 0x10, 1, 0, 0, 0], le(address.isEmpty ? 0 : address.count + 1, 2))
        body += address.isEmpty ? [] : Array(address.utf8) + [0]
        body += [UInt8](repeating: 0, count: (4 - body.count % 4) % 4)
        body += [UInt8(results.count), 0, 0, 0]
        for (result, reason) in results { body += joined(le(result, 2), le(reason, 2), result == 0 ? ndr : [UInt8](repeating: 0, count: 20)) }
        return message(isChange ? 15 : 12, id: id, body, auth: auth)
    }
    static func call(_ operation: Int, id: Int = 1, context: Int = 0, flags: UInt8 = 3, _ data: [UInt8] = [1, 2, 3, 4], auth: [UInt8] = []) -> [UInt8] {
        message(0, id: id, flags: flags, joined(le(data.count, 4), le(context, 2), le(operation, 2), data), auth: auth)
    }
    static func answer(id: Int = 1, flags: UInt8 = 3, _ data: [UInt8] = [5, 6, 7, 8]) -> [UInt8] {
        message(2, id: id, flags: flags, joined(le(data.count, 4), [0, 0, 0, 0], data))
    }
    static func fault(_ status: Int, id: Int = 1) -> [UInt8] {
        message(3, id: id, joined([32, 0, 0, 0, 0, 0, 0, 0], le(status, 4), [0, 0, 0, 0]))
    }
    static func refusal(_ reason: Int, id: Int = 1) -> [UInt8] { message(13, id: id, joined(le(reason, 2), [1, 5, 0, 0])) }

    private static func field(_ count: Int, at place: Int) -> [UInt8] { joined(le(count, 2), le(count, 2), le(place, 4)) }
    static let ntlmOffer: [UInt8] = joined(Array("NTLMSSP\0".utf8), [1, 0, 0, 0, 1, 0, 0, 0], [UInt8](repeating: 0, count: 16))
    static var ntlmChallenge: [UInt8] {
        let (target, name) = (utf16("CORP"), utf16("files.corp.test"))
        let information = joined([3, 0], le(name.count, 2), name, [0, 0, 0, 0])
        return joined(
            Array("NTLMSSP\0".utf8), [2, 0, 0, 0], field(target.count, at: 48), [1, 0, 0x80, 0], [UInt8](repeating: 7, count: 8),
            [UInt8](repeating: 0, count: 8), field(information.count, at: 48 + target.count), target, information)
    }
    static func ntlmProof(_ user: String) -> [UInt8] {
        var (head, body): ([UInt8], [UInt8]) = (Array("NTLMSSP\0".utf8) + [3, 0, 0, 0], [])
        for part in [[], [UInt8](repeating: 9, count: 40), utf16("CORP"), utf16(user), utf16("PC1"), []] as [[UInt8]] {
            head += field(part.count, at: 64 + body.count)
            body += part
        }
        return joined(head, [1, 0, 0, 0], body)
    }
}

@Suite("DCE-RPC, and what else came with it")
struct RemoteCallAnalyzerTests {
    typealias B = RPCBytes
    private func client(_ bytes: [UInt8]...) -> StreamStep { (.clientToServer, bytes.flatMap { $0 }) }
    private func server(_ bytes: [UInt8]...) -> StreamStep { (.serverToClient, bytes.flatMap { $0 }) }
    private func rpc(_ steps: StreamStep..., port: UInt16 = 135) -> [Transaction] {
        play({ DCERPCConnectionAnalyzer(connection: connection(port: port)) }, steps)
    }

    @Test("Contexts, fragments, faults and calls that overlap")
    func calls() {
        let all = rpc(
            client(B.bind([(0, B.srvsvc), (1, B.unknown), (2, B.srvsvc)])), server(B.bound([(0, 0), (2, 1), (3, 3)])),
            client(B.call(15, id: 2, flags: 1), B.call(15, id: 2, flags: 0), B.call(15, id: 2, flags: 2)),
            client(B.call(16, id: 3)), server(B.answer(id: 3)), server(B.answer(id: 2, flags: 1), B.answer(id: 2, flags: 2)),
            client(B.call(99, id: 4)), server(B.fault(0x1C01_0002, id: 4)),
            client(B.bind([(7, B.unknown)], id: 5, isChange: true)), server(B.bound([(0, 0)], id: 5, address: "", isChange: true)),
            client(B.call(3, id: 6, context: 7)), client(B.call(3, id: 7, context: 9)), server(B.answer(id: 6)))
        let unknown = "abababab-abab-abab-abab-abababababab"
        #expect(
            lines(all) == [
                "BIND srvsvc,\(unknown) = accepted ok", "srvsvc NetrShareGetInfo = OK ok", "srvsvc NetrShareEnum = OK ok",
                "srvsvc 99 = fault nca_s_op_rng_error error", "ALTER_CONTEXT \(unknown) = accepted ok", "\(unknown) 3 = OK ok",
                "unknown 3 = - unanswered",
            ])
        #expect(all.allSatisfy { $0.type == "dcerpc" && $0.details.values["carrier"] == ["tcp"] })
        #expect(all[0].details.values["refused"] == ["\(unknown) ndr: interface not supported"])
        #expect(all[2].details.values["requestParts"] == ["3"] && all[2].details.values["answerParts"] == ["2"])
        #expect(all[2].bufferText(.dcerpcInterface) == "srvsvc" && all[2].bufferText(.dcerpcOperation) == "NetrShareEnum")
        #expect(all[3].fact("operation") == "unknown-99" && all[5].fact("endpoint") == "unknown-\(unknown)")
        #expect(all[1].fact("namedPipe") == "\\PIPE\\srvsvc" && all[1].latency == .seconds(1))
    }

    @Test("A bind that the server refuses, one that nobody answers, and a number used twice")
    func refused() {
        let all = rpc(
            client(B.bind([(0, B.srvsvc)])), server(B.refusal(4)), client(B.bind([(0, B.srvsvc)], id: 2)),
            server(B.bound([(2, 2)], id: 2)), client(B.call(1, id: 3)), client(B.call(2, id: 3)), client(B.bind([(0, B.srvsvc)], id: 9)))
        #expect(
            lines(all) == [
                "BIND srvsvc = refused: protocol version not supported error",
                "BIND srvsvc = refused: encodings not supported error", "unknown 1 = - unanswered", "BIND srvsvc = - unanswered",
                "unknown 2 = - unanswered",
            ])
    }

    @Test("A login with NTLM in three messages, and how the next answer shows its end", arguments: [true, false])
    func login(isAccepted: Bool) {
        let all = rpc(
            client(B.bind([(0, B.srvsvc)], auth: B.ntlmOffer)), server(B.bound([(0, 0)], auth: B.ntlmChallenge)),
            client(B.message(16, [0, 0, 0, 0], auth: B.ntlmProof("ann")), B.call(15, id: 2, auth: [UInt8](repeating: 1, count: 16))),
            server(isAccepted ? B.answer(id: 2) : B.fault(5, id: 2)))
        let logins = all.filter { $0.type == "ntlm" }
        #expect(lines(logins) == [isAccepted ? "CORP\\ann = accepted ok" : "CORP\\ann = refused error"])
        #expect(logins.first?.details.values["carrier"] == ["dcerpc"])
        #expect(logins.first?.bufferText(.ntlmServer) == "files.corp.test")
        let call = all.first { $0.query == "srvsvc NetrShareEnum" }
        #expect(call?.details.values["auth"] == ["ntlm"] && call?.details.values["protection"] == ["sealed"])
        #expect(call?.status == (isAccepted ? .ok : .error))
        // The proof never shows.
        #expect(!"\(all)".contains("9, 9, 9, 9"))
    }

    @Test("A gap costs the messages that it cuts, and no others")
    func gaps() {
        var analyzer = DCERPCConnectionAnalyzer(connection: connection(port: 135))
        func send(_ step: StreamStep) -> [Transaction] { analyzer.handle(.data(step.side, Data(step.bytes)), at: .zero) }
        _ = send(client(B.bind([(0, B.srvsvc)])))
        _ = send(server(B.bound([(0, 0)])))
        let long = B.call(15, id: 2, [UInt8](repeating: 5, count: 3000))
        _ = send(client(Array(long.prefix(1000))))
        // The rest of a long call is not needed.
        _ = analyzer.handle(.gap(.clientToServer, 1460), at: .zero)
        _ = send(client(Array(long.dropFirst(2460))))
        #expect(lines(send(server(B.answer(id: 2)))) == ["srvsvc NetrShareEnum = OK ok"])
        _ = analyzer.handle(.gap(.clientToServer, 200), at: .zero)
        _ = send(client([1, 2, 3], B.call(1, id: 3)))
        _ = send(client(B.call(16, id: 4)))
        #expect(lines(send(server(B.answer(id: 4)))) == ["srvsvc NetrShareGetInfo = OK ok"])
    }

    @Test("What a connection keeps has an end")
    func bounds() {
        var analyzer = DCERPCConnectionAnalyzer(connection: connection(port: 135))
        var out: [Transaction] = []
        for id in 0..<1000 {
            out += analyzer.handle(.data(.clientToServer, Data(B.call(1, id: id) + B.bind([(id, B.srvsvc)], id: id))), at: .seconds(id))
        }
        #expect(out.count == 744 + 984)
        #expect(analyzer.handle(.closed(.finished), at: .zero).count == 256 + 16)
    }

    @Test("The first message is recognized on any port")
    func content() {
        #expect(DCERPCConnectionAnalyzer.matchesContent(Data(B.bind([(0, B.srvsvc)]))))
        #expect(!DCERPCConnectionAnalyzer.matchesContent(Data(B.call(1))))
        #expect(!DCERPCConnectionAnalyzer.matchesContent(Data([5, 0, 11, 3])))
        #expect(!DCERPCConnectionAnalyzer.matchesContent(Data("GET / HTTP/1.1\r\n\r\n".utf8)))
    }

    // MARK: Pipes of SMB 2

    private func smb(_ command: UInt8, _ id: Int, isAnswer: Bool = false, status: Int = 0, _ body: [UInt8]) -> [UInt8] {
        let message = joined(
            [0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0], B.le(status, 4), [command, 0, 1, 0, isAnswer ? 1 : 0, 0, 0, 0, 0, 0, 0, 0],
            B.le(id, 8), B.le(0, 4), B.le(1, 4), B.le(5, 8), [UInt8](repeating: 0, count: 16), body)
        return B.be(message.count, 4) + message
    }

    @Test("Calls in a pipe of SMB 2, by writes, reads and controls")
    func pipe() {
        let handle = [UInt8](repeating: 0x11, count: 16)
        func write(_ id: Int, _ data: [UInt8]) -> [StreamStep] {
            [
                client(smb(9, id, joined([49, 0, 112, 0], B.le(data.count, 4), B.le(0, 8), handle, [UInt8](repeating: 0, count: 16), data))),
                server(smb(9, id, isAnswer: true, joined([17, 0, 0, 0], B.le(data.count, 4), B.le(0, 8)))),
            ]
        }
        func read(_ id: Int, _ data: [UInt8]) -> [StreamStep] {
            [
                client(smb(8, id, joined([49, 0, 0, 0], B.le(4096, 4), B.le(0, 8), handle, [UInt8](repeating: 0, count: 17)))),
                server(smb(8, id, isAnswer: true, joined([17, 0, 80, 0], B.le(data.count, 4), B.le(0, 8), data))),
            ]
        }
        func control(_ id: Int, _ ask: [UInt8], _ answer: [UInt8]) -> [StreamStep] {
            [
                client(
                    smb(
                        11, id,
                        joined(
                            [57, 0, 0, 0], B.le(0x0011_C017, 4), handle, B.le(120, 4), B.le(ask.count, 4), B.le(0, 4), B.le(120, 4),
                            B.le(0, 4), B.le(4096, 4), B.le(1, 4), B.le(0, 4), ask))),
                server(
                    smb(
                        11, id, isAnswer: true,
                        joined(
                            [49, 0, 0, 0], B.le(0x0011_C017, 4), handle, B.le(112, 4), B.le(0, 4), B.le(112, 4), B.le(answer.count, 4),
                            B.le(0, 4), B.le(0, 4), answer))),
            ]
        }
        let (share, name) = (B.utf16("\\\\FILES\\IPC$"), B.utf16("srvsvc"))
        let (ask, reply) = (B.call(15, id: 2, [UInt8](repeating: 3, count: 50)), B.answer(id: 2, [UInt8](repeating: 4, count: 90)))
        var steps = [
            client(smb(3, 1, joined([9, 0, 0, 0], B.le(72, 2), B.le(share.count, 2), share))),
            server(smb(3, 1, isAnswer: true, joined([16, 0, 2, 0], B.le(0, 12)))),
            client(
                smb(
                    5, 2,
                    joined([57, 0, 0, 0], [UInt8](repeating: 0, count: 40), B.le(120, 2), B.le(name.count, 2), B.le(0, 8), name))),
            server(smb(5, 2, isAnswer: true, joined([89, 0, 0, 0], [UInt8](repeating: 0, count: 60), handle, B.le(0, 8)))),
        ]
        steps += write(3, B.bind([(0, B.srvsvc)])) + read(4, B.bound([(0, 0)]))
        // Pieces of messages, and a message that only overflows into a read.
        steps += write(5, Array(ask.prefix(30))) + write(6, Array(ask.dropFirst(30))) + read(7, Array(reply.prefix(40)))
        steps += read(8, Array(reply.dropFirst(40))) + control(9, B.call(16, id: 3), B.fault(5, id: 3))
        steps += [
            client(smb(6, 10, joined([24, 0, 0, 0, 0, 0, 0, 0], handle))),
            server(smb(6, 10, isAnswer: true, [60, 0] + [UInt8](repeating: 0, count: 58))),
        ]
        let all = play({ SMB2ConnectionAnalyzer(connection: connection(port: 445)) }, steps)
        let calls = all.filter { $0.type == "dcerpc" }
        #expect(
            lines(calls) == [
                "BIND srvsvc = accepted ok", "srvsvc NetrShareEnum = OK ok", "srvsvc NetrShareGetInfo = fault access_denied error",
            ])
        #expect(calls.allSatisfy { $0.details.values["pipe"] == ["srvsvc"] && $0.details.values["carrier"] == ["smb"] })
        #expect(all.filter { $0.type == "smb" }.count == 10)
        #expect(all.allSatisfy { $0.files.isEmpty })
    }

    // MARK: NTLM in mail

    private func text(_ side: StreamDirection, _ line: String) -> StreamStep { (side, Array((line + "\r\n").utf8)) }
    private func encoded(_ bytes: [UInt8]) -> String { Data(bytes).base64EncodedString() }

    @Test("A login with NTLM in SMTP, IMAP and POP3", arguments: [true, false])
    func mail(isAccepted: Bool) {
        func talk(_ hello: String, _ command: String, _ ask: String, _ tail: [String], yes: String, no: String) -> [StreamStep] {
            [
                text(.serverToClient, hello), text(.clientToServer, command), text(.serverToClient, ask),
                text(.clientToServer, encoded(B.ntlmOffer)), text(.serverToClient, tail[0] + encoded(B.ntlmChallenge)),
                text(.clientToServer, encoded(B.ntlmProof("ann"))), text(.serverToClient, isAccepted ? yes : no),
            ]
        }
        let smtp = play(
            { SMTPConnectionAnalyzer(connection: connection(port: 25)) },
            talk("220 mx", "AUTH NTLM", "334 ntlm supported", ["334 "], yes: "235 welcome", no: "535 no"))
        let imap = play(
            { IMAPConnectionAnalyzer(connection: connection(port: 143)) },
            talk("* OK hi", "a1 AUTHENTICATE NTLM", "+", ["+ "], yes: "a1 OK in", no: "a1 NO out"))
        let pop3 = play(
            { POP3ConnectionAnalyzer(connection: connection(port: 110)) },
            talk("+OK hi", "AUTH NTLM", "+ ", ["+ "], yes: "+OK in", no: "-ERR out"))
        for (carrier, all) in [("smtp", smtp), ("imap", imap), ("pop3", pop3)] {
            let logins = all.filter { $0.type == "ntlm" }
            #expect(lines(logins) == [isAccepted ? "CORP\\ann = accepted ok" : "CORP\\ann = refused error"], "\(carrier)")
            #expect(logins.first?.details.values["carrier"] == [carrier])
            #expect(all.filter { $0.type == carrier }.count == 1)
            #expect(all.first { $0.type == carrier }?.details.values["auth"]?.contains("ntlm") == true)
            #expect(!"\(all)".contains(encoded(B.ntlmProof("ann")).prefix(40)))
        }
    }

    @Test("NTLM with its first message in the command, and a client that gives up")
    func shortMail() {
        let first = play(
            { SMTPConnectionAnalyzer(connection: connection(port: 25)) },
            [
                text(.serverToClient, "220 mx"), text(.clientToServer, "AUTH NTLM " + encoded(B.ntlmOffer)),
                text(.serverToClient, "334 " + encoded(B.ntlmChallenge)), text(.clientToServer, encoded(B.ntlmProof("ann"))),
                text(.serverToClient, "235 yes"),
            ])
        #expect(lines(first.filter { $0.type == "ntlm" }) == ["CORP\\ann = accepted ok"])
        let second = play(
            { SMTPConnectionAnalyzer(connection: connection(port: 25)) },
            [
                text(.serverToClient, "220 mx"), text(.clientToServer, "AUTH NTLM " + encoded(B.ntlmOffer)),
                text(.serverToClient, "334 " + encoded(B.ntlmChallenge)), text(.clientToServer, "*"), text(.serverToClient, "501 ended"),
                text(.clientToServer, "AUTH PLAIN AGEAYg=="), text(.serverToClient, "235 yes"),
            ])
        #expect(second.filter { $0.type == "ntlm" }.allSatisfy { $0.status != .ok })
        #expect(second.filter { $0.type == "smtp" }.count == 2)
    }

    // MARK: RADIUS and SNMP over TCP

    private func radius(_ code: UInt8, _ id: UInt8, _ attributes: [UInt8]) -> [UInt8] {
        joined([code, id], B.be(20 + attributes.count, 2), [UInt8](repeating: id, count: 16), attributes)
    }

    @Test("RADIUS over TCP, with messages in one piece and in many")
    func radiusStream() {
        let user: [UInt8] = [1, 5, 0x61, 0x6E, 0x6E]
        let all = play(
            { RADIUSConnectionAnalyzer(connection: connection(port: 1812)) },
            [
                client(radius(1, 1, user), radius(1, 2, user)), server(radius(3, 2, []), radius(2, 1, [])), client(radius(4, 3, user)),
            ])
        #expect(
            lines(all) == [
                "Access-Request ann = Access-Reject error", "Access-Request ann = Access-Accept ok",
                "Accounting-Request ann = - unanswered",
            ])
        #expect(all.allSatisfy { $0.type == "radius" && $0.transport == .tcp })
    }

    private func ber(_ tag: UInt8, _ body: [UInt8]) -> [UInt8] { [tag, 0x81, UInt8(body.count)] + body }

    @Test("SNMP over TCP, and a gap")
    func snmpStream() {
        func message(_ kind: UInt8, _ id: UInt8) -> [UInt8] {
            let name = ber(0x30, ber(0x30, [6, 8, 0x2B, 6, 1, 2, 1, 1, 5, 0, 5, 0]))
            return ber(0x30, joined([2, 1, 1, 4, 6], Array("public".utf8), ber(kind, joined([2, 1, id, 2, 1, 0, 2, 1, 0], name))))
        }
        let all = play(
            { SNMPConnectionAnalyzer(connection: connection(port: 161)) },
            [client(message(0xA0, 1), message(0xA1, 2)), server(message(0xA2, 1), message(0xA2, 2))])
        #expect(all.map(\.status) == [.ok, .ok])
        #expect(all.allSatisfy { $0.type == "snmp" && $0.transport == .tcp })

        var analyzer = SNMPConnectionAnalyzer(connection: connection(port: 161))
        _ = analyzer.handle(.data(.clientToServer, Data(message(0xA0, 1).prefix(10))), at: .zero)
        _ = analyzer.handle(.gap(.clientToServer, 100), at: .zero)
        _ = analyzer.handle(.data(.clientToServer, Data([1, 2, 3])), at: .zero)
        _ = analyzer.handle(.data(.clientToServer, Data(message(0xA0, 4))), at: .zero)
        #expect(analyzer.handle(.data(.serverToClient, Data(message(0xA2, 4))), at: .zero).map(\.status) == [.ok])
    }

    @Test("Random and damaged bytes do no harm")
    func damage() {
        var seed: UInt64 = 7
        func random() -> Int {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int(seed >> 40)
        }
        let good: [[UInt8]] = [
            B.bind([(0, B.srvsvc)], auth: B.ntlmOffer), B.bound([(0, 0)], auth: B.ntlmChallenge), B.call(3), B.answer(), B.fault(5),
            B.refusal(4), B.message(16, [0, 0, 0, 0], auth: B.ntlmProof("a")), radius(1, 1, [1, 5, 0x61, 0x6E, 0x6E]),
            ber(0x30, [2, 1, 1, 4, 1, 0x61, 0xA0, 12, 2, 1, 1, 2, 1, 0, 2, 1, 0, 0x30, 0]),
        ]
        var analyzer = DCERPCConnectionAnalyzer(connection: connection(port: 135))
        for round in 0..<6000 {
            var bytes = good[random() % good.count]
            for _ in 0..<(round % 5) { bytes[random() % bytes.count] = UInt8(truncatingIfNeeded: random()) }
            let data = Data(bytes.prefix(bytes.count - (round % 4 == 0 ? random() % bytes.count : 0)))
            let side: StreamDirection = round % 2 == 0 ? .clientToServer : .serverToClient
            _ = analyzer.handle(.data(side, data), at: .seconds(round))
            if round % 50 == 0 { _ = analyzer.handle(.gap(side, random() % 300), at: .seconds(round)) }
            var (one, two) = (RADIUSConnectionAnalyzer(connection: connection(port: 1812)), SNMPConnectionAnalyzer(connection: connection(port: 161)))
            _ = (one.handle(.data(side, data), at: .zero), two.handle(.data(side, data), at: .zero))
        }
        _ = analyzer.handle(.closed(.finished), at: .zero)
    }
}
