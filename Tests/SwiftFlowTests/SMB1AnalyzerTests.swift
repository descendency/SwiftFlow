import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

/// Sessions of SMB 1 (MS-CIFS, MS-SMB).
@Suite("SMB 1")
struct SMB1AnalyzerTests {
    private typealias B = RPCBytes

    /// The fixed header, and the commands after it.
    private func smb(
        _ command: UInt8, _ id: Int, isAnswer: Bool = false, status: Int = 0, isDOS: Bool = false, tree: Int = 1, user: Int = 100,
        _ body: [UInt8]
    ) -> StreamStep {
        let message = joined(
            [0xFF, 0x53, 0x4D, 0x42, command], B.le(status, 4), [isAnswer ? 0x98 : 0x18], B.le(isDOS ? 0x8001 : 0xC801, 2),
            [UInt8](repeating: 0, count: 12), B.le(tree, 2), B.le(9, 2), B.le(user, 2), B.le(id, 2), body)
        return (isAnswer ? .serverToClient : .clientToServer, B.be(message.count, 4) + message)
    }
    private func body(_ words: [UInt8], _ bytes: [UInt8] = []) -> [UInt8] {
        joined([UInt8(words.count / 2)], words, B.le(bytes.count, 2), bytes)
    }
    private func ask(_ command: UInt8, _ id: Int, tree: Int = 1, user: Int = 100, _ words: [UInt8], _ bytes: [UInt8] = []) -> StreamStep {
        smb(command, id, tree: tree, user: user, body(words, bytes))
    }
    private func answer(
        _ command: UInt8, _ id: Int, status: Int = 0, tree: Int = 1, user: Int = 100, _ words: [UInt8] = [], _ bytes: [UInt8] = []
    ) -> StreamStep {
        smb(command, id, isAnswer: true, status: status, tree: tree, user: user, body(words, bytes))
    }
    private func wide(_ text: String) -> [UInt8] { B.utf16(text) + [0, 0] }
    private let none: [UInt8] = [0xFF, 0, 0, 0]

    private func negotiation(extended: Bool) -> [StreamStep] {
        let words = joined([1, 0, 3], [UInt8](repeating: 0, count: 16), B.le(extended ? 0x8000_00D4 : 0xD4, 4), [UInt8](repeating: 0, count: 10), [8])
        return [
            ask(0x72, 1, [], joined([2], Array("LANMAN1.0\0".utf8), [2], Array("NT LM 0.12\0".utf8))),
            answer(0x72, 1, words, extended ? [UInt8](repeating: 3, count: 16) : joined([UInt8](repeating: 7, count: 8), wide("CORP"), wide("FILES"))),
        ]
    }
    private func connect(_ id: Int, _ path: String, tree: Int, service: String = "A:") -> [StreamStep] {
        // The text begins at an even place: 32 + 1 + 8 + 2 + 1.
        [
            ask(0x75, id, tree: 0xFFFF, joined(none, [0, 0, 1, 0]), joined([0], wide(path), Array("?????\0".utf8))),
            answer(0x75, id, tree: tree, joined(none, [0, 0]), joined(Array((service + "\0").utf8), [0], wide("NTFS"))),
        ]
    }
    private func create(_ id: Int, _ name: String, file: Int, tree: Int = 1, size: Int = 0, status: Int = 0) -> [StreamStep] {
        let text = wide(name)
        let words = joined(
            none, [0], B.le(text.count, 2), B.le(0, 8), B.le(0x12_0089, 4), B.le(0, 16), B.le(1, 4), B.le(0x40, 4), [0, 0, 0, 0, 0])
        let reply = joined(none, [0], B.le(file, 2), B.le(1, 4), B.le(0, 32), B.le(0x20, 4), B.le(size, 8), B.le(size, 8), B.le(0, 5))
        return [
            ask(0xA2, id, tree: tree, words, [0] + text),
            status == 0 ? answer(0xA2, id, tree: tree, reply) : answer(0xA2, id, status: status, tree: tree),
        ]
    }
    private func write(_ id: Int, file: Int, at offset: Int, _ data: [UInt8], tree: Int = 1) -> [StreamStep] {
        // The data begins after 32 + 1 + 24 + 2 bytes.
        let words = joined(none, B.le(file, 2), B.le(offset, 4), B.le(0, 10), B.le(data.count, 2), B.le(59, 2))
        return [ask(0x2F, id, tree: tree, words, data), answer(0x2F, id, tree: tree, joined(none, B.le(data.count, 2), B.le(0, 6)))]
    }
    private func read(_ id: Int, file: Int, at offset: Int, _ data: [UInt8], tree: Int = 1, status: Int = 0) -> [StreamStep] {
        let words = joined(none, B.le(0, 6), B.le(data.count, 2), B.le(59, 2), B.le(0, 10))
        return [
            ask(0x2E, id, tree: tree, joined(none, B.le(file, 2), B.le(offset, 4), B.le(4096, 2), B.le(0, 8))),
            answer(0x2E, id, status: status, tree: tree, words, data),
        ]
    }
    private func close(_ id: Int, file: Int, tree: Int = 1) -> [StreamStep] {
        [ask(0x04, id, tree: tree, joined(B.le(file, 2), B.le(0, 4))), answer(0x04, id, tree: tree)]
    }
    private func transact(_ command: UInt8, _ id: Int, setup: [Int], name: [UInt8], _ parameters: [UInt8], _ data: [UInt8], tree: Int = 1) -> StreamStep {
        let start = 32 + 1 + 28 + 2 * setup.count + 2 + name.count
        var words = joined(B.le(parameters.count, 2), B.le(data.count, 2), B.le(0, 14), B.le(parameters.count, 2), B.le(start, 2))
        words += joined(B.le(data.count, 2), B.le(start + parameters.count, 2), [UInt8(setup.count), 0])
        for word in setup { words += B.le(word, 2) }
        return ask(command, id, tree: tree, words, joined(name, parameters, data))
    }
    /// An answer of a transaction, which can be a part of `total` bytes.
    private func outcome(_ command: UInt8, _ id: Int, _ data: [UInt8], at place: Int = 0, total: Int? = nil, tree: Int = 1, status: Int = 0) -> StreamStep {
        let words = joined(
            B.le(0, 2), B.le(total ?? data.count, 2), B.le(0, 2), B.le(0, 2), B.le(55, 2), B.le(0, 2), B.le(data.count, 2), B.le(55, 2),
            B.le(place, 2), [0, 0])
        return answer(command, id, status: status, tree: tree, words, data)
    }
    private func run(port: UInt16 = 445, _ steps: [StreamStep]) -> [Transaction] {
        play({ SMB2ConnectionAnalyzer(connection: connection(port: port)) }, steps)
    }

    @Test("An old login in a chain with its share, and the files of the share")
    func files() throws {
        let words = joined(none, B.le(0, 10), B.le(24, 2), B.le(24, 2), B.le(0, 8))
        // 32 + 1 + 26 + 2 is odd, and 48 bytes of proofs leave it odd.
        var setup = body(words, joined([UInt8](repeating: 9, count: 48), [0], wide("ann"), wide("CORP"), wide("Windows"), wide("LM")))
        let place = 32 + setup.count
        setup.replaceSubrange(1..<5, with: joined([0x75, 0], B.le(place, 2)))
        let isOdd = (place + 12) % 2 == 1
        let chain = setup + body(joined(none, [0, 0, 1, 0]), joined([0], isOdd ? [0] : [], wide("\\\\FILES\\docs"), Array("?????\0".utf8)))
        let first = body([0x75, 0, 41, 0, 0, 0])
        let chained = first + body(joined(none, [0, 0]), joined(Array("A:\0".utf8), wide("NTFS")))

        let content = Array("The content of the file".utf8)
        var steps = negotiation(extended: false)
        steps += [smb(0x73, 2, tree: 0xFFFF, user: 0, chain), smb(0x73, 2, isAnswer: true, chained)]
        steps += create(3, "\\a\\b.txt", file: 0x4001, size: content.count) + read(4, file: 0x4001, at: 0, Array(content.prefix(10)))
        steps += read(5, file: 0x4001, at: 10, Array(content.dropFirst(10))) + close(6, file: 0x4001)
        steps += create(7, "\\new.txt", file: 0x4001) + write(8, file: 0x4001, at: 0, [1, 2, 3]) + close(9, file: 0x4001)
        steps += create(10, "\\secret", file: 0, status: 0xC000_0022)
        steps += [
            ask(0x06, 11, [6, 0], [4] + wide("\\old")), answer(0x06, 11),
            ask(0x07, 12, [6, 0], joined([4], wide("\\x"), [4, 0], wide("\\y"))), answer(0x07, 12),
            ask(0x71, 13, []), answer(0x71, 13), ask(0x2B, 14, [1, 0], [5]),
        ]
        let all = run(steps)
        #expect(
            all.map(\.query) == [
                "NEGOTIATE", "SESSION_SETUP_ANDX CORP\\ann", "TREE_CONNECT_ANDX \\\\FILES\\docs", "NT_CREATE_ANDX a\\b.txt", "READ_ANDX",
                "READ_ANDX", "CLOSE", "NT_CREATE_ANDX new.txt", "WRITE_ANDX", "CLOSE", "NT_CREATE_ANDX secret", "DELETE old", "RENAME x",
                "TREE_DISCONNECT", "ECHO",
            ])
        #expect(all.filter { $0.status != .ok }.map(\.response) == ["ERR (0xc0000022)", nil])
        #expect(all.allSatisfy { $0.type == "smb" && $0.bufferText(.smbVersion) == "SMB1" })
        #expect(all.dropFirst().allSatisfy { $0.bufferText(.ntlmUser) == "ann" && $0.bufferText(.smbDialect) == "NT LM 0.12" })
        #expect(all[3..<14].allSatisfy { $0.bufferText(.smbShare) == "\\\\FILES\\docs" })
        #expect(all[1].details.values["login"] == ["ntlm"])
        let (got, sent) = (try #require(all[6].files.first), try #require(all[9].files.first))
        #expect(got.name == "a\\b.txt" && got.totalBytes == content.count && got.missingBytes == nil)
        #expect(sent.name == "new.txt" && sent.totalBytes == 3)
        #expect(!got.fromClient && sent.fromClient)
        #expect(all[12].fact("previousName") == "x" && all[12].fact("name") == "y" && all[12].fact("action") == "rename")
        // No part of the proofs shows.
        #expect(!"\(all)".contains("9, 9, 9"))
    }

    @Test("A login with NTLM over a session of NetBIOS", arguments: [("ann", true), ("ann", false), ("", true)])
    func extendedLogin(user: String, isAccepted: Bool) {
        func setup(_ id: Int, _ token: [UInt8], user: Int) -> StreamStep {
            let words = joined(none, B.le(0, 10), B.le(token.count, 2), B.le(0, 8))
            return ask(0x73, id, tree: 0, user: user, words, joined(token, [0, 0, 0, 0]))
        }
        func reply(_ id: Int, _ token: [UInt8], status: Int) -> StreamStep {
            answer(0x73, id, status: status, tree: 0, joined(none, [0, 0], B.le(token.count, 2)), joined(token, [0, 0]))
        }
        let session: [StreamStep] = [
            (.clientToServer, joined([0x81, 0, 0, 68], [0x20], [UInt8](repeating: 0x43, count: 32), [0, 0x20], [UInt8](repeating: 0x41, count: 32), [0])),
            (.serverToClient, [0x82, 0, 0, 0]),
        ]
        let steps = session + negotiation(extended: true) + [
            setup(2, B.ntlmOffer, user: 0), reply(2, B.ntlmChallenge, status: 0xC000_0016), setup(3, B.ntlmProof(user), user: 100),
            isAccepted ? reply(3, [], status: 0) : answer(0x73, 3, status: 0xC000_006D, tree: 0),
        ]
        let all = play({ NetBIOSSessionAnalyzer(connection: connection(port: 139)) }, steps)
        let logins = all.filter { $0.type == "ntlm" }
        #expect(lines(logins) == [(user.isEmpty ? "anonymous" : "CORP\\ann") + (isAccepted ? " = accepted ok" : " = refused error")])
        #expect(logins.first?.details.values["carrier"] == ["smb"])
        let setups = all.filter { $0.query?.hasPrefix("SESSION_SETUP") == true }
        #expect(setups.map(\.status) == [.ok, isAccepted ? .ok : .error])
        #expect(setups.last?.details.values["login"] == (user.isEmpty ? ["ntlm", "anonymous"] : ["ntlm"]))
    }

    @Test("Calls in a pipe, by transactions, writes and reads, and an answer in parts")
    func pipes() {
        let bound = B.bound([(0, 0)], address: "\\PIPE\\srvsvc")
        let answer = B.answer(id: 2, [UInt8](repeating: 4, count: 200))
        var steps = connect(1, "\\\\FILES\\IPC$", tree: 2, service: "IPC") + create(2, "\\srvsvc", file: 0x4001, tree: 2)
        steps += write(3, file: 0x4001, at: 0, B.bind([(0, B.srvsvc)]), tree: 2) + read(4, file: 0x4001, at: 0, bound, tree: 2)
        steps += [
            transact(0x25, 5, setup: [0x26, 0x4001], name: joined([0], wide("\\PIPE\\")), [], B.call(15, id: 2), tree: 2),
            outcome(0x25, 5, Array(answer.prefix(150)), total: answer.count, tree: 2),
            outcome(0x25, 5, Array(answer.dropFirst(150)), at: 150, total: answer.count, tree: 2),
            transact(0x25, 6, setup: [0x26, 0x4001], name: joined([0], wide("\\PIPE\\")), [], B.call(16, id: 3), tree: 2),
            // The rest of the answer waits for a read.
            outcome(0x25, 6, Array(B.answer(id: 3).prefix(20)), tree: 2, status: 0x8000_0005),
        ]
        steps += read(7, file: 0x4001, at: 0, Array(B.answer(id: 3).dropFirst(20)), tree: 2) + close(8, file: 0x4001, tree: 2)
        let all = run(steps)
        let calls = all.filter { $0.type == "dcerpc" }
        #expect(
            lines(calls) == ["BIND srvsvc = accepted ok", "srvsvc NetrShareEnum = OK ok", "srvsvc NetrShareGetInfo = OK ok"])
        #expect(calls.allSatisfy { $0.details.values["pipe"] == ["srvsvc"] && $0.fact("namedPipe") == "\\PIPE\\srvsvc" })
        #expect(all.filter { $0.type == "smb" }.count == 8 && all.allSatisfy { $0.status == .ok && $0.files.isEmpty })
        #expect(all.first { $0.query?.hasPrefix("TRANSACTION") == true }?.details.values["function"]?.count == 1)
    }

    @Test("TRANSACTION2: a search, a question, a rename and a mark for deletion")
    func changes() {
        let empty: [UInt8] = [0, 0, 0]
        let name = B.utf16("c.txt")
        var steps = connect(1, "\\\\FILES\\docs", tree: 1) + create(2, "\\a.txt", file: 9)
        steps += [
            transact(0x32, 3, setup: [1], name: empty, joined(B.le(0, 12), wide("\\*")), []), outcome(0x32, 3, []),
            transact(0x32, 4, setup: [5], name: empty, joined(B.le(0x101, 2), B.le(0, 4), wide("\\gone")), []),
            self.answer(0x32, 4, status: 0xC000_0034),
            transact(0x32, 5, setup: [8], name: empty, joined(B.le(9, 2), B.le(1010, 2), [0, 0]), joined([1, 0, 0, 0], B.le(0, 4), B.le(name.count, 4), name)),
            outcome(0x32, 5, []),
            transact(0x32, 6, setup: [8], name: empty, joined(B.le(9, 2), B.le(0x102, 2), [0, 0]), [1]), outcome(0x32, 6, []),
        ]
        let all = run(steps + close(7, file: 9))
        #expect(
            lines(Array(all[2...])) == [
                "TRANSACTION2 FIND_FIRST2 * = OK (0x00000000) ok", "TRANSACTION2 QUERY_PATH_INFORMATION gone = ERR (0xc0000034) error",
                "TRANSACTION2 SET_FILE_INFORMATION = OK (0x00000000) ok", "TRANSACTION2 SET_FILE_INFORMATION = OK (0x00000000) ok",
                "CLOSE = OK (0x00000000) ok",
            ])
        #expect(all[4].fact("action") == "rename" && all[4].fact("previousName") == "a.txt" && all[4].fact("name") == "c.txt")
        #expect(all[5].fact("action") == "delete" && all[6].fact("name") == "c.txt")
    }

    @Test("A chain that fails, an error of DOS, and an answer without its command")
    func failures() {
        let setup = body(joined([0x75, 0, 63, 0], B.le(0, 10), [0, 0, 0, 0], B.le(0, 8)), [0, 0])
        let chain = setup + body(joined(none, [0, 0, 1, 0]), joined([0, 0], wide("\\\\F\\x"), Array("?????\0".utf8)))
        let all = run(
            [
                smb(0x73, 1, tree: 0xFFFF, user: 0, chain), smb(0x73, 1, isAnswer: true, status: 0x0005_0001, isDOS: true, [0, 0, 0]),
                answer(0x2E, 40), ask(0x2B, 3, [2, 0], [1]), answer(0x2B, 3, [1, 0], [1]), answer(0x2B, 3, [2, 0], [1]),
            ])
        #expect(all.map(\.status) == [.error, .error, .unmatched, .ok])
        #expect(all[0].response == "ERR (ERRDOS 5)" && all[0].details.values["dosError"] == ["ERRDOS 5"])
        #expect(all[1].query == "TREE_CONNECT_ANDX \\\\F\\x" && all[1].details.values["chain"] == ["not done"])
        let none = run([
            ask(0x72, 1, [], [2] + Array("PC NETWORK PROGRAM 1.0\0".utf8)), answer(0x72, 1, [0xFF, 0xFF]),
        ])
        #expect(none.map(\.status) == [.error] && none[0].details.values["error"] == ["no common dialect"])
    }

    @Test("What a session keeps has an end, and damaged bytes do no harm")
    func bounds() {
        var analyzer = SMB2ConnectionAnalyzer(connection: connection(port: 445))
        var count = 0
        for id in 0..<3000 { count += analyzer.handle(.data(.clientToServer, Data(ask(0x2B, id, [1, 0]).bytes)), at: .zero).count }
        #expect(count == 3000 - 512)

        var seed: UInt64 = 11
        func random() -> Int {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return Int(seed >> 40)
        }
        var good = negotiation(extended: false) + connect(2, "\\\\F\\IPC$", tree: 1, service: "IPC") + create(3, "\\srvsvc", file: 5)
        good += write(4, file: 5, at: 0, B.bind([(0, B.srvsvc)])) + read(5, file: 5, at: 0, B.bound([(0, 0)])) + close(6, file: 5)
        good += [transact(0x25, 7, setup: [0x26, 5], name: [0], [], B.call(1)), outcome(0x25, 7, B.answer())]
        for round in 0..<8000 {
            var step = good[round % good.count]
            for _ in 0..<(random() % 4) { step.bytes[4 + random() % (step.bytes.count - 4)] = UInt8(truncatingIfNeeded: random()) }
            _ = analyzer.handle(.data(step.side, Data(step.bytes)), at: .seconds(round))
            if round % 90 == 0 { _ = analyzer.handle(.gap(step.side, random() % 99), at: .seconds(round)) }
        }
        _ = analyzer.handle(.closed(.finished), at: .zero)
    }
}
