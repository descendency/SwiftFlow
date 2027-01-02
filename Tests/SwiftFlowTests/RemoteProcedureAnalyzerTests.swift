import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

@Suite("ONC RPC")
struct RemoteProcedureAnalyzerTests {
    // MARK: Messages

    private func words(_ values: Int...) -> [UInt8] {
        values.flatMap { value in [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: value >> $0) } }
    }
    private func text(_ value: String) -> [UInt8] {
        words(value.utf8.count) + Array(value.utf8) + [UInt8](repeating: 0, count: (4 - value.utf8.count % 4) % 4)
    }
    private func call(_ id: Int, _ program: Int, _ version: Int, _ procedure: Int, _ arguments: [UInt8] = []) -> [UInt8] {
        let system = words(1) + text("host") + words(1000, 100, 0)
        return words(id, 0, 2, program, version, procedure, 1, system.count) + system + words(0, 0) + arguments
    }
    private func reply(_ id: Int, _ results: [UInt8] = []) -> [UInt8] { words(id, 1, 0, 0, 0, 0) + results }
    private func record(_ message: [UInt8], isLast: Bool = true) -> [UInt8] {
        words(message.count | (isLast ? 1 << 31 : 0)) + message
    }
    private let handle: [UInt8] = [0, 0, 0, 4, 1, 2, 3, 4]
    private var attributes: [UInt8] { words(1, 1, 0o644, 1, 0, 0) + [UInt8](repeating: 0, count: 64) }

    private func play(port: UInt16 = 2049, _ steps: StreamStep...) -> [Transaction] {
        SwiftFlowTests.play({ RPCConnectionAnalyzer(connection: connection(port: port)) }, steps)
    }

    @Test("NFS 3 names the files of its handles, and answers come in any order")
    func nfs() {
        let other: [UInt8] = [0, 0, 0, 4, 9, 9, 9, 9]
        let lookup = call(1, 100_003, 3, 3, other + text("notes.txt"))
        let read = call(2, 100_003, 3, 6, handle + words(0, 4096, 5))
        let write = call(3, 100_003, 3, 7, handle + words(0, 0, 5, 2) + text("hello"))
        let found = reply(1, words(0) + handle + attributes + words(0))
        let contents = reply(2, words(0) + attributes + words(5, 1) + text("hello"))
        let transactions = play(
            (.clientToServer, record(lookup)), (.serverToClient, record(found)),
            (.clientToServer, record(read) + record(write)),
            (.serverToClient, record(reply(3, words(28, 0, 0))) + record(Array(contents.prefix(50)), isLast: false)),
            (.serverToClient, record(Array(contents.dropFirst(50)))))
        #expect(
            lines(transactions) == [
                "LOOKUP notes.txt = OK ok", "WRITE notes.txt 5 at 0 = NFS3ERR_NOSPC error", "READ notes.txt 5 at 4096 = 5 bytes ok",
            ])
        #expect(transactions.allSatisfy { $0.type == "nfs" && $0.bufferText(.rpcPath) == "notes.txt" })
        #expect(transactions[1].bufferText(.rpcUser) == "1000")
        #expect(transactions[1].bufferText(.rpcHost) == "host")
        #expect(transactions[1].details["stability"] == ["FILE_SYNC"])
        #expect(transactions[0].details["fileType"] == ["file"])
        #expect(transactions[2].bytesIn == contents.count + 8)
    }

    @Test("Port mapper, MOUNT, and a program without a reader")
    func others() {
        let transactions = play(
            port: 111,
            (.clientToServer, record(call(1, 100_000, 2, 3, words(100_005, 3, 6, 0)))), (.serverToClient, record(reply(1, words(20048)))),
            (.clientToServer, record(call(2, 100_000, 4, 3, words(100_232, 10) + text("udp") + text("") + text("")))),
            (.serverToClient, record(reply(2, text("")))),
            (.clientToServer, record(call(3, 100_000, 2, 4))),
            (.serverToClient, record(reply(3, words(1, 100_003, 3, 6, 2049, 0)))),
            (.clientToServer, record(call(4, 100_005, 3, 1, text("/home")))),
            (.serverToClient, record(reply(4, words(0) + handle + words(2, 1, 390_003)))),
            (.clientToServer, record(call(5, 100_005, 3, 1, text("/root")))), (.serverToClient, record(reply(5, words(13)))),
            (.clientToServer, record(call(6, 100_021, 4, 2, []))), (.serverToClient, record(words(6, 1, 0, 0, 0, 2, 1, 3))),
            (.clientToServer, record(call(7, 100_021, 4, 0))), (.serverToClient, record(words(7, 1, 1, 1, 5))),
            (.clientToServer, record(call(8, 100_005, 3, 5))))
        #expect(
            lines(transactions) == [
                "GETPORT mountd v3 tcp = 20048 ok", "GETADDR sadmind v10 udp = not registered error", "DUMP = 1 service ok",
                "MNT /home = OK ok", "MNT /root = MNT3ERR_ACCES error", "nlockmgr v4 PROCEDURE_2 = PROG_MISMATCH 1-3 error",
                "nlockmgr v4 NULL = AUTH_TOOWEAK error", "EXPORT = - unanswered",
            ])
        #expect(transactions.map(\.type) == ["portmapper", "portmapper", "portmapper", "mount", "mount", "rpc", "rpc", "mount"])
        #expect(transactions[2].details["service"] == ["nfs v3 tcp 2049"])
        #expect(transactions[3].details["flavor"] == ["AUTH_SYS", "krb5"])
    }

    @Test("NFS 2 and 4, and arguments under a checksum or a cipher")
    func versions() {
        let fixed = [UInt8](repeating: 1, count: 32)
        let compound = text("") + words(1, 4, 22) + handle + words(15) + text("docs") + words(15) + text("a.txt") + words(10)
        func sealed(_ id: Int, _ service: Int, _ arguments: [UInt8]) -> [UInt8] {
            let content = words(1, 0, 5, service) + text("ctx")
            return words(id, 0, 2, 100_003, 3, 3, 6, content.count) + content + words(6, 0) + arguments
        }
        let arguments = handle + text("b.txt")
        let transactions = play(
            (.clientToServer, record(call(1, 100_003, 2, 4, fixed + text("old.txt")))), (.serverToClient, record(reply(1, words(2)))),
            (.clientToServer, record(call(2, 100_003, 4, 1, compound))),
            (.serverToClient, record(reply(2, words(2) + text("") + words(2)))),
            (.clientToServer, record(sealed(3, 2, words(arguments.count + 4, 5) + arguments + text("sum")))),
            (.serverToClient, record(reply(3, words(8, 5, 2) + text("sum")))),
            (.clientToServer, record(sealed(4, 3, text("secret")))), (.serverToClient, record(reply(4, text("secret")))))
        #expect(
            lines(transactions) == [
                "LOOKUP old.txt = NFSERR_NOENT error", "COMPOUND LOOKUP LOOKUP docs/a.txt = NFS4ERR_NOENT error",
                "LOOKUP b.txt = NFS3ERR_NOENT error", "LOOKUP = OK ok",
            ])
        #expect(transactions[1].details["operation"] == ["PUTFH", "LOOKUP", "GETFH"])
        #expect(transactions[3].details["protection"] == ["privacy"])
    }

    @Test("A long message keeps its start, and a gap inside it harms nothing else")
    func longMessage() {
        let size = 300_000
        let write = call(1, 100_003, 3, 7, handle + words(0, 0, size, 0, size)) + [UInt8](repeating: 7, count: size)
        let next = record(call(2, 100_003, 3, 0))
        var analyzer = RPCConnectionAnalyzer(connection: connection(port: 2049))
        let bytes = Data(record(write))
        for start in stride(from: 0, to: 100_000, by: 1000) {
            _ = analyzer.handle(.data(.clientToServer, bytes[start..<start + 1000]), at: .zero)
        }
        _ = analyzer.handle(.gap(.clientToServer, 100_000), at: .zero)
        _ = analyzer.handle(.data(.clientToServer, bytes[200_000...]), at: .zero)
        _ = analyzer.handle(.data(.clientToServer, Data(next)), at: .seconds(1))
        let out = analyzer.handle(.closed(.finished), at: .zero)
        #expect(lines(out) == ["WRITE \(size) at 0 = - unanswered", "NULL = - unanswered"])
        #expect(out.first?.bytesOut == bytes.count)

        // A gap that ends in an unknown place: the next message that starts a segment counts.
        var lost = RPCConnectionAnalyzer(connection: connection(port: 2049))
        _ = lost.handle(.gap(.clientToServer, 10), at: .zero)
        _ = lost.handle(.data(.clientToServer, Data(repeating: 1, count: 90)), at: .zero)
        _ = lost.handle(.data(.clientToServer, Data(next)), at: .zero)
        #expect(lost.handle(.closed(.finished), at: .zero).count == 1)
    }

    @Test("The first call is recognized on any port")
    func content() {
        #expect(RPCConnectionAnalyzer.claims(Data(record(call(1, 100_005, 3, 1, text("/home"))))))
        #expect(!RPCConnectionAnalyzer.claims(Data(record(reply(1)))))
        #expect(!RPCConnectionAnalyzer.claims(Data("GET / HTTP/1.1\r\nHost: example.test\r\n\r\n".utf8)))
    }

    // MARK: Datagrams

    @Test("Datagrams on any port, copies, and replies without a call")
    func datagrams() async throws {
        func frame(_ payload: [UInt8], _ sourcePort: UInt16, _ port: UInt16, isReply: Bool = false) -> [UInt8] {
            func be(_ value: Int) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
            let udp = joined(be(Int(sourcePort)), be(Int(port)), be(payload.count + 8), [0, 0], payload)
            let (a, b): ([UInt8], [UInt8]) = ([10, 0, 0, 2], [10, 0, 0, 9])
            var ip: [UInt8] = joined(
                [0x45, 0], be(udp.count + 20), [0, 0, 0x40, 0, 64, 17, 0, 0], (isReply ? b + a : a + b))
            ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
            return [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + udp
        }
        let mount = call(7, 100_005, 1, 1, text("/home"))
        let mounted = reply(7, words(0) + [UInt8](repeating: 5, count: 32))
        let frames = [
            frame(call(6, 100_000, 2, 3, words(100_005, 1, 17, 0)), 700, 111), frame(reply(6, words(635)), 111, 700, isReply: true),
            frame(mount, 701, 635), frame(mount, 701, 635), frame(mounted, 635, 701, isReply: true),
            frame(mounted, 635, 701, isReply: true),
            // Nobody asked for these.
            frame(reply(9), 635, 702, isReply: true), frame(reply(9, words(0)), 111, 703, isReply: true),
        ]
        final class Box: @unchecked Sendable {
            var transactions: [Transaction] = []
            var services: [String?] = []
        }
        let box = Box()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let transaction, _): box.transactions.append(transaction)
            case .flow(let flow): box.services.append(flow.service)
            default: break
            }
        }
        let engine = FlowEngine(analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false))
        _ = try await engine.run(replay(frames), bus: bus)
        #expect(
            lines(box.transactions) == ["GETPORT mountd v1 udp = 635 ok", "MNT /home = OK ok", "- = OK unmatched"])
        #expect(box.transactions[1].bytesOut == 2 * (mount.count + 42))
        #expect(box.transactions.allSatisfy { $0.uid != nil })
        #expect(Set(box.services) == ["portmapper", "mount", nil])
    }

    @Test("Random bytes")
    func random() {
        var state: UInt64 = 5
        func next() -> UInt8 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return UInt8(truncatingIfNeeded: state >> 40)
        }
        for round in 0..<3000 {
            let program = [100_000, 100_003, 100_005][round % 3]
            var bytes = record(call(1, program, 1 + round % 4, round % 23, handle + text("name") + words(1, 2, 3, 4, 5)))
            var answer = record(reply(1, words(0, 1) + handle + attributes + words(1, 2, 3)))
            for _ in 0..<(round % 5) {
                bytes[Int(next()) % bytes.count] = next()
                answer[Int(next()) % answer.count] = next()
            }
            var analyzer = RPCConnectionAnalyzer(connection: connection(port: 2049))
            _ = analyzer.handle(.data(.clientToServer, Data(bytes)), at: .zero)
            _ = analyzer.handle(.data(.serverToClient, Data(answer)), at: .zero)
            _ = analyzer.handle(.gap(.clientToServer, 3), at: .zero)
            _ = analyzer.handle(.data(.clientToServer, Data(bytes)), at: .zero)
            _ = analyzer.handle(.closed(.finished), at: .zero)
        }
    }
}
