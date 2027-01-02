import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

@Suite("Files that are moved in parts")
struct MovedFileTests {
    private static func hash(_ bytes: [UInt8]) -> String {
        SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }

    /// A small generator, so that a failure can be repeated.
    private struct Numbers: RandomNumberGenerator {
        var state: UInt64
        mutating func next() -> UInt64 {
            state = state &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return state ^ state >> 29
        }
    }

    @Test("Random parts give the hash and the size that a plain copy has", arguments: [false, true])
    func random(fromClient: Bool) {
        var numbers = Numbers(state: 7)
        for round in 0..<300 {
            let length = Int.random(in: 1...3000, using: &numbers)
            let source = (0..<length).map { _ in UInt8.random(in: 0...255, using: &numbers) }
            var content = [UInt8?](repeating: nil, count: length)
            var assembler = FileAssembler(fileOptions: false, fromClient: fromClient)
            let all = 1 << 20
            var room = all
            var told = 0
            for _ in 0..<Int.random(in: 1...40, using: &numbers) {
                let start = Int.random(in: 0..<length, using: &numbers)
                let end = min(length, start + Int.random(in: 1...400, using: &numbers))
                switch fromClient ? Int.random(in: 0..<12, using: &numbers) : 2 {
                case 0:
                    // The server refuses a part that was never written before.
                    guard content[start..<end].allSatisfy({ $0 == nil }) else { continue }
                    assembler.add(Data(source[start..<end]), at: UInt64(start), room: &room)
                    assembler.fail(UInt64(start), end - start, &room)
                case 1:
                    assembler.setSize(UInt64(start), &room)
                    told = start
                    for place in start..<length { content[place] = nil }
                default:
                    // Writing may change what is there.
                    let change: UInt8 = fromClient ? UInt8.random(in: 0...1, using: &numbers) : 0
                    let part = source[start..<end].map { $0 ^ change }
                    assembler.add(Data(part), at: UInt64(start), room: &room)
                    for (place, byte) in zip(start..<end, part) { content[place] = byte }
                }
            }
            if !fromClient {
                assembler.expect(UInt64(length))
                told = length
            }
            let moved = content.compactMap { $0 }.count
            let total = max(told, (content.lastIndex { $0 != nil } ?? -1) + 1)
            let file = assembler.finalize(source: "TEST")
            if moved == 0 {
                #expect(file == nil, "\(round)")
            } else {
                #expect(file?.totalBytes == total, "\(round)")
                #expect(file?.missingBytes == (total == moved ? nil : total - moved), "\(round)")
                let whole = content.prefix(total).compactMap { $0 }
                #expect(file?.sha256 == (total == moved ? Self.hash(whole) : ""), "\(round)")
            }
            assembler.release(&room)
            #expect(room == all, "\(round)")
        }
    }

    @Test("A large file is hashed without being kept, unless its start changes")
    func large() {
        let block = Data((0..<(1 << 20)).map { UInt8(truncatingIfNeeded: $0 >> 3) })
        func run(_ places: [Int], room: inout Int) -> FileObject? {
            var assembler = FileAssembler(fileOptions: false, fromClient: true)
            for place in places { assembler.add(block, at: UInt64(place << 20), room: &room) }
            return assembler.finalize(source: "TEST")
        }
        let whole = Self.hash([UInt8]((0..<8).flatMap { _ in block }))
        var room = 16 << 20
        #expect(run(Array(0..<8), room: &room)?.sha256 == whole)
        #expect(room == 16 << 20)
        #expect(run([7, 2, 1, 0, 3, 5, 4, 6], room: &room)?.sha256 == whole)
        #expect(room == 16 << 20)
        // After the limit, nobody knows the old bytes anymore.
        let changed = run(Array(0..<8) + [0], room: &room)
        #expect(changed?.sha256 == "" && changed?.totalBytes == 8 << 20 && changed?.missingBytes == nil)
        // Too little room for what is out of order. The size is known anyway.
        room = 3 << 20
        let scattered = run([7, 6, 5, 4, 3, 2, 1, 0], room: &room)
        #expect(scattered?.sha256 == "" && scattered?.totalBytes == 8 << 20 && scattered?.missingBytes == nil)
        #expect(room == 3 << 20)
    }

    @Test("Places that no file has")
    func places() {
        var room = 1 << 20
        for fromClient in [false, true] {
            var assembler = FileAssembler(fileOptions: false, fromClient: fromClient)
            assembler.add(Data([1, 2]), at: .max - 1, room: &room)
            assembler.add(Data([1]), at: .max, room: &room)
            assembler.add(Data([1, 2]), at: .max - 2, room: &room)
            assembler.fail(.max, 7, &room)
            assembler.setSize(.max, &room)
            _ = assembler.finalize(source: "TEST")
        }
    }

    @Test("Each connection reports what the generator moved", arguments: [0, 3])
    func connections(workers: Int) async throws {
        let traffic = try GeneratedTraffic("moved")
        let found = try await traffic.run(traffic.secrets, workers: workers)
        for connection in traffic.connections {
            #expect(found.lines(connection.clientPort) == connection.lines(opened: true), "\(connection.name)")
            let files = (found.transactions[connection.clientPort] ?? []).flatMap(\.files).map { file in
                let size = file.missingBytes.map { "\(file.totalBytes - $0)/" } ?? ""
                return "\(file.sha256.isEmpty ? "-" : file.sha256) \(size)\(file.totalBytes) \(file.name ?? "")"
            }
            let wanted = (connection.decrypted ?? connection.transactions).flatMap { item in
                ["sent_file", "received_file"].compactMap { item.fields?[$0] }
            }
            #expect(files == wanted, "\(connection.name)")
            #expect(files.isEmpty == (connection.name == "pipe.messages"))
        }
    }
}
