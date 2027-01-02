import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlow
@testable import SwiftFlowCore

@Suite("DNP3")
struct DNP3AnalyzerTests {
    private static let master = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152)
    private static let station = FlowEndpoint(address: IPAddress("10.0.0.9")!, port: 20000)
    private typealias Step = (side: StreamDirection, bytes: [UInt8])

    /// The frames of a message between the stations 1 and 10, with `size` bytes in each.
    private func frames(_ hex: String, fromMaster: Bool = true, size: Int = 249, to address: UInt16 = 10) -> [UInt8] {
        func sealed(_ block: [UInt8]) -> [UInt8] {
            let sum = DNP3Frame.checksum(Data(block))
            return block + [UInt8(sum & 0xff), UInt8(sum >> 8)]
        }
        func le(_ value: UInt16) -> [UInt8] { [UInt8(value & 0xff), UInt8(value >> 8)] }
        let bytes = HexText.bytes(hex)
        let starts = Array(stride(from: 0, to: max(1, bytes.count), by: size))
        return starts.enumerated().flatMap { number, start in
            let marks: UInt8 = (number == 0 ? 0x40 : 0) | (number == starts.count - 1 ? 0x80 : 0)
            let data = [marks | UInt8(number)] + bytes[start..<min(start + size, bytes.count)]
            let (to, from) = fromMaster ? (address, 1) : (1, address)
            var frame = sealed([5, 0x64, UInt8(data.count + 5), fromMaster ? 0xc4 : 0x44] + le(to) + le(from))
            for start in stride(from: 0, to: data.count, by: 16) { frame += sealed(Array(data[start..<min(start + 16, data.count)])) }
            return frame
        }
    }
    private func ask(_ hex: String, size: Int = 249) -> Step { (.clientToServer, frames(hex, size: size)) }
    private func tell(_ hex: String, size: Int = 249) -> Step { (.serverToClient, frames(hex, fromMaster: false, size: size)) }

    private func summary(_ list: [Transaction]) -> [String] {
        list.map { "\($0.query ?? "-") = \($0.response ?? "-") \($0.status.rawValue)" + ($0.isMinor ? " minor" : "") }
    }

    /// Plays the steps whole, then in pieces, which must not matter.
    private func play(_ steps: [Step], every seconds: Int = 1) -> [Transaction] {
        func once(_ size: Int) -> [Transaction] {
            var analyzer = DNP3ConnectionAnalyzer(connection: TCPConnectionID(client: Self.master, server: Self.station))
            var out: [Transaction] = []
            for (index, step) in steps.enumerated() {
                for start in stride(from: 0, to: step.bytes.count, by: size) {
                    let piece = Data(step.bytes[start..<min(start + size, step.bytes.count)])
                    out += analyzer.handle(.data(step.side, piece), at: .seconds(index * seconds))
                }
            }
            return out + analyzer.handle(.closed(.finished), at: .seconds(steps.count * seconds))
        }
        let whole = once(.max)
        for size in [1, 3, 40] { #expect(summary(once(size)) == summary(whole), "pieces of \(size)") }
        return whole
    }

    @Test("Requests, answers in parts, confirmations and reports")
    func exchange() throws {
        let list = play([
            tell("f0 82 9000"), ask("d0 00"),
            ask("c1 01 3c0206 3c0106"),
            tell("a1 81 0200 1e02000001 010a00 010b00", size: 6), ask("c1 00"), tell("42 81 0000 01020000 00 81"),
            ask("c2 01 1e0206"),
        ])
        #expect(
            summary(list) == [
                "UNSOLICITED_RESPONSE outstation 10 = - ok", "CONFIRM outstation 10 = - ok minor",
                "CONFIRM outstation 10 = - ok minor", "READ outstation 10 = OK ok", "READ outstation 10 = - unanswered",
            ])
        let read = try #require(list.dropFirst(3).first)
        #expect(read.client == Self.master && read.latency == .seconds(3))
        #expect(read.details["object"] == ["60:2", "60:1", "30:2", "1:2"])
        #expect(read.details["indication"] == ["CLASS_1_EVENTS"])
        #expect(read.bufferText(.dnp3Function) == "READ" && read.bufferText(.dnp3Outstation) == "10")
        #expect(read.facts.map { $0["lastRequest"] } == [nil, "READ", "CONFIRM"])
        #expect(read.facts.map { $0["indications"] } == [nil, "512", "0"])
        #expect(list[0].details["indication"] == ["NEED_TIME", "DEVICE_RESTART"] && list[0].client == Self.master)
    }

    @Test("A command that a device selects, does or refuses")
    func commands() {
        let relay = "0c01 17 01 05 41 01 64000000 64000000"
        let list = play([
            ask("c1 03 \(relay) 00"), tell("c1 81 0000 \(relay) 00"),
            ask("c2 04 \(relay) 00"), tell("c2 81 0000 \(relay) 02"),
            ask("c3 06 2902 17 01 03 0700 00"), ask("c4 0d"), tell("c4 81 0001"),
        ])
        #expect(
            summary(list) == [
                "SELECT outstation 10 = OK ok", "OPERATE outstation 10 = NO_SELECT error",
                "DIRECT_OPERATE_NR outstation 10 = - ok", "COLD_RESTART outstation 10 = NO_FUNC_CODE_SUPPORT error",
            ])
        #expect(list[0].details["command"] == ["5 CLOSE_PULSE_ON"] && list[2].details["command"] == ["3 7"])
    }

    @Test("Files never show the password of their login")
    func files() {
        let list = play([
            ask("c1 1d 4602 5b 01 1100 0c00 0300 0f00 0200 00000000 626f62 7077"),
            tell("c1 81 0000 4602 5b 01 0c00 0c00 0000 0c00 0000 09000000"),
            ask("c2 19 4603 5b 01 1e00 1a00 0400 000000000000 0000 09000000 10000000 0100 0004 0000 612e7478"),
        ])
        let missing = play([
            ask("c1 1b 4603 5b 01 1e00 1a00 0400 000000000000 0000 09000000 00000000 0000 0004 0000 612e7478"),
            tell("c1 81 0000 4604 5b 01 0d00 00000000 00000000 0004 0000 03"),
        ])
        #expect(summary(missing) == ["DELETE_FILE outstation 10 = FILE_NOT_FOUND error"])
        #expect(list[0].details["user"] == ["bob"] && list[1].details["file"] == ["a.tx"])
        #expect(list.allSatisfy { !"\($0)".contains("pw") })
    }

    @Test("Lost answers, repeated requests and challenges")
    func disorder() {
        let list = play([
            ask("c1 01 3c0206"), ask("c1 01 3c0206"), tell("c1 81 0000"),
            ask("c2 01 3c0206"), ask("c3 01 3c0206"), tell("c2 81 0000"), tell("c3 81 0000"),
            ask("c4 04 0c0100"), tell("c4 83 0000 7801 5b01 0100 00"), ask("c4 20 7802 5b01 0100 00"), tell("c4 81 0000"),
            tell("c9 81 0000"),
            ask("c5 04 0c0100"), tell("c5 83 0000 7801 5b01 0100 00"), ask("c5 20 7802 5b01 0100 00"),
            tell("c5 83 0000 7807 5b01 0f00 01000000 0100 0200 01 000000000000"),
        ])
        #expect(
            summary(list) == [
                "READ outstation 10 = OK ok", "READ outstation 10 = - unanswered", "- = OK unmatched",
                "READ outstation 10 = OK ok", "OPERATE outstation 10 = OK ok", "- = OK unmatched",
                "OPERATE outstation 10 = AUTHENTICATION_FAILED error",
            ])
        #expect(list[0].facts.count == 2)
        #expect(list[0].bytesOut == 2 * frames("c1 01 3c0206").count)
        #expect(list[4].latency == .seconds(3))
        // Nobody answers a request to all stations, and a silent device gets 30 seconds.
        let other = play([(.clientToServer, frames("c1 02 3201 07 01 000000000000", to: 0xffff)), ask("c2 01 3c0206"), ask("c3 00")], every: 31)
        #expect(
            summary(other) == [
                "WRITE outstation 65535 = - ok", "READ outstation 10 = - unanswered", "CONFIRM outstation 10 = - ok minor",
            ])
    }

    @Test("Damage and gaps lose only what they touch, and other bytes are skipped")
    func damage() {
        var broken = ask("c1 01 3c0206 3c0306 3c0406 3c0106")
        broken.bytes[20] ^= 1
        #expect(summary(play([broken, ask("c2 01 3c0206"), tell("c2 81 0000")])) == ["READ outstation 10 = OK ok"])
        let link: Step = (.clientToServer, [5, 0x64, 5, 0xc9, 10, 0, 1, 0] + {
            let sum = DNP3Frame.checksum(Data([5, 0x64, 5, 0xc9, 10, 0, 1, 0]))
            return [UInt8(sum & 0xff), UInt8(sum >> 8)]
        }())
        #expect(
            summary(play([(.clientToServer, [1, 5, 5, 0x64, 9] + ask("c2 0d").bytes), link])) == [
                "REQUEST_LINK_STATUS outstation 10 = - ok minor", "COLD_RESTART outstation 10 = - unanswered",
            ])
        var analyzer = DNP3ConnectionAnalyzer(connection: TCPConnectionID(client: Self.master, server: Self.station))
        let long = ask("c1 02 6e0a 00 00 03" + String(repeating: "41", count: 40), size: 20).bytes
        var out = analyzer.handle(.data(.clientToServer, Data(long.prefix(50))), at: .zero)
        out += analyzer.handle(.gap(.clientToServer, 9), at: .zero)
        out += analyzer.handle(.data(.clientToServer, Data(long.suffix(20) + ask("c2 0e").bytes)), at: .zero)
        out += analyzer.handle(.closed(.finished), at: .zero)
        #expect(summary(out) == ["WARM_RESTART outstation 10 = - unanswered"])
    }

    @Test("Only so many stations of one connection wait for answers")
    func limit() {
        let steps = (0..<300).map { (StreamDirection.clientToServer, frames("c1 01 3c0206", to: UInt16($0))) }
        var analyzer = DNP3ConnectionAnalyzer(connection: TCPConnectionID(client: Self.master, server: Self.station))
        let early = steps.flatMap { analyzer.handle(.data($0.0, Data($0.1)), at: .zero) }
        #expect(early.count == 300 - 256)
        #expect(analyzer.handle(.closed(.finished), at: .zero).count == 256)
    }

    @Test("DNP3 is found on other ports by its first header")
    func content() {
        let ask = Data(ask("c1 01 3c0206").bytes)
        #expect(DNP3ConnectionAnalyzer.matchesContent(ask) && DNP3ConnectionAnalyzer.claims(ask))
        #expect(!DNP3ConnectionAnalyzer.matchesContent(ask.prefix(9)))
        #expect(!DNP3ConnectionAnalyzer.matchesContent(Data([5, 0x64] + [UInt8](repeating: 0, count: 30))))
    }

    @Test("DNP3 over UDP on any port, with workers too", arguments: [0, 2])
    func datagrams(workers: Int) async throws {
        func frame(_ payload: [UInt8], fromMaster: Bool, _ port: Int) -> [UInt8] {
            func be(_ value: Int) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
            let udp = joined(
                (fromMaster ? be(5000) + be(port) : be(port) + be(5000)), be(payload.count + 8), [0, 0], payload)
            let (a, b): ([UInt8], [UInt8]) = fromMaster ? ([10, 0, 0, 2], [10, 0, 0, 9]) : ([10, 0, 0, 9], [10, 0, 0, 2])
            var ip: [UInt8] = joined([0x45, 0], be(udp.count + 20), [0, 0, 0x40, 0, 64, 17, 0, 0], a, b)
            ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
            return [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + udp
        }
        final class Box: @unchecked Sendable {
            var transactions: [Transaction] = []
            var flows: [SwiftFlowCore.Flow] = []
        }
        let box = Box()
        var bus = FlowEventBus()
        bus.subscribe { event in
            switch event {
            case .transaction(let transaction, _): box.transactions.append(transaction)
            case .flow(let flow): box.flows.append(flow)
            default: break
            }
        }
        let packets = [20000, 20001].flatMap { port in
            [
                frame(ask("c1 01 3c0206").bytes, fromMaster: true, port),
                frame(tell("c1 81 0000").bytes, fromMaster: false, port),
                frame(ask("c2 0d").bytes, fromMaster: true, port),
            ]
        }
        let engine = FlowEngine(analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false))
        if workers == 0 {
            _ = try await engine.run(replay(packets, every: 1), bus: bus)
        } else {
            _ = try await engine.runParallel(replay(packets, every: 1), bus: bus, workers: workers)
        }
        let read = "READ outstation 10 = OK ok", restart = "COLD_RESTART outstation 10 = - unanswered"
        #expect(summary(box.transactions).sorted() == [restart, restart, read, read])
        #expect(box.transactions.allSatisfy { $0.uid != nil && $0.transport == .udp })
        #expect(box.flows.map(\.service) == ["dnp3", "dnp3"])
    }
}

/// Bytes from hexadecimal digits with spaces.
enum HexText {
    static func bytes(_ text: String) -> [UInt8] {
        let digits = text.filter { $0 != " " }.compactMap(\.hexDigitValue)
        return stride(from: 0, to: digits.count - 1, by: 2).map { UInt8(digits[$0] << 4 | digits[$0 + 1]) }
    }
}
