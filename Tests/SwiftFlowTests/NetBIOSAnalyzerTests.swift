import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

/// Runs Ethernet frames with UDP datagrams, each from and to an address in 10.0.0.0/24, through the engine.
func datagramRun(_ datagrams: [(from: UInt8, UInt16, to: UInt8, UInt16, [UInt8])]) async throws -> (
    transactions: [Transaction], services: [String?]
) {
    func be(_ value: Int) -> [UInt8] { [UInt8(value >> 8), UInt8(value & 0xFF)] }
    let frames = datagrams.map { item -> [UInt8] in
        let udp = joined(be(Int(item.1)), be(Int(item.3)), be(item.4.count + 8), [0, 0], item.4)
        var ip: [UInt8] = joined(
            [0x45, 0], be(udp.count + 20), [0, 0, 0x40, 0, 64, 17, 0, 0, 10, 0, 0, item.from, 10, 0, 0, item.to])
        ip.replaceSubrange(10..<12, with: be(Int(PcapFixture.internetChecksum16(ip))))
        return [2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2, 8, 0] + ip + udp
    }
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
    _ = try await FlowEngine(analyzers: AnalyzerRegistry(), configuration: .init(packetEvents: false)).run(replay(frames), bus: bus)
    return (box.transactions, box.services)
}

func field(_ transaction: Transaction?, _ name: TransactionField) -> String? {
    transaction?.buffers[name].map { String(decoding: $0, as: UTF8.self) }
}

@Suite("NetBIOS and NCP")
struct NetBIOSAnalyzerTests {
    private func name(_ text: String, _ suffix: UInt8) -> [UInt8] {
        let bytes = joined(Array(text.utf8), [UInt8](repeating: 0x20, count: 15 - text.utf8.count), [suffix])
        let encoded: [UInt8] = bytes.flatMap { (byte: UInt8) -> [UInt8] in [0x41 + byte >> 4, 0x41 + byte & 15] }
        return joined([32], encoded, [0])
    }
    private func query(_ id: UInt8, _ encoded: [UInt8], type: UInt8 = 32, flags: [UInt8] = [1, 0x10]) -> [UInt8] {
        joined([0, id], flags, [0, 1, 0, 0, 0, 0, 0, 0], encoded, [0, type, 0, 1])
    }
    private func answer(_ id: UInt8, _ encoded: [UInt8], type: UInt8 = 32, flags: [UInt8] = [0x85, 0], _ data: [UInt8]) -> [UInt8] {
        joined(
            [0, id], flags, [0, 0, 0, 1, 0, 0, 0, 0], encoded, [0, type, 0, 1, 0, 0, 1, 0x2C, 0, UInt8(data.count)],
            data)
    }

    @Test("A broadcast is answered by the owner of the name")
    func names() async throws {
        let (files, printer) = (name("FILES", 0x20), name("PRINTER", 0x20))
        let status: [UInt8] = joined(
            [2], Array("FILES          ".utf8), [0x20, 4, 0], Array("WORKGROUP      ".utf8),
            [0, 0x84, 0, 2, 0, 0, 0, 0, 9])
        let (transactions, services) = try await datagramRun([
            (2, 137, 255, 137, query(1, files)), (2, 137, 255, 137, query(1, files)),
            (9, 137, 2, 137, answer(1, files, [0, 0, 10, 0, 0, 9])),
            // A server of names asks for more time, and says no.
            (2, 137, 5, 137, query(2, printer, flags: [1, 0])),
            (5, 137, 2, 137, answer(2, printer, flags: [0xBC, 0], [0x29, 0])),
            (5, 137, 2, 137, answer(2, printer, type: 10, flags: [0x85, 0x83], [])),
            (2, 137, 9, 137, query(3, name("*", 0), type: 33, flags: [0, 0])),
            (9, 137, 2, 137, answer(3, name("*", 0), type: 33, flags: [0x84, 0], status)),
            // A host takes a name, and nobody objects.
            (2, 137, 255, 137, [0, 4, 0x29, 0x10, 0, 1, 0, 0, 0, 0, 0, 1] + name("PC", 0) + [0, 32, 0, 1, 0xC0, 12, 0, 32, 0, 1, 0, 0, 0, 0, 0, 6, 0, 0, 10, 0, 0, 2]),
        ])
        #expect(
            lines(transactions) == [
                "NB FILES<20> = NOERROR, 1 answer(s) ok", "NB PRINTER<20> = NXDOMAIN, 0 answer(s) error",
                "NBSTAT *<00> = NOERROR, 2 answer(s) ok", "NB PC<00> = - unanswered",
            ])
        #expect(transactions.allSatisfy { $0.type == "dns" && $0.uid != nil })
        #expect(transactions[0].server.address.description == "10.0.0.255")
        #expect(transactions[0].details["answeredBy"] == ["10.0.0.9"])
        #expect(transactions[0].dnsAnswers.map(\.rdata) == ["10.0.0.9"])
        #expect(transactions[2].dnsAnswers.map(\.rdata) == ["FILES<20>", "WORKGROUP<00>"])
        #expect(transactions[2].details["hardware"] == ["02:00:00:00:00:09"])
        #expect(transactions[3].details["opcode"] == ["registration"])
        #expect(transactions[3].details["address"] == ["10.0.0.2"])
        #expect(transactions[3].dnsHeader?.opcode == 5)
        #expect(Set(services) == ["dns"])
    }

    @Test("An announcement of a host, an error, and what is not NetBIOS")
    func datagrams() async throws {
        func little(_ value: Int) -> [UInt8] { [UInt8(value & 0xFF), UInt8(value >> 8)] }
        let host: [UInt8] =
            joined(
                [15, 0, 0x60, 0xEA, 0, 0], Array("FILES".utf8), [UInt8](repeating: 0, count: 11),
                [6, 1, 3, 0x90, 0x80, 0, 15, 1, 0x55, 0xAA], Array("File server\0".utf8))
        var content: [UInt8] = joined(
            [0xFF, 0x53, 0x4D, 0x42, 0x25], [UInt8](repeating: 0, count: 27), [17], little(0), little(host.count))
        content += joined(
            [UInt8](repeating: 0, count: 18), little(host.count), little(86), [3, 0, 1, 0, 1, 0, 2, 0],
            little(17 + host.count))
        content += Array("\\MAILSLOT\\BROWSE\0".utf8) + host
        let names = name("FILES", 0x20) + name("WORKGROUP", 0x1E)
        let datagram: [UInt8] = [0x11, 0x0A, 0, 1, 10, 0, 0, 9, 0, 138, 0, UInt8(names.count + content.count), 0, 0] + names + content
        let (transactions, services) = try await datagramRun([
            (9, 138, 255, 138, datagram), (2, 138, 9, 138, [0x13, 0, 0, 1, 10, 0, 0, 2, 0, 138, 0x82]), (3, 138, 9, 138, Array("hello".utf8)),
        ])
        #expect(lines(transactions) == ["GROUP_DATAGRAM WORKGROUP<1e> = - ok", "ERROR = - error"])
        #expect(transactions[0].details["browser"] == ["local-master-announcement"])
        #expect(transactions[0].details["comment"] == ["File server"])
        #expect(field(transactions[0], .netbiosSource) == "FILES<20>")
        #expect(transactions[1].details["error"] == ["destination name not present"])
        #expect(services.filter { $0 == "netbios" }.count == 2)
    }

    private func session(_ steps: StreamStep...) -> [Transaction] {
        play({ NetBIOSSessionAnalyzer(connection: connection(port: 139)) }, steps)
    }

    @Test("Sessions, and SMB in them")
    func sessions() {
        let request: StreamStep = (.clientToServer, [0x81, 0, 0, 68] + name("FILES", 0x20) + name("PC", 0))
        #expect(lines(session(request, (.serverToClient, [0x83, 0, 0, 1, 0x82]))) == ["SESSION FILES<20> = refused: called name not present error"])
        #expect(lines(session(request)) == ["SESSION FILES<20> = - unanswered"])
        #expect(session((.clientToServer, Array("GET / HTTP/1.0".utf8))).isEmpty)

        // An echo of SMB 2, with its answer.
        func echo(_ flags: UInt8) -> [UInt8] {
            [0, 0, 0, 68, 0xFE, 0x53, 0x4D, 0x42, 64, 0, 0, 0, 0, 0, 0, 0, 13, 0, 1, 0, flags, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]
                + [UInt8](repeating: 0, count: 36) + [4, 0, 0, 0]
        }
        let all = session(request, (.serverToClient, [0x82, 0, 0, 0]), (.clientToServer, echo(0)), (.serverToClient, echo(1)))
        #expect(all.map(\.type) == ["netbios", "smb"])
        #expect(all.first?.response == "accepted")
        #expect(field(all.first, .netbiosSource) == "PC<00>")
    }

    // MARK: NCP

    private func ask(_ sequence: UInt8, _ function: [UInt8], type: UInt8 = 0x22) -> StreamStep {
        let message = [type, type, sequence, 1, 1, 0] + function
        return (.clientToServer, Array("DmdT".utf8) + [0, 0, 0, UInt8(16 + message.count), 0, 0, 0, 1, 0, 0, 16, 0] + message)
    }
    private func answer(_ sequence: UInt8, _ code: UInt8, _ content: Int = 0, type: UInt8 = 0x33) -> StreamStep {
        let count = 16 + content
        return (
            .serverToClient,
            Array("tNcP".utf8) + [0, 0, UInt8(count >> 8), UInt8(count & 0xFF), type, type, sequence, 1, 1, 0, code, 0] + [UInt8](repeating: 7, count: content)
        )
    }

    @Test("Requests to a NetWare server")
    func ncp() {
        let all = play(
            { NCPConnectionAnalyzer(connection: connection(port: 524)) },
            [
                ask(0, [], type: 0x11), answer(0, 0),
                ask(1, [23, 0, 17, 24, 1, 2, 3, 4, 5, 6, 7, 8, 0, 1, 5] + Array("ALICE".utf8)), answer(1, 0xDE),
                ask(2, [72, 0] + [UInt8](repeating: 0, count: 12)), answer(2, 0, type: 0x99), answer(2, 0, 3000),
                ask(3, [66, 0, 1, 0, 2, 0, 3, 0]), answer(3, 0x88), ask(4, [], type: 0x55),
            ])
        #expect(
            lines(all) == [
                "CREATE_CONNECTION = OK ok", "BINDERY.KEYED_LOGIN = BAD_PASSWORD error", "READ_FILE = OK ok",
                "CLOSE_FILE = INVALID_FILE_HANDLE error", "DESTROY_CONNECTION = - unanswered",
            ])
        #expect(field(all[1], .ncpUser) == "ALICE")
        #expect(field(all[1], .ncpFunction) == "23.24")
        #expect(all[2].bytesIn == 3016)
        #expect(NCPConnectionAnalyzer.claims(Data(ask(0, [1, 2]).bytes)))
        #expect(!NCPConnectionAnalyzer.claims(Data("DmdT is not enough".utf8)))
    }

    @Test("A capture that begins with an answer of the server")
    func middle() {
        func turned(_ step: StreamStep) -> StreamStep { (step.side == .clientToServer ? .serverToClient : .clientToServer, step.bytes) }
        let steps = [answer(7, 0), ask(8, [66, 0]), answer(8, 0)].map(turned)
        let all = play({ NCPConnectionAnalyzer(connection: connection(port: 2195)) }, steps)
        #expect(lines(all) == ["- = OK unmatched", "CLOSE_FILE = OK ok"])
        #expect(all.allSatisfy { $0.client.port == 2195 })
    }

    @Test("A gap inside a long answer loses nothing else")
    func gap() {
        var analyzer = NCPConnectionAnalyzer(connection: connection(port: 524))
        func feed(_ step: StreamStep, _ count: Int = .max) -> [Transaction] { analyzer.handle(.data(step.side, Data(step.bytes.prefix(count))), at: .zero) }
        _ = feed(ask(1, [72, 0]))
        #expect(feed(answer(1, 0, 3000), 1000).count == 1)
        _ = analyzer.handle(.gap(.serverToClient, 2016), at: .zero)
        _ = feed(ask(2, [72, 0]))
        #expect(feed(answer(2, 0)).count == 1)
        _ = analyzer.handle(.gap(.serverToClient, 100), at: .zero)
        _ = feed(ask(3, [72, 0]))
        #expect(feed(answer(3, 0)).count == 1)
    }
}
