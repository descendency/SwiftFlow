import Foundation
import Testing

@testable import SwiftFlowCore

@Suite("Bytes by sequence number")
struct ByteAccountTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000)
    private let server = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 80)

    private func packet(
        fromServer: Bool = false, _ sequence: UInt32?, _ count: Int = 0, syn: Bool = false,
        fin: Bool = false, rst: Bool = false, ack: UInt32? = nil, at time: Double
    ) -> FlowPacket {
        let (from, to) = fromServer ? (server, client) : (client, server)
        return FlowPacket(
            key: FlowKey(transport: .tcp, between: from, and: to), source: from, destination: to, transport: .tcp,
            ipBytes: 54 + count, payloadBytes: count, syn: syn, ack: ack != nil, fin: fin, rst: rst,
            timestamp: Date(timeIntervalSince1970: time), sequence: sequence, acknowledgment: ack)
    }

    private func flow(_ packets: [FlowPacket]) -> Flow {
        var table = FlowTable()
        let closed = packets.flatMap { table.observe($0) }
        return (closed + table.flush())[0]
    }

    @Test("A retransmission counts once, across a sequence number wrap")
    func retransmission() {
        let start = UInt32.max - 50
        let record = flow([
            packet(start, syn: true, at: 0),
            packet(fromServer: true, 99, syn: true, ack: start &+ 1, at: 0.1),
            packet(start &+ 1, 100, ack: 100, at: 0.2),
            packet(start &+ 101, 100, ack: 100, at: 0.3),
            packet(start &+ 1, 100, ack: 100, at: 0.4),
            packet(start &+ 151, 100, ack: 100, at: 0.5),
        ])
        #expect(record.originatorBytes == 400)
        #expect(record.originatorStreamBytes == 250)
        #expect(record.responderStreamBytes == 0 && record.missedBytes == 0)
    }

    @Test("A late segment fills its gap in part")
    func gaps() {
        let record = flow([
            packet(0, syn: true, at: 0),
            packet(1, 100, at: 0.1),
            packet(301, 100, at: 0.2),
            packet(501, 100, at: 0.3),
            packet(151, 50, at: 0.4),
        ])
        #expect(record.originatorStreamBytes == 600)
        #expect(record.missedBytes == 250)
        // One segment can cover several gaps and known bytes at once.
        let filled = flow([
            packet(0, syn: true, at: 0),
            packet(101, 100, at: 0.1),
            packet(301, 100, at: 0.2),
            packet(1, 400, at: 0.3),
        ])
        #expect(filled.originatorStreamBytes == 400 && filled.missedBytes == 0)
    }

    @Test("The FIN or an acknowledgment proves that the last bytes are missing")
    func missingEnd() {
        let opening = [
            packet(0, syn: true, at: 0),
            packet(fromServer: true, 0, syn: true, ack: 1, at: 0.1),
            packet(1, 100, ack: 1, at: 0.2),
        ]
        let acknowledged = flow(opening + [packet(fromServer: true, 1, ack: 301, at: 0.3)])
        #expect(acknowledged.originatorStreamBytes == 300 && acknowledged.missedBytes == 200)
        let finished = flow(
            opening + [
                packet(201, fin: true, ack: 1, at: 0.3),
                packet(fromServer: true, 1, fin: true, ack: 202, at: 0.4),
            ])
        #expect(finished.originatorStreamBytes == 200 && finished.missedBytes == 100)
        #expect(finished.state == .finished)
    }

    @Test("Forged numbers and packets without numbers count nothing")
    func implausible() {
        let forged = flow([
            packet(0, syn: true, at: 0), packet(1, 100, at: 0.1),
            packet(1_600_000_000, 100, at: 0.2),
            packet(fromServer: true, 5, ack: 1_700_000_000, at: 0.3),
        ])
        #expect(forged.originatorStreamBytes == 100 && forged.missedBytes == 0)
        let bare = flow([packet(nil, 100, at: 0)])
        #expect(bare.originatorBytes == 100)
        #expect(bare.originatorStreamBytes == nil && bare.missedBytes == nil)
    }

    @Test("Gaps stay bounded")
    func manyGaps() {
        var account = TCPByteAccount()
        for number in 0..<5000 {
            account.note(sequence: UInt32(number * 20), payloadCount: 10, syn: false, fin: false)
        }
        #expect(account.totals == (99_990, 49_990))
        account.note(sequence: 99_970, payloadCount: 10, syn: false, fin: false)
        #expect(account.totals == (99_990, 49_980))
    }
}
