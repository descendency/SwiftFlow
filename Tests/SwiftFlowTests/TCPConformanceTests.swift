import Foundation
import Testing
import SwiftPacketCore
import SwiftPacketReassembly
@testable import SwiftFlowCore

struct TCPConformanceTests {
    @Test("Byte selection and FIN delivery agree with SwiftPacket",
          arguments: [TCPOverlapPolicy.firstWins, .lastWins], [UInt32(99), UInt32.max - 3])
    func compare(policy: TCPOverlapPolicy, origin: UInt32) {
        var stream = TCPStream()
        var packet = SwiftPacketReassembly.TCPReassembler.Engine(configuration: .init(
            overlapPolicy: policy == .firstWins ? .firstWins : .lastWins))
        var deliveries: [TCPSegmentDelivery] = []
        var bytes = Data()
        var ends = 0
        func send(_ offset: UInt32, _ text: String = "", syn: Bool = false, fin: Bool = false) {
            let seq = origin &+ offset
            let frame = PcapFixture.tcpFrame(
                fromClient: true, seq: seq, flags: .init(syn: syn, ack: !syn, fin: fin),
                payload: Array(text.utf8))
            packet.process(Packet.decode(Data(frame), startingAt: .ethernet, using: .standard),
                           nowNanoseconds: 1, into: &deliveries)
            stream.process(seq: seq, syn: syn, fin: fin, payload: Data(text.utf8),
                           maxBuffer: 4096, overlapPolicy: policy) { output in
                switch output {
                case .data(let data): bytes.append(data)
                case .finished: ends += 1
                case .gap: Issue.record("Unexpected gap")
                }
            }
            #expect(bytes == Data(deliveries.flatMap { $0.data }))
            #expect(ends == deliveries.filter { $0.isEnd }.count)
        }
        send(0, syn: true)
        send(5, "ABCD")
        send(4, "xyz")
        send(1, "123456")
        send(1, "repeat")
        send(2, fin: true)
        send(11, fin: true)
        send(13, fin: true)
        send(9, "!!")
        #expect(String(decoding: bytes, as: UTF8.self) == (policy == .firstWins ? "123xABCD!!" : "123456CD!!"))
        #expect(ends == 1)
    }
}
