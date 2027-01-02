import Foundation
import Testing

@testable import SwiftFlowCore

/// How a connection ends, and what its record says of that.
@Suite("Connection ends")
struct ConnectionEndTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.1")!, port: 40000)
    private let server = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 80)

    private struct Step {
        var (fromClient, flags, sequence, acknowledgment): (Bool, String, UInt32, UInt32)
        init(_ side: String, _ flags: String, _ sequence: UInt32, _ acknowledgment: UInt32) {
            (fromClient, self.flags, self.sequence) = (side == ">", flags, sequence)
            self.acknowledgment = acknowledgment
        }
    }

    private func run(_ steps: [Step]) -> [Flow] {
        var table = FlowTable()
        var flows: [Flow] = []
        for (index, step) in steps.enumerated() {
            flows += table.observe(
                FlowPacket(
                    key: FlowKey(transport: .tcp, between: client, and: server),
                    source: step.fromClient ? client : server, destination: step.fromClient ? server : client,
                    transport: .tcp, ipBytes: 40, payloadBytes: 0, syn: step.flags.contains("S"),
                    ack: step.flags.contains("A"), fin: step.flags.contains("F"), rst: step.flags.contains("R"),
                    timestamp: Date(timeIntervalSince1970: 1_700_000_000 + Double(index)),
                    sequence: step.sequence, acknowledgment: step.acknowledgment))
        }
        return flows + table.flush()
    }
    private var handshake: [Step] { [Step(">", "S", 100, 0), Step("<", "SA", 500, 101), Step(">", "A", 101, 501)] }

    @Test("the last acknowledgment counts, but not as time")
    func lastAcknowledgment() {
        let flows = run(
            handshake + [
                Step(">", "FA", 101, 501), Step("<", "FA", 501, 102), Step(">", "A", 102, 502),
                // Once more, after the end.
                Step(">", "A", 102, 502),
            ])
        #expect(flows.count == 1)
        #expect(flows[0].originatorPackets == 4 && flows[0].responderPackets == 2)
        #expect(flows[0].duration == 4 && flows[0].state == .finished && flows[0].history == "ShAFf")
    }

    @Test("a side that closes alone has a state of its own")
    func halfClosed() {
        #expect(run(handshake + [Step(">", "FA", 101, 501)]).map(\.state) == [.closedByOriginator])
        #expect(run(handshake + [Step("<", "FA", 501, 101)]).map(\.state) == [.closedByResponder])
    }

    @Test("a connection of which only the answers were captured")
    func onlyAnswers() {
        let fin = run([Step("<", "SA", 500, 101), Step("<", "FA", 501, 101)])
        #expect(fin.map(\.state) == [.halfOpenCloseByResponder] && fin[0].history == "^hf")
        #expect(fin[0].originator == client)
        #expect(run([Step("<", "SA", 500, 101), Step("<", "R", 501, 0)]).map(\.state) == [.resetWithoutOriginator])
    }
}
