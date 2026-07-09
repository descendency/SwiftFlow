import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// Integration: wire frames → defrag adapter → one `DecodedSession` decode →
/// flow table + TCP reassembler, the decode-once pipeline shape SwiftFlow
/// exists to provide.
@Suite("Pipeline integration")
struct PipelineTests {
    @Test("One decode feeds the flow table and the reassembler")
    func decodeOncePipeline() async throws {
        let request = Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)
        let response = Array("HTTP/1.1 200 OK\r\n\r\nhello".utf8)
        var frames: [[UInt8]] = [
            PcapFixture.tcpFrame(fromClient: true, seq: 1000, flags: .init(syn: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5000, ack: 1001, flags: .init(syn: true, ack: true)),
            PcapFixture.tcpFrame(fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true)),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001, ack: 5001, flags: .init(ack: true, psh: true),
                payload: request),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001, ack: 1001 + UInt32(request.count),
                flags: .init(ack: true, psh: true), payload: response),
            PcapFixture.tcpFrame(
                fromClient: true, seq: 1001 + UInt32(request.count), flags: .init(ack: true, fin: true)),
            PcapFixture.tcpFrame(
                fromClient: false, seq: 5001 + UInt32(response.count),
                ack: 1002 + UInt32(request.count), flags: .init(ack: true, fin: true)),
        ]
        // Interleave a fragmented DNS query + response, so the defrag stage
        // has real work in the same pass.
        frames.append(contentsOf: PcapFixture.fragmented(PcapFixture.dnsQueryFrame()))
        frames.append(PcapFixture.dnsResponseFrame())

        var session = DecodedSession()
        var table = FlowTable()
        var reassembler = SwiftFlow.TCPReassembler()
        var flows: [SwiftFlow.Flow] = []
        var streamEvents: [TCPStreamEvent] = []
        var weirds: [Weird] = []

        for try await captured in replay(frames).defragmented() {
            session.decode(captured)  // the one decode
            weirds += session.weirds
            if let sample = session.flowPacket {
                flows += table.observe(sample)
            }
            if let segment = session.tcpSegment, let timestamp = session.timestamp {
                streamEvents += reassembler.observe(segment, at: timestamp)
            }
        }
        flows += table.flush()

        #expect(weirds.isEmpty)

        // The TCP conversation closed cleanly and was emitted at the final
        // FIN; the (reassembled) DNS exchange flushed as a completed UDP flow.
        #expect(flows.count == 2)
        let tcpFlow = try #require(flows.first { $0.transport == .tcp })
        #expect(tcpFlow.state == .finished)
        #expect(tcpFlow.history == "ShADdFf")
        #expect(tcpFlow.service == "http")
        #expect(tcpFlow.originatorBytes == request.count)
        #expect(tcpFlow.responderBytes == response.count)
        #expect(tcpFlow.communityID?.hasPrefix("1:") == true)

        let dnsFlow = try #require(flows.first { $0.transport == .udp })
        #expect(dnsFlow.service == "dns")
        #expect(dnsFlow.state == .finished)
        #expect(dnsFlow.originatorPackets == 1)  // the *reassembled* query

        // The reassembler rebuilt both byte streams.
        func bytes(_ direction: StreamDirection) -> [UInt8] {
            streamEvents.reduce(into: [UInt8]()) { acc, event in
                if case let .data(_, eventDirection, data) = event,
                    eventDirection == direction
                {
                    acc.append(contentsOf: data)
                }
            }
        }
        #expect(bytes(.clientToServer) == request)
        #expect(bytes(.serverToClient) == response)
        let closedCleanly = streamEvents.contains {
            if case .closed(_, .finished) = $0 { return true }
            return false
        }
        #expect(closedCleanly)
    }
}
