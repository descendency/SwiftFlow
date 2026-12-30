import Testing
@testable import SwiftFlowCore

struct DNSRootTests {
    @Test("A query for the DNS root names it")
    func rootQuery() throws {
        var session = DecodedSession()
        // NS of the root: no labels before the terminating zero.
        let message: [UInt8] = [0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]
        var frame = PcapFixture.dnsQueryFrame()
        frame.replaceSubrange(42..., with: message)
        frame[16] = 0
        frame[17] = UInt8(20 + 8 + message.count)
        frame[38] = 0
        frame[39] = UInt8(8 + message.count)
        session.decode(PcapFixture.captured(frame))
        let sample = try #require(session.dnsSample)
        #expect(sample.message.questionSummary == "NS .")
        #expect(sample.message.queryName == ".")
    }
}
