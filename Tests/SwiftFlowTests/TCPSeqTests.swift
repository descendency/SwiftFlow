import Testing

@testable import SwiftFlowCore

@Suite("TCP sequence arithmetic")
struct TCPSeqTests {
    @Test("Plain comparisons work away from the wrap")
    func plain() {
        #expect(TCPSeq.lt(1000, 2000))
        #expect(!TCPSeq.lt(2000, 1000))
        #expect(TCPSeq.le(1000, 1000))
        #expect(TCPSeq.gt(2000, 1000))
        #expect(TCPSeq.ge(1000, 1000))
    }

    @Test("Comparisons are correct across the 2³² wraparound")
    func wraparound() {
        let nearMax: UInt32 = 0xFFFF_FFF0
        let pastZero: UInt32 = 0x0000_0010
        #expect(TCPSeq.lt(nearMax, pastZero))  // 0xFFFFFFF0 precedes 0x10
        #expect(TCPSeq.gt(pastZero, nearMax))
        #expect(!TCPSeq.lt(pastZero, nearMax))
    }

    @Test("Distance is exact across the wrap")
    func distance() {
        #expect(TCPSeq.distance(from: 1000, to: 1500) == 500)
        #expect(TCPSeq.distance(from: 0xFFFF_FFF0, to: 0x10) == 0x20)
    }
}
