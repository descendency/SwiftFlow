import Foundation
import Testing

@testable import SwiftFlow

@Suite("DNS transaction tracker")
struct DNSTransactionTrackerTests {
    private let client = FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 54321)
    private let server = FlowEndpoint(address: IPAddress("8.8.8.8")!, port: 53)

    private var flowKey: FlowKey {
        FlowKey(transport: .udp, between: client, and: server)
    }

    private func query(
        id: UInt16 = 0xBEEF,
        bytes: Int = 71,
        name: String = "A example.com"
    ) -> DNSSample {
        DNSSample(
            flowKey: flowKey,
            sourceEndpoint: client,
            message: DNSMessageView(
                transactionID: id,
                isResponse: false,
                questionSummary: name,
                queryName: "example.com",
                responseSummary: nil,
                isError: false
            ),
            bytes: bytes
        )
    }

    private func response(
        id: UInt16 = 0xBEEF,
        bytes: Int = 87,
        isError: Bool = false
    ) -> DNSSample {
        DNSSample(
            flowKey: flowKey,
            sourceEndpoint: server,
            message: DNSMessageView(
                transactionID: id,
                isResponse: true,
                questionSummary: "A example.com",
                responseSummary: isError ? "NXDOMAIN, 0 answer(s)" : "NOERROR, 1 answer(s)",
                isError: isError,
                answers: isError
                    ? []
                    : [DNSAnswer(name: "example.com", typeName: "A", rdata: "93.184.216.34", ttl: 60)]
            ),
            bytes: bytes
        )
    }

    @Test("Query plus response yields one ok event with latency")
    func completedTransaction() {
        var tracker = DNSTransactionTracker()
        #expect(tracker.observe(query(), at: .zero).isEmpty)

        let events = tracker.observe(response(), at: .seconds(1))
        #expect(events.count == 1)
        guard let event = events.first else { return }
        #expect(event.status == .ok)
        #expect(event.client == client)
        #expect(event.server == server)
        #expect(event.start == .zero)
        #expect(event.latency == .seconds(1))
        #expect(event.query == "A example.com")
        #expect(event.response == "NOERROR, 1 answer(s)")
        #expect(event.bytesOut == 71)
        #expect(event.bytesIn == 87)
        #expect(event.bufferText(.dnsQuery) == "example.com")  // buffer survives pairing
        #expect(event.dnsAnswers.first?.rdata == "93.184.216.34")
        #expect(tracker.pendingCount == 0)
    }

    @Test("An error response yields an error event")
    func errorTransaction() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(), at: .zero)
        let events = tracker.observe(response(isError: true), at: .milliseconds(500))
        #expect(events.first?.status == .error)
        #expect(events.first?.latency == .milliseconds(500))
    }

    @Test("Unanswered queries are swept when later traffic arrives")
    func unansweredSweep() {
        var tracker = DNSTransactionTracker(configuration: .init(timeout: .seconds(10)))
        _ = tracker.observe(query(id: 1), at: .zero)

        let events = tracker.observe(query(id: 2), at: .seconds(11))
        #expect(events.count == 1)
        #expect(events.first?.status == .unanswered)
        #expect(events.first?.start == .zero)
        #expect(tracker.pendingCount == 1)  // query id 2 still waiting
    }

    @Test("A response with no pending query is unmatched")
    func unmatchedResponse() {
        var tracker = DNSTransactionTracker()
        let events = tracker.observe(response(id: 0x9999), at: .seconds(2))
        #expect(events.count == 1)
        guard let event = events.first else { return }
        #expect(event.status == .unmatched)
        #expect(event.client == client)
        #expect(event.server == server)
        #expect(event.bytesIn == 87)
        #expect(event.bytesOut == 0)
    }

    @Test("Retransmitted queries accumulate bytes but keep the first timestamp")
    func retransmission() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(), at: .zero)
        _ = tracker.observe(query(), at: .seconds(1))  // retransmit
        #expect(tracker.pendingCount == 1)

        let events = tracker.observe(response(), at: .seconds(2))
        guard let event = events.first else { return }
        #expect(event.bytesOut == 142)  // both attempts
        #expect(event.start == .zero)
        #expect(event.latency == .seconds(2))
    }

    @Test("Flush reports everything still pending as unanswered")
    func flush() {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(id: 1), at: .zero)
        _ = tracker.observe(query(id: 2), at: .seconds(1))
        let events = tracker.flush(at: .seconds(2))
        #expect(events.count == 2)
        #expect(events.allSatisfy { $0.status == .unanswered })
        #expect(events[0].start <= events[1].start)  // oldest first
        #expect(tracker.pendingCount == 0)
    }

    @Test("Transaction events round-trip through JSON")
    func codable() throws {
        var tracker = DNSTransactionTracker()
        _ = tracker.observe(query(), at: .zero)
        let event = try #require(tracker.observe(response(), at: .seconds(1)).first)
        let data = try JSONEncoder().encode(event)
        let decoded = try JSONDecoder().decode(Transaction.self, from: data)
        #expect(decoded.type == "dns")
        #expect(decoded.status == .ok)
        #expect(decoded.client == client)
        #expect(decoded.latency == event.latency)
        // Buffers and answers are deliberately excluded from Codable.
        #expect(decoded.buffers.isEmpty)
        #expect(decoded.dnsAnswers.isEmpty)
    }

    @Test("Capacity bound evicts oldest pending query as unanswered and expireIdle sweeps explicitly")
    func capacityBoundAndExplicitExpire() {
        var tracker = DNSTransactionTracker(
            configuration: .init(timeout: .seconds(10), maxPendingQueries: 2))
        #expect(tracker.observe(query(id: 1), at: .seconds(0)).isEmpty)
        #expect(tracker.observe(query(id: 2), at: .seconds(1)).isEmpty)
        let evicted = tracker.observe(query(id: 3), at: .seconds(2))
        #expect(evicted.count == 1)
        #expect(evicted[0].status == .unanswered)
        #expect(evicted[0].start == .seconds(0))
        #expect(tracker.pendingCount == 2)

        let expired = tracker.expireIdle(at: .seconds(20))
        #expect(expired.count == 2)
        #expect(tracker.pendingCount == 0)
    }
}

/// The wire path: DNS samples extracted by `DecodedSession` from fixture
/// frames, correlated by the tracker.
@Suite("DNS over the full pipeline")
struct DNSPipelineTests {
    @Test("A real query/response frame pair becomes one ok transaction")
    func endToEnd() throws {
        var session = DecodedSession()
        var tracker = DNSTransactionTracker()
        var events: [Transaction] = []

        session.decode(PcapFixture.captured(PcapFixture.dnsQueryFrame()))
        let querySample = try #require(session.dnsSample)
        #expect(querySample.message.isResponse == false)
        #expect(querySample.message.queryName == "example.com")
        events += tracker.observe(querySample, at: .zero)

        session.decode(PcapFixture.captured(PcapFixture.dnsResponseFrame()))
        let responseSample = try #require(session.dnsSample)
        #expect(responseSample.message.isResponse == true)
        #expect(responseSample.flowKey == querySample.flowKey)
        events += tracker.observe(responseSample, at: .milliseconds(40))

        #expect(events.count == 1)
        let event = events[0]
        #expect(event.status == .ok)
        #expect(event.query == "A example.com")
        #expect(event.response == "NOERROR, 1 answer(s)")
        #expect(event.latency == .milliseconds(40))
        #expect(event.dnsAnswers.first?.rdata == "93.184.216.34")
        #expect(event.client.port == 54321)
        #expect(event.server.port == 53)
    }

    @Test("A fragmented query still pairs after the defrag adapter")
    func fragmentedQueryPairs() async throws {
        var frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        frames.append(PcapFixture.dnsResponseFrame())

        var session = DecodedSession()
        var tracker = DNSTransactionTracker()
        var events: [Transaction] = []
        var index = 0
        for try await captured in replay(frames).defragmented() {
            session.decode(captured)
            if let sample = session.dnsSample {
                events += tracker.observe(sample, at: .seconds(Double(index)))
            }
            index += 1
        }
        #expect(events.count == 1)
        #expect(events[0].status == .ok)
        #expect(events[0].query?.contains("example.com") == true)
    }
}
