import Foundation
import SwiftPacket
import Testing

@testable import SwiftFlow

/// F8: the two-clock abstraction.
@Suite("Capture clock")
struct CaptureClockTests {
    @Test("The first packet anchors the origin; later ones yield offsets")
    func offsets() {
        var clock = CaptureClock()
        let t0 = Date(timeIntervalSince1970: 1_700_000_000)

        let first = clock.note(t0)
        #expect(first.wallClock == t0)
        #expect(first.offset == .zero)

        let later = clock.note(t0.addingTimeInterval(2.5))
        #expect(later.offset == .seconds(2.5))
        #expect(later.wallClock == t0.addingTimeInterval(2.5))
        #expect(clock.origin == t0)
    }

    @Test("Replaying an old capture keeps its own timeline")
    func replayDeterminism() {
        // A capture recorded years ago: offsets come from packet
        // timestamps, never the wall clock of the replay.
        var clock = CaptureClock()
        let recorded = Date(timeIntervalSince1970: 1_000_000)
        _ = clock.note(recorded)
        let time = clock.note(recorded.addingTimeInterval(0.25))
        #expect(time.offset == .milliseconds(250))
        #expect(clock.duration == .milliseconds(250))
    }

    @Test("end reflects the latest packet, and survives an empty capture")
    func endBehavior() {
        var clock = CaptureClock()
        let t0 = Date(timeIntervalSince1970: 500)
        _ = clock.note(t0)
        _ = clock.note(t0.addingTimeInterval(3))
        #expect(clock.end.wallClock == t0.addingTimeInterval(3))
        #expect(clock.end.offset == .seconds(3))

        let empty = CaptureClock()
        #expect(empty.end.offset == .zero)  // no packets: degenerate but safe
        #expect(empty.duration == .zero)
    }

    @Test("An out-of-order timestamp does not move the clock backwards")
    func outOfOrder() {
        var clock = CaptureClock()
        let t0 = Date(timeIntervalSince1970: 100)
        _ = clock.note(t0)
        _ = clock.note(t0.addingTimeInterval(5))
        _ = clock.note(t0.addingTimeInterval(2))  // late packet
        #expect(clock.end.wallClock == t0.addingTimeInterval(5))
    }
}

/// F8: capture-pipeline adapters — pcapng and SLL input through the bridge,
/// the userspace BPF stage, and capture-loss accounting.
@Suite("Capture pipeline")
struct CapturePipelineTests {
    @Test("A pcapng capture file reads through openFileSource")
    func pcapngInput() async throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftflow-fixture-\(UUID().uuidString)")
            .appendingPathExtension("pcapng")
        defer { try? FileManager.default.removeItem(at: url) }

        let writer = try CaptureFileWriter(url: url, linkType: .ethernet, format: .pcapng)
        for frame in [PcapFixture.icmpFrame(type: 8, code: 0), PcapFixture.dnsQueryFrame()] {
            try writer.write(PcapFixture.captured(frame))
        }
        writer.close()

        let all = try openFileSource(path: url.path)
        var count = 0
        for try await _ in all.packets() { count += 1 }
        #expect(count == 2)

        // The BPF filter is evaluated in userspace on the pcapng path.
        let filtered = try openFileSource(path: url.path, filter: "udp")
        var udpOnly = 0
        var session = DecodedSession()
        for try await packet in filtered.packets() {
            udpOnly += 1
            session.decode(packet)
            #expect(session.udp != nil)
        }
        #expect(udpOnly == 1)
    }

    @Test("A Linux SLL (cooked) capture decodes end to end")
    func sllInput() async throws {
        let frames = [
            PcapFixture.sllFramed(PcapFixture.dnsQueryFrame()),
            PcapFixture.sllFramed(PcapFixture.tcpSynFrame()),
        ]
        let url = try PcapFixture.write(frames: frames, linkType: 113)  // LINKTYPE_LINUX_SLL
        defer { try? FileManager.default.removeItem(at: url) }

        let source = try openFileSource(path: url.path)
        var session = DecodedSession()
        var ports: [UInt16] = []
        for try await captured in source.packets() {
            #expect(captured.linkType == .linuxSLL)
            session.decode(captured)
            if let transport = session.transport {
                ports.append(transport.destinationPort)
            }
            #expect(session.flowKey != nil)
        }
        #expect(ports == [53, 80])
    }

    @Test("The userspace filter stage narrows any packet stream")
    func userspaceFilterStage() async throws {
        let frames = [
            PcapFixture.dnsQueryFrame(),
            PcapFixture.tcpSynFrame(),
            PcapFixture.dnsResponseFrame(),
        ]
        var seen = 0
        var session = DecodedSession()
        for try await packet in try replay(frames).filtered("udp port 53") {
            seen += 1
            session.decode(packet)
            #expect(session.udp != nil)
        }
        #expect(seen == 2)
    }

    @Test("The filter stage composes with defragmentation")
    func filterComposesWithDefrag() async throws {
        // Defragment first so the filter sees the whole datagram (the
        // fragments alone carry no UDP header past the first). The
        // reassembled packet is bare IP, so the program compiles for `.raw`.
        let frames = PcapFixture.fragmented(PcapFixture.dnsQueryFrame())
        var count = 0
        for try await packet in try replay(frames).defragmented()
            .filtered("udp port 53", linkType: .raw)
        {
            count += 1
            #expect(packet.linkType == .raw)
        }
        #expect(count == 1)  // the whole datagram matched the filter

        // The same filter rejects a non-matching reassembled datagram.
        let icmpFragments = PcapFixture.fragmented(
            PcapFixture.icmpFrame(type: 8, code: 0, payload: Array(repeating: 0x41, count: 64)))
        var rejected = 0
        for try await _ in try replay(icmpFragments).defragmented()
            .filtered("udp port 53", linkType: .raw)
        {
            rejected += 1
        }
        #expect(rejected == 0)
    }

    @Test("An invalid BPF expression throws at construction")
    func invalidFilter() {
        #expect(throws: (any Error).self) {
            _ = try replay([]).filtered("not a valid bpf expression !!!")
        }
    }

    @Test("Capture-loss arithmetic")
    func lossReport() {
        let clean = CaptureLossReport(received: 1000, dropped: 0, interfaceDropped: 0)
        #expect(clean.dropRate == 0)

        let lossy = CaptureLossReport(received: 900, dropped: 100, interfaceDropped: 5)
        #expect(abs(lossy.dropRate - 0.1) < 1e-9)
        #expect(lossy.summaryText.contains("900 received"))
        #expect(lossy.summaryText.contains("100 dropped"))

        let idle = CaptureLossReport(received: 0, dropped: 0, interfaceDropped: 0)
        #expect(idle.dropRate == 0)  // no division by zero
    }
}
