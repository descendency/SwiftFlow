import Foundation
import SwiftFlowCapture
import SwiftFlowCore
import SwiftFlowEVE
import SwiftFlowZeek
import SwiftPacketCore

// Times each pipeline stage alone. A stage's input is computed before timing
// starts, so its number holds none of the stages before it. Stages take turns
// within each round, so a slow moment on the machine does not land on one of
// them.

/// One stage of the pipeline.
private enum Stage: String, CaseIterable {
    // Around the engine.
    case readFile = "Read file"
    case defragment = "Defragment"
    // Inside the engine.
    case decode = "Decode"
    case packetViews = "Packet views"
    case datagramViews = "Datagram views"
    case flowTable = "Flow table"
    case reassembly = "TCP reassembly"
    case analyzers = "Protocol analyzers"
    case dns = "DNS tracker"
    // The whole engine, which also moves events and stamps transactions.
    case engine = "Full engine"
    // After the engine.
    case anomalies = "Anomaly checks"
    case zeek = "Zeek output"
    case eve = "EVE output"

    /// Whether the full engine runs this stage by default.
    var isInsideEngine: Bool {
        switch self {
        case .decode, .packetViews, .datagramViews, .flowTable, .reassembly, .analyzers, .dns:
            true
        default: false
        }
    }
}

/// Keeps results alive, so the compiler cannot drop the work behind them.
private struct Sink: @unchecked Sendable {
    final class Storage { var total = 0; var events: [FlowEvent] = [] }
    let storage = Storage()
    func add(_ value: Int) { storage.total &+= value }
}

private struct PacketArray: AsyncSequence, AsyncIteratorProtocol, Sendable {
    let packets: [CapturedPacket]
    var next = 0

    init(_ packets: [CapturedPacket]) { self.packets = packets }
    func makeAsyncIterator() -> PacketArray { self }
    mutating func next() async throws -> CapturedPacket? {
        guard next < packets.count else { return nil }
        defer { next += 1 }
        return packets[next]
    }
}

private func registry() -> AnalyzerRegistry {
    var registry = AnalyzerRegistry()
    registry.register(HTTPConnectionAnalyzer.self)
    registry.register(TLSConnectionAnalyzer.self)
    registry.register(SSHConnectionAnalyzer.self)
    registry.register(RESPConnectionAnalyzer.self)
    return registry
}

private func configuration() -> FlowEngine.Configuration {
    var configuration = FlowEngine.Configuration(packetEvents: false)
    configuration.flowTable.maxActiveFlows = 1_000_000
    configuration.reassembler.maxActiveConnections = 1_000_000
    return configuration
}

private func nanoseconds(_ body: () async throws -> Void) async rethrows -> Double {
    let start = ContinuousClock.now
    try await body()
    let elapsed = (ContinuousClock.now - start).components
    return Double(elapsed.seconds) * 1e9 + Double(elapsed.attoseconds) / 1e9
}

/// Writes the packets as a nanosecond pcap file.
private func writeCapture(_ packets: [CapturedPacket], to url: URL) throws {
    var data = Data()
    func append(_ value: UInt32) {
        withUnsafeBytes(of: value.littleEndian) { data.append(contentsOf: $0) }
    }
    for value: UInt32 in [0xA1B2_3C4D, 0x0004_0002, 0, 0, 262_144, 1] { append(value) }
    for packet in packets {
        let (seconds, rest) = packet.info.timestampNanoseconds.quotientAndRemainder(
            dividingBy: 1_000_000_000)
        append(UInt32(seconds))
        append(UInt32(rest))
        append(UInt32(packet.data.count))
        append(UInt32(packet.data.count))
        data.append(packet.data)
    }
    try data.write(to: url)
}

/// Time per packet of every stage for one workload, fastest and median of
/// `rounds` runs, in nanoseconds.
private func measure(
    _ workload: Workload, rounds: Int
) async throws -> [Stage: (best: Double, median: Double)] {
    let packets = workload.packets
    let sink = Sink()
    let file = FileManager.default.temporaryDirectory
        .appendingPathComponent("swiftflow-bench-\(UUID().uuidString).pcap")
    try writeCapture(packets, to: file)
    defer { try? FileManager.default.removeItem(at: file) }

    // Each stage's input.
    var session = DecodedSession()
    var clock = CaptureClock()
    var flowPackets: [FlowPacket] = []
    var segments: [(TCPSegmentView, Date, Duration)] = []
    var dnsSamples: [(DNSSample, Duration)] = []
    for packet in packets {
        session.decode(packet)
        let time = clock.note(nanoseconds: packet.info.timestampNanoseconds)
        if let sample = session.flowPacket { flowPackets.append(sample) }
        if let segment = session.tcpSegment { segments.append((segment, time.wallClock, time.offset)) }
        if let sample = session.dnsSample { dnsSamples.append((sample, time.offset)) }
    }
    let end = clock.end
    var reassembler = TCPReassembler(configuration: configuration().reassembler)
    var streamEvents: [(TCPStreamEvent, Duration)] = []
    for (segment, wallClock, offset) in segments {
        for event in reassembler.observe(segment, at: wallClock) {
            streamEvents.append((event, offset))
        }
    }
    for event in reassembler.flush(at: end.wallClock) { streamEvents.append((event, end.offset)) }
    var recorder = FlowEventBus()
    recorder.subscribe { sink.storage.events.append($0) }
    _ = try await FlowEngine(analyzers: registry(), configuration: configuration())
        .run(PacketArray(packets), bus: recorder)
    let events = sink.storage.events
    let zeek = ZeekEventRenderer(), eve = EveEventRenderer()

    func run(_ stage: Stage) async throws -> Double {
        switch stage {
        case .readFile:
            return try await nanoseconds {
                for try await packet in try openFileSource(path: file.path).packets() {
                    sink.add(packet.data.count)
                }
            }
        case .defragment:
            let plain = try await nanoseconds {
                for try await packet in PacketArray(packets) { sink.add(packet.data.count) }
            }
            return try await nanoseconds {
                for try await packet in PacketArray(packets).defragmented() {
                    sink.add(packet.data.count)
                }
            } - plain
        case .decode:
            return await nanoseconds {
                var session = DecodedSession()
                for packet in packets {
                    session.decode(packet)
                    sink.add(session.byteCount)
                }
            }
        case .packetViews, .datagramViews, .anomalies:
            // Views need a decoded packet, so these include a decode, which
            // is taken off again below.
            return await nanoseconds {
                var session = DecodedSession()
                for packet in packets {
                    session.decode(packet)
                    switch stage {
                    case .packetViews:
                        if let sample = session.flowPacket { sink.add(sample.ipBytes) }
                    case .datagramViews:
                        if let sample = session.dnsSample { sink.add(sample.bytes) }
                        if let sample = session.quicSample { sink.add(sample.bytes) }
                        if let sample = session.dtlsSample { sink.add(sample.bytes) }
                    default:
                        sink.add(session.weirds.count)
                    }
                }
            }
        case .flowTable:
            return await nanoseconds {
                var table = FlowTable(configuration: configuration().flowTable)
                for sample in flowPackets { sink.add(table.observe(sample).count) }
                sink.add(table.flush().count)
            }
        case .reassembly:
            return await nanoseconds {
                var reassembler = TCPReassembler(configuration: configuration().reassembler)
                for (segment, wallClock, _) in segments {
                    sink.add(reassembler.observe(segment, at: wallClock).count)
                }
                sink.add(reassembler.flush(at: end.wallClock).count)
            }
        case .analyzers:
            return await nanoseconds {
                var analyzers = registry()
                for (event, offset) in streamEvents {
                    sink.add(analyzers.observe(event, at: offset).count)
                }
            }
        case .dns:
            return await nanoseconds {
                var tracker = DNSTransactionTracker()
                for (sample, offset) in dnsSamples {
                    sink.add(tracker.observe(sample, at: offset).count)
                }
                sink.add(tracker.flush(at: end.offset).count)
            }
        case .engine:
            return try await nanoseconds {
                let summary = try await FlowEngine(
                    analyzers: registry(), configuration: configuration()
                ).run(PacketArray(packets), bus: FlowEventBus())
                sink.add(summary.flows)
            }
        case .zeek:
            return await nanoseconds {
                for event in events { sink.add(zeek.lines(for: event).count) }
            }
        case .eve:
            return try await nanoseconds {
                for event in events { sink.add(try eve.jsonLines(for: event).count) }
            }
        }
    }

    var samples: [Stage: [Double]] = [:]
    for round in 0..<(rounds + 1) {
        for stage in Stage.allCases {
            let time = try await run(stage) / Double(packets.count)
            if round > 0 { samples[stage, default: []].append(time) }  // round 0 warms up
        }
    }
    var results = samples.mapValues { times in
        let sorted = times.sorted()
        return (best: sorted[0], median: sorted[sorted.count / 2])
    }
    if let decode = results[.decode] {
        for stage in [Stage.packetViews, .datagramViews, .anomalies] {
            guard let time = results[stage] else { continue }
            results[stage] = (
                best: max(0, time.best - decode.best), median: max(0, time.median - decode.median)
            )
        }
    }
    return results
}

/// Prints what each stage costs per packet, for every workload or just one.
func benchmarkStages(only name: String?, rounds: Int, json: Bool) async throws {
    let workloads = Workload.allCases.filter {
        name == nil || $0.rawValue.lowercased() == name?.lowercased()
    }
    guard !workloads.isEmpty else {
        print("Unknown workload. Choose one of:")
        for workload in Workload.allCases { print("  \(workload.rawValue)") }
        return
    }
    for workload in workloads {
        let results = try await measure(workload, rounds: max(1, rounds))
        if json {
            var record: [String: Any] = ["workload": workload.rawValue]
            for (stage, time) in results {
                record[stage.rawValue] = ["best": time.best, "median": time.median]
            }
            let data = try JSONSerialization.data(withJSONObject: record, options: .sortedKeys)
            print(String(decoding: data, as: UTF8.self))
            continue
        }
        let engine = results[.engine]?.best ?? 0
        func row(_ label: String, _ time: Double, share: Bool) {
            print(
                "  " + label.padding(toLength: 22, withPad: " ", startingAt: 0)
                    + String(format: "%9.1f ns", time)
                    + (share && engine > 0 ? String(format: "%7.0f%%", 100 * time / engine) : ""))
        }
        print("\(workload.rawValue), fastest of \(max(1, rounds)) runs per packet:")
        var inside = 0.0
        for stage in Stage.allCases {
            guard let time = results[stage]?.best else { continue }
            if stage.isInsideEngine { inside += time }
            if stage == .engine { row("Rest of engine", engine - inside, share: true) }
            row(stage.rawValue, time, share: stage.isInsideEngine)
        }
        print("")
    }
}

/// Runs the whole engine over one workload repeatedly, for a sampling profiler
/// to attach to.
func loopEngine(_ name: String, seconds: Double) async throws {
    guard let workload = Workload.allCases.first(where: { $0.rawValue == name }) else {
        print("Unknown workload \(name)")
        return
    }
    let source = PacketArray(workload.packets)
    let end = ContinuousClock.now + .seconds(seconds)
    while ContinuousClock.now < end {
        _ = try await FlowEngine(analyzers: registry(), configuration: configuration())
            .run(source, bus: FlowEventBus())
    }
}

/// Prints the fastest whole-engine run of each workload in nanoseconds per
/// packet, taking `seconds` for each. Quick enough to alternate two builds.
func timeEngine(only name: String?, seconds: Double, workers: Int? = nil, listen: Bool = false) async throws {
    for workload in Workload.allCases where name == nil || workload.rawValue == name {
        let packets = workload.packets
        let source = PacketArray(packets)
        let end = ContinuousClock.now + .seconds(seconds)
        var best = Double.infinity
        repeat {
            let engine = FlowEngine(analyzers: registry(), configuration: configuration())
            var bus = FlowEventBus()
            let sink = Sink()
            if listen { bus.subscribe { _ in sink.add(1) } }
            let elapsed = try await nanoseconds {
                if let workers {
                    _ = try await engine.runParallel(source, bus: bus, workers: workers)
                } else {
                    _ = try await engine.run(source, bus: bus)
                }
            }
            best = min(best, elapsed)
        } while ContinuousClock.now < end
        print(workload.rawValue + "\t" + String(format: "%.1f", best / Double(packets.count)))
    }
}

/// Prints a hash of everything the pipeline reports for each workload, as Zeek
/// and EVE lines. Two builds that print the same hashes report the same.
func fingerprintOutput() async throws {
    for workload in Workload.allCases {
        let sink = Sink()
        var bus = FlowEventBus()
        bus.subscribe { sink.storage.events.append($0) }
        _ = try await FlowEngine(analyzers: registry(), configuration: configuration())
            .run(PacketArray(workload.packets), bus: bus)
        let zeek = ZeekEventRenderer(), eve = EveEventRenderer()
        // Flow and file IDs are random, so each is replaced by the order it
        // appeared in.
        var names: [String: String] = [:]
        var hash: UInt64 = 14_695_981_039_346_656_037
        for event in sink.storage.events {
            var ids: [String?] = []
            switch event {
            case .flow(let flow): ids = [flow.uid]
            case .transaction(let transaction, _):
                ids = [transaction.uid] + transaction.files.map(\.fuid)
            case .file(let file): ids = [file.uid, file.file.fuid]
            default: break
            }
            for var line in zeek.lines(for: event).map(\.line) + (try eve.jsonLines(for: event)) {
                for case let id? in ids {
                    let name = names[id] ?? "id\(names.count)"
                    names[id] = name
                    line = line.replacingOccurrences(of: id, with: name)
                }
                for byte in line.utf8 { hash = (hash ^ UInt64(byte)) &* 1_099_511_628_211 }
            }
        }
        print("\(String(hash, radix: 16))  \(sink.storage.events.count) events  \(workload.rawValue)")
    }
}

/// Compare rendered content independently of cross-worker timeout/EOF order.
/// Keep duplicates and replace only the random identifiers on each event.
func compareOutput(workers: Int) async throws {
    enum Mismatch: Error { case workload(String) }
    for workload in Workload.allCases {
        let source = PacketArray(workload.packets)
        func lines(parallel: Bool) async throws -> [String] {
            let sink = Sink()
            var bus = FlowEventBus()
            bus.subscribe { sink.storage.events.append($0) }
            let engine = FlowEngine(analyzers: registry(), configuration: configuration())
            if parallel {
                _ = try await engine.runParallel(source, bus: bus, workers: workers)
            } else {
                _ = try await engine.run(source, bus: bus)
            }
            let zeek = ZeekEventRenderer(), eve = EveEventRenderer()
            var output: [String] = []
            for event in sink.storage.events {
                let ids: [String?]
                switch event {
                case .flow(let f): ids = [f.uid]
                case .transaction(let t, _): ids = [t.uid] + t.files.map(\.fuid)
                case .file(let f): ids = [f.uid, f.file.fuid]
                default: ids = []
                }
                for var line in zeek.lines(for: event).map(\.line) + (try eve.jsonLines(for: event)) {
                    for (i, id) in ids.enumerated() {
                        if let id { line = line.replacingOccurrences(of: id, with: "id\(i)") }
                    }
                    output.append(line)
                }
            }
            return output.sorted()
        }
        let baseline = try await lines(parallel: false)
        let candidate = try await lines(parallel: true)
        guard baseline == candidate else {
            print(zip(baseline, candidate).first(where: { $0 != $1 }) as Any)
            throw Mismatch.workload(workload.rawValue)
        }
        print("\(workload.rawValue): \(baseline.count) matching lines")
    }
}
