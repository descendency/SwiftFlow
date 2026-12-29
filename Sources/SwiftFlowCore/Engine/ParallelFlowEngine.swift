import Foundation
import SwiftPacketCore

extension FlowEngine {
    public enum ParallelError: Error, Equatable {
        case invalidConfiguration
        case activeSnapshotsUnsupported
    }

    /// Bounded replay with independent, flow-affine workers. Packet-triggered
    /// events are delivered serially in input order. Idle sweeps are local to
    /// each worker and EOF drains in worker order. Use run for global LRU,
    /// periodic snapshots or sources that can pause indefinitely mid-batch.
    public func runParallel<Source: AsyncSequence>(
        _ source: Source, bus: FlowEventBus, workers: Int = 4, batchSize: Int = 2048
    ) async throws -> Summary where Source.Element == CapturedPacket {
        let pipeline = try ParallelRun(engine: self, bus: bus, count: workers, size: batchSize)
        var batch: [CapturedPacket] = []
        do {
            for try await packet in source {
                batch.append(packet)
                if batch.count == batchSize {
                    await pipeline.process(batch)
                    batch.removeAll(keepingCapacity: true)
                }
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
            // Drain accepted packets below.
        } catch {
            await pipeline.process(batch)
            _ = await pipeline.finish()
            throw error
        }
        await pipeline.process(batch)
        return await pipeline.finish()
    }

    /// Uses SwiftPacket's owned batches so a quiet capture need not fill a
    /// whole batch before publishing. The caller retains source ownership.
    public func runParallel(
        source: any PacketSource, bus: FlowEventBus, workers: Int = 4, batchSize: Int = 2048
    ) async throws -> Summary {
        let pipeline = try ParallelRun(engine: self, bus: bus, count: workers, size: batchSize)
        do {
            for try await batch in source.packetBatches(maxCount: batchSize) {
                await pipeline.process(batch)
                if Task.isCancelled { break }
            }
        } catch is CancellationError {
        } catch {
            _ = await pipeline.finish()
            throw error
        }
        return await pipeline.finish()
    }
}

private struct Delivery: Sendable {
    let index: Int
    let event: FlowEvent
}

private actor FlowWorker {
    // Only the actor invokes this private bus, synchronously inside RunState.
    private final class Buffer: @unchecked Sendable {
        var index = 0
        var events: [Delivery] = []
        func take() -> [Delivery] {
            defer { events = [] }
            return events
        }
    }
    private let buffer: Buffer
    private var state: FlowEngine.RunState

    init(engine: FlowEngine, configuration: FlowEngine.Configuration, listening: Bool) {
        let output = Buffer()
        buffer = output
        var bus = FlowEventBus()
        if listening {
            bus.subscribe { output.events.append(Delivery(index: output.index, event: $0)) }
        }
        state = .init(analyzers: engine.analyzers, configuration: configuration, bus: bus)
    }

    func process(_ packets: [CapturedPacket], indices: [Int], origin: Int64) -> [Delivery] {
        if state.clock.origin == nil { _ = state.clock.note(nanoseconds: origin) }
        for index in indices {
            buffer.index = index
            let packet = packets[index]
            state.session.decode(packet)
            state.processDecodedPacket(timestampNanoseconds: packet.info.timestampNanoseconds)
        }
        return buffer.take()
    }

    func finish(_ clock: CaptureClock, bus: FlowEventBus) -> FlowEngine.Summary {
        // Workers drain one at a time. Publish directly rather than buffering
        // every open connection in a second array at EOF.
        state.clock = clock
        state.bus = bus
        return state.flush()
    }
}

// Owned by one run. Each task receives immutable input and one worker actor.
// The barrier between batches bounds queued work and preserves per-flow order.
private final class ParallelRun {
    let workers: [FlowWorker]
    let bus: FlowEventBus
    var clock = CaptureClock()
    var router: DecodedSession

    init(engine: FlowEngine, bus: FlowEventBus, count: Int, size: Int) throws {
        let c = engine.configuration
        guard (1...64).contains(count), (1...65536).contains(size),
            min(c.flowTable.maxActiveFlows, c.reassembler.maxActiveConnections,
                c.dns.maxPendingQueries, c.quic.maxActiveConnections,
                c.dtls.maxActiveConnections) >= count
        else { throw FlowEngine.ParallelError.invalidConfiguration }
        guard c.activeFlowInterval == nil else { throw FlowEngine.ParallelError.activeSnapshotsUnsupported }
        self.bus = bus
        router = DecodedSession(registry: c.decoders.selectingApplications(.none))
        workers = (0..<count).map { id in
            func share(_ n: Int) -> Int { n / count + (id < n % count ? 1 : 0) }
            var local = c
            local.flowTable.maxActiveFlows = share(c.flowTable.maxActiveFlows)
            local.reassembler.maxActiveConnections = share(c.reassembler.maxActiveConnections)
            local.dns.maxPendingQueries = share(c.dns.maxPendingQueries)
            local.quic.maxActiveConnections = share(c.quic.maxActiveConnections)
            local.dtls.maxActiveConnections = share(c.dtls.maxActiveConnections)
            return FlowWorker(engine: engine, configuration: local, listening: bus.subscriberCount > 0)
        }
    }

    func process(_ packets: [CapturedPacket]) async {
        guard !packets.isEmpty else { return }
        var lanes = [[Int]](repeating: [], count: workers.count)
        var owners: [Int] = []
        let listening = bus.subscriberCount > 0
        if listening { owners.reserveCapacity(packets.count) }
        for (i, packet) in packets.enumerated() {
            _ = clock.note(nanoseconds: packet.info.timestampNanoseconds)
            let key = route(packet)
            let lane = Int(UInt(bitPattern: key.hashValue) % UInt(workers.count))
            lanes[lane].append(i)
            if listening { owners.append(lane) }
        }
        let origin = clock.originNanoseconds!
        let events = await withTaskGroup(of: (Int, [Delivery]).self) { group in
            for (id, indices) in lanes.enumerated() where !indices.isEmpty {
                let worker = workers[id]
                group.addTask { (id, await worker.process(packets, indices: indices, origin: origin)) }
            }
            var output = [[Delivery]](repeating: [], count: workers.count)
            for await (id, part) in group { output[id] = part }
            return output
        }
        guard listening else { return }
        // Each worker already emitted in packet order. Replay routing decisions
        // to merge in linear time without sorting or copying large FlowEvents.
        var next = [Int](repeating: 0, count: workers.count)
        for (index, id) in owners.enumerated() {
            let lane = events[id]
            while next[id] < lane.count, lane[next[id]].index == index {
                bus.publish(lane[next[id]].event)
                next[id] += 1
            }
        }
    }

    // Symmetric host-pair routing. Read only fixed offsets for plain Ethernet
    // TCP, DNS and UDP/443. Other link types, tunnels, extension headers and VLANs use the
    // decoder's inner addresses to land on the same worker.
    private func route(_ packet: CapturedPacket) -> UInt64 {
        if packet.linkType == .ethernet, let pair = packet.data.withUnsafeBytes({ raw -> UInt64? in
            guard raw.count >= 34 else { return nil }
            func direct(_ proto: UInt8, _ start: Int) -> Bool {
                if proto == 6 { return true }
                guard proto == 17, raw.count >= start + 8 else { return false }
                let src = raw.loadUnaligned(fromByteOffset: start, as: UInt16.self).bigEndian
                let dst = raw.loadUnaligned(fromByteOffset: start + 2, as: UInt16.self).bigEndian
                return src == 53 || dst == 53 || src == 443 || dst == 443
            }
            if raw[12] == 8, raw[13] == 0, raw[14] == 0x45, direct(raw[23], 34) {
                let a = raw.loadUnaligned(fromByteOffset: 26, as: UInt32.self)
                let b = raw.loadUnaligned(fromByteOffset: 30, as: UInt32.self)
                return UInt64((a ^ b).bigEndian)
            }
            if raw.count >= 54, raw[12] == 0x86, raw[13] == 0xdd, raw[14] >> 4 == 6, direct(raw[20], 54) {
                let a = raw.loadUnaligned(fromByteOffset: 30, as: UInt64.self)
                let b = raw.loadUnaligned(fromByteOffset: 46, as: UInt64.self)
                return (a ^ b).bigEndian
            }
            return nil
        }) { return pair }
        router.decode(packet)
        return (router.sourceAddress?.low ?? 0) ^ (router.destinationAddress?.low ?? 0)
    }

    func finish() async -> FlowEngine.Summary {
        var result = FlowEngine.Summary()
        result.duration = clock.duration
        for worker in workers {
            let summary = await worker.finish(clock, bus: bus)
            result.packets += summary.packets
            result.flows += summary.flows
            result.transactions += summary.transactions
            result.files += summary.files
            result.weirds += summary.weirds
        }
        return result
    }
}
