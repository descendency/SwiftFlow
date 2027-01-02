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

    func process(
        _ packets: [CapturedPacket], indices: [Int], tunnels: [Int: RoutedTunnel], origin: Int64
    ) -> [Delivery] {
        state.isRouted = true
        if state.clock.origin == nil { _ = state.clock.note(nanoseconds: origin) }
        for index in indices {
            buffer.index = index
            let packet = packets[index]
            state.routed = tunnels.isEmpty ? nil : tunnels[index]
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
    let router: StackDecoder
    var routingStack = DecodedStack()
    var directRoutes = DirectTransferRoutes()
    var tunnels: TunnelRouter

    init(engine: FlowEngine, bus: FlowEventBus, count: Int, size: Int) throws {
        let c = engine.configuration
        guard (1...64).contains(count), (1...65536).contains(size),
            min(c.flowTable.maxActiveFlows, c.reassembler.maxActiveConnections,
                c.dns.maxPendingQueries, c.quic.maxActiveConnections,
                c.dtls.maxActiveConnections) >= count
        else { throw FlowEngine.ParallelError.invalidConfiguration }
        guard c.activeFlowInterval == nil else { throw FlowEngine.ParallelError.activeSnapshotsUnsupported }
        self.bus = bus
        router = StackDecoder(
            registry: c.decoders.selectingApplications(.none), tunnelLimit: c.maxTunnelDepth)
        tunnels = TunnelRouter(configuration: c)
        workers = (0..<count).map { id in
            func share(_ n: Int) -> Int { n / count + (id < n % count ? 1 : 0) }
            var local = c
            local.flowTable.maxActiveFlows = share(c.flowTable.maxActiveFlows)
            local.reassembler.maxActiveConnections = share(c.reassembler.maxActiveConnections)
            local.dns.maxPendingQueries = share(c.dns.maxPendingQueries)
            local.quic.maxActiveConnections = share(c.quic.maxActiveConnections)
            local.dtls.maxActiveConnections = share(c.dtls.maxActiveConnections)
            local.datagrams.maxPending = max(1, share(c.datagrams.maxPending))
            local.dnp3.maxActiveFlows = max(1, share(c.dnp3.maxActiveFlows))
            return FlowWorker(engine: engine, configuration: local, listening: bus.subscriberCount > 0)
        }
    }

    func process(_ packets: [CapturedPacket]) async {
        guard !packets.isEmpty else { return }
        var lanes = [[Int]](repeating: [], count: workers.count)
        var owners: [Int] = []
        var routed: [Int: RoutedTunnel] = [:]
        var outside: [Int: [FlowEvent]] = [:]
        let listening = bus.subscriberCount > 0
        if listening { owners.reserveCapacity(packets.count) }
        for (i, packet) in packets.enumerated() {
            let time = clock.note(nanoseconds: packet.info.timestampNanoseconds)
            var isTunnel = false
            let hash = MonitorRoute.hash(packet, scratch: &routingStack, fallback: router, isTunnel: &isTunnel)
            let key = directRoutes.route(packet, hash)
            if isTunnel { routed[i] = tunnels.follow(packet, at: time) }
            let found = tunnels.takeEvents(at: time)
            if listening, !found.isEmpty { outside[i] = found }
            let lane = Int(key.multipliedFullWidth(by: UInt64(workers.count)).high)
            lanes[lane].append(i)
            if listening { owners.append(lane) }
        }
        let origin = clock.originNanoseconds!
        let events = await withTaskGroup(of: (Int, [Delivery]).self) { group in
            for (id, indices) in lanes.enumerated() where !indices.isEmpty {
                let worker = workers[id]
                group.addTask { [routed] in
                    (id, await worker.process(packets, indices: indices, tunnels: routed, origin: origin))
                }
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
            if !outside.isEmpty { for event in outside[index] ?? [] { bus.publish(event) } }
            let lane = events[id]
            while next[id] < lane.count, lane[next[id]].index == index {
                bus.publish(lane[next[id]].event)
                next[id] += 1
            }
        }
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
            result.exportedFlows += summary.exportedFlows
            result.exportedCounters += summary.exportedCounters
            result.unread.add(summary.unread)
        }
        for event in tunnels.flush(at: clock.end) { bus.publish(event) }
        result.flows += tunnels.flowsCreated
        return result
    }
}
