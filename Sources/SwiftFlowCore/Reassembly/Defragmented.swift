import Foundation
import SwiftPacketCore
import SwiftPacketReassembly

extension AsyncSequence where Element == CapturedPacket, Self: Sendable {
    /// Wraps a packet stream so fragmented IPv4/IPv6 datagrams arrive
    /// reassembled: fragments are buffered (never delivered downstream) and
    /// the completed datagram is delivered once. Non-fragments pass through
    /// byte-identical.
    ///
    /// The stage is a `CapturedPacket → CapturedPacket` adapter, so it
    /// composes with any other pipeline stage without re-framing (design
    /// principle: adapters preserve `CapturedPacket`). A reassembled datagram
    /// is a bare IP packet with ``LinkType/raw``, which the standard decoder
    /// registry decodes like any other link type — no synthetic Ethernet
    /// header (the hack SwiftBeat needed before SwiftPacket's defragmenter
    /// could round-trip `CapturedPacket`).
    ///
    /// Bounds: buffering is capped by `configuration` (per-datagram bytes and
    /// fragment count, total datagrams, and a reassembly timeout), so a flood
    /// of first-fragments cannot exhaust memory.
    public func defragmented(
        registry: DecoderRegistry = .standard,
        configuration: IPDefragmenter.Configuration = IPDefragmenter.Configuration()
    ) -> DefragmentedPackets<Self> {
        DefragmentedPackets(
            base: self,
            registry: registry,
            configuration: configuration)
    }
}

/// The async-sequence adapter behind `defragmented(registry:configuration:)`.
public struct DefragmentedPackets<Base: AsyncSequence & Sendable>: AsyncSequence, Sendable
where Base.Element == CapturedPacket {
    public typealias Element = CapturedPacket

    let base: Base
    let registry: DecoderRegistry
    let configuration: IPDefragmenter.Configuration

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(
            base: base.makeAsyncIterator(),
            registry: registry,
            defragmenter: IPDefragmenter.Engine(configuration: configuration)
        )
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        var base: Base.AsyncIterator
        let registry: DecoderRegistry
        var defragmenter: IPDefragmenter.Engine

        public mutating func next() async throws -> CapturedPacket? {
            while let captured = try await base.next() {
                // Fast path: skip decoding for guaranteed non-fragments across
                // Ethernet, VLAN, Linux SLL/SLL2, loopback, and Raw IP.
                if Self.definitelyNotFragment(captured) {
                    return captured
                }

                // Synchronous value-type engine (SwiftPacket 0.4): zero actor
                // hops, O(1) LRU eviction, and exact nanosecond timeout aging.
                switch defragmenter.process(captured, using: registry) {
                case .passThrough(let packet):
                    return packet
                case .incomplete:
                    continue
                case .reassembled(let reassembled):
                    return reassembled
                }
            }
            return nil
        }

        /// Fast byte-level negative check delegating to SwiftPacket 0.4's
        /// `IPDefragmenter.mayBeFragment(_:)`. `false` means "might be a
        /// fragment — decode and ask the defragmenter".
        static func definitelyNotFragment(_ captured: CapturedPacket) -> Bool {
            !IPDefragmenter.mayBeFragment(captured)
        }
    }
}
