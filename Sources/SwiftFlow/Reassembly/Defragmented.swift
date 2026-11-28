import Foundation
import SwiftPacket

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
            defragmenter: IPDefragmenter(configuration: configuration)
        )
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        var base: Base.AsyncIterator
        let registry: DecoderRegistry
        let defragmenter: IPDefragmenter

        public mutating func next() async throws -> CapturedPacket? {
            while let captured = try await base.next() {
                // Fast path: an Ethernet IPv4 packet whose fragment fields
                // are zero (or an un-extended IPv6 header) can't be a
                // fragment — skip the decode and the actor hop.
                if Self.definitelyNotFragment(captured) {
                    return captured
                }

                switch await defragmenter.process(captured, using: registry) {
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

        /// A byte-level negative check for the common cases. `false` means
        /// "might be a fragment — decode and ask the defragmenter".
        static func definitelyNotFragment(_ captured: CapturedPacket) -> Bool {
            guard captured.linkType == .ethernet else { return false }
            let data = captured.data
            guard data.count >= 34 else { return true }  // too short for IP + fragment fields

            var offset = data.startIndex + 12
            var etherType = UInt16(data[offset]) << 8 | UInt16(data[offset + 1])
            offset += 2
            if etherType == 0x8100, data.count >= 38 {  // single 802.1Q tag
                etherType = UInt16(data[offset + 2]) << 8 | UInt16(data[offset + 3])
                offset += 4
            }

            switch etherType {
            case 0x0800:  // IPv4: flags+offset at bytes 6–7 of the header
                let fragmentField = UInt16(data[offset + 6]) << 8 | UInt16(data[offset + 7])
                return fragmentField & 0x3FFF == 0  // no MF, no offset
            case 0x86DD:  // IPv6: a plain transport next-header means no fragment ext
                let nextHeader = data[offset + 6]
                return nextHeader == 6 || nextHeader == 17 || nextHeader == 58
            case 0x8100, 0x88A8, 0x8847, 0x8848, 0x8864:
                // Nested VLAN, 802.1ad QinQ, MPLS, or PPPoE — let the full decode decide.
                return false
            default:
                return true  // not IP at all
            }
        }
    }
}
