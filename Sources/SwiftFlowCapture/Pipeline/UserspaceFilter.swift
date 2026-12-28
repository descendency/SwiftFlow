import Foundation
import SwiftFlowCore
import SwiftPacketCapture
import SwiftPacketCore

extension AsyncSequence where Element == CapturedPacket, Self: Sendable {
    /// Filters the stream through a userspace-compiled BPF program — the
    /// same tcpdump expression syntax a kernel filter takes, evaluated on
    /// each packet's bytes. For sources that can't filter at the kernel
    /// (pcapng files, replayed fixtures, already-composed pipelines), this
    /// keeps the pipeline shape uniform: a `CapturedPacket → CapturedPacket`
    /// stage like ``defragmented(registry:configuration:)``.
    ///
    /// - Parameters:
    ///   - expression: a BPF filter expression (`"udp port 53"`).
    ///   - linkType: the link type of the packets in the stream (the
    ///     source's `linkType`).
    /// - Throws: if the expression does not compile.
    public func filtered(
        _ expression: String,
        linkType: LinkType = .ethernet
    ) throws -> FilteredCapturedPackets<Self> {
        FilteredCapturedPackets(
            base: self,
            program: try MultiLinkBPFProgram(expression, initialLinkType: linkType),
            linkType: linkType)
    }
}

/// The async-sequence adapter behind `filtered(_:linkType:)`.
///
/// Backed by SwiftPacket 0.4's `MultiLinkBPFProgram` so streams mixing link
/// types (e.g. multi-interface pcapng or `LinkType.raw` reassembled datagrams
/// after `.defragmented()`) evaluate the filter accurately per packet. A packet
/// whose link type the expression has no meaning for (`ether host` on raw IP)
/// does not match.
public struct FilteredCapturedPackets<Base: AsyncSequence & Sendable>: AsyncSequence, Sendable
where Base.Element == CapturedPacket {
    public typealias Element = CapturedPacket

    let base: Base
    let program: MultiLinkBPFProgram
    let linkType: LinkType

    public func makeAsyncIterator() -> AsyncIterator {
        AsyncIterator(base: base.makeAsyncIterator(), program: program, linkType: linkType)
    }

    public struct AsyncIterator: AsyncIteratorProtocol {
        var base: Base.AsyncIterator
        let program: MultiLinkBPFProgram
        let linkType: LinkType
        private var unsupported: Set<LinkType> = []

        init(base: Base.AsyncIterator, program: MultiLinkBPFProgram, linkType: LinkType) {
            self.base = base
            self.program = program
            self.linkType = linkType
        }

        public mutating func next() async throws -> CapturedPacket? {
            while let packet = try await base.next() {
                if try matches(packet) { return packet }
            }
            return nil
        }

        private mutating func matches(_ packet: CapturedPacket) throws -> Bool {
            guard packet.linkType != linkType else { return try program.matches(packet) }
            guard !unsupported.contains(packet.linkType) else { return false }
            do {
                return try program.matches(packet)
            } catch {
                unsupported.insert(packet.linkType)
                return false
            }
        }
    }
}
