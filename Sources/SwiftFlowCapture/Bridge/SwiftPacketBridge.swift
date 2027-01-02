import Foundation
import SwiftFlowCore
import SwiftPacketCapture
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// SwiftPacket bridge — the ONE file allowed to call SwiftPacket capture
// and file-format APIs that aren't exercised elsewhere, so upstream
// churn breaks here and nowhere else. (SwiftBeat's identical seam
// absorbed the entire SwiftPacket 0.2.0 update with zero changes to the
// rest of that codebase; SwiftFlow keeps the same discipline.)
//
// The decode-layer types SwiftFlow deliberately builds on —
// `CapturedPacket`, `StackDecoder`/`DecodedStack`, `IPDefragmenter`,
// layer values, and checksum validation — are part of SwiftFlow's own
// surface (`DecodedSession`, `defragmented`) and are exercised by the
// test suite directly; this file is the seam for everything else.
// ─────────────────────────────────────────────────────────────────────

/// A capture-file source: classic pcap via libpcap (streaming, with
/// kernel-compiled filters) or pcapng via SwiftPacket's pure-Swift reader
/// (which also understands Linux SLL and multi-interface link types), with
/// the filter evaluated in userspace via `MultiLinkBPFProgram`.
public struct FileSource: Sendable {
    private let source: any PacketSource
    /// Set only on the pcapng path; the pcap path filters via libpcap.
    private let userspaceFilter: MultiLinkBPFProgram?

    fileprivate init(
        source: any PacketSource,
        userspaceFilter: MultiLinkBPFProgram?
    ) {
        self.source = source
        self.userspaceFilter = userspaceFilter
    }

    /// The underlying SwiftPacket `PacketSource` (for callers that want direct
    /// access to `packetBatches` or `forEachBorrowedPacket` when unfiltered).
    public var underlyingSource: any PacketSource { source }

    /// A single-pass async sequence of the file's (filtered) packets.
    public func packets() -> FilteredPackets {
        FilteredPackets(
            base: source.packets(),
            filter: userspaceFilter)
    }

    /// `PacketSequence` with an optional userspace BPF filter applied.
    public struct FilteredPackets: AsyncSequence, Sendable {
        public typealias Element = CapturedPacket
        let base: PacketSequence
        let filter: MultiLinkBPFProgram?

        public func makeAsyncIterator() -> AsyncIterator {
            AsyncIterator(base: base.makeAsyncIterator(), filter: filter)
        }

        public struct AsyncIterator: AsyncIteratorProtocol {
            var base: PacketSequence.AsyncIterator
            let filter: MultiLinkBPFProgram?

            public mutating func next() async throws -> CapturedPacket? {
                while let packet = try await base.next() {
                    if let filter, try !filter.matches(packet) { continue }
                    return packet
                }
                return nil
            }
        }
    }
}

/// Opens a capture file for reading, optionally applying a BPF filter.
/// Classic pcap streams through libpcap; pcapng (and files with non-Ethernet
/// link types like Linux SLL) go through SwiftPacket's pure-Swift reader with
/// the filter evaluated in userspace via `MultiLinkBPFProgram`.
///
/// Needs no special privileges.
public func openFileSource(path: String, filter: String? = nil) throws -> FileSource {
    let url = URL(fileURLWithPath: path)

    // Classic pcap keeps the streaming libpcap path; pcapng (or anything else)
    // goes through the pure-Swift reader, which understands multi-interface
    // pcapng blocks and metadata.
    if try CaptureFile.detectFormat(contentsOf: url) == .pcap {
        let reader = try PcapFileReader(path: path)
        if let filter {
            try reader.setFilter(filter)
        }
        return FileSource(source: reader, userspaceFilter: nil)
    }

    let reader = try CaptureFileReader(contentsOf: url)
    let program = try filter.map {
        try MultiLinkBPFProgram($0, initialLinkType: reader.linkType)
    }
    return FileSource(source: reader, userspaceFilter: program)
}

/// Opens a capture file whose packets have `skipping` bytes before the first
/// header, such as those of a device that copies traffic. The filter applies to
/// what follows these bytes.
public func openFileSource(path: String, filter: String? = nil, skipping count: Int) throws -> FileSource {
    guard count > 0 else { return try openFileSource(path: path, filter: filter) }
    let url = URL(fileURLWithPath: path)
    let base: any PacketSource =
        try CaptureFile.detectFormat(contentsOf: url) == .pcap ? PcapFileReader(path: path) : CaptureFileReader(contentsOf: url)
    return try FileSource(skipping: count, of: base, filter: filter)
}

extension FileSource {
    fileprivate init(skipping count: Int, of base: any PacketSource, filter: String?) throws {
        // A filter of libpcap would look at the packets with the leading bytes.
        self.init(
            source: LeadingBytesSource(base, skipping: count),
            userspaceFilter: try filter.map { try MultiLinkBPFProgram($0, initialLinkType: base.linkType) })
    }
}

extension CapturedPacket {
    /// On-wire byte count of the packet, which exceeds `data.count` when a
    /// snapshot length truncated it.
    public var byteCount: Int {
        max(data.count, info.originalLength)
    }
}

/// Opens a live capture on the named interface, optionally applying a
/// kernel-side BPF filter.
///
/// Requires capture privileges (`/dev/bpf*` access on macOS — run under
/// sudo or install a ChmodBPF-style rule; CAP_NET_RAW on Linux).
public func openLiveSource(interface: String, filter: String? = nil) throws -> LiveCapture {
    let capture = try LiveCapture(interface: interface)
    if let filter {
        try capture.setFilter(filter)
    }
    return capture
}

/// A live capture whose packets lose a fixed number of bytes before the first header.
public struct LiveSource: Sendable {
    public let capture: LiveCapture
    private let source: FileSource

    fileprivate init(capture: LiveCapture, source: FileSource) { (self.capture, self.source) = (capture, source) }

    public func packets() -> FileSource.FilteredPackets { source.packets() }
}

/// Opens a live capture whose packets have `skipping` bytes before the first
/// header. The filter applies to what follows these bytes, so the kernel then
/// delivers every packet.
public func openLiveSource(interface: String, filter: String? = nil, skipping count: Int) throws -> LiveSource {
    guard count > 0 else {
        let capture = try openLiveSource(interface: interface, filter: filter)
        return LiveSource(capture: capture, source: FileSource(source: capture, userspaceFilter: nil))
    }
    let capture = try LiveCapture(interface: interface)
    return LiveSource(capture: capture, source: try FileSource(skipping: count, of: capture, filter: filter))
}

/// End-of-capture kernel counters for a live capture. `dropped` is the
/// kernel buffer shortfall — packets the capture never saw; monitors report
/// it so downstream gaps can be attributed to capture loss rather than the
/// network.
public struct CaptureLossReport: Sendable {
    public let received: UInt64
    public let dropped: UInt64
    public let interfaceDropped: UInt64

    public init(received: UInt64, dropped: UInt64, interfaceDropped: UInt64) {
        self.received = received
        self.dropped = dropped
        self.interfaceDropped = interfaceDropped
    }

    /// Fraction of packets dropped, 0…1.
    public var dropRate: Double {
        let total = received + dropped
        return total == 0 ? 0 : Double(dropped) / Double(total)
    }

    public var summaryText: String {
        String(
            format: "capture: %llu received, %llu dropped (%.2f%%), %llu interface-dropped",
            received, dropped, dropRate * 100, interfaceDropped
        )
    }
}

/// Reads the kernel's capture counters from a live capture, or nil when the
/// engine can't report them.
public func captureLossReport(for capture: LiveCapture) -> CaptureLossReport? {
    guard let stats = try? capture.statistics() else { return nil }
    return CaptureLossReport(
        received: stats.received,
        dropped: stats.dropped,
        interfaceDropped: stats.interfaceDropped
    )
}
