import Foundation
import SwiftPacket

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
/// (which also understands Linux SLL and other link types), with the filter
/// evaluated in userspace.
public struct FileSource: Sendable {
    private let source: any PacketSource
    /// Set only on the pcapng path; the pcap path filters via libpcap.
    private let userspaceFilter: BPFProgram?
    /// Retained so multi-interface pcapng files whose packets switch link
    /// types compile a matching BPF program per link type (SwiftPacket 0.3
    /// enforces link-type matching in `BPFProgram.matches(_:)`).
    private let filterExpression: String?

    fileprivate init(
        source: any PacketSource,
        userspaceFilter: BPFProgram?,
        filterExpression: String? = nil
    ) {
        self.source = source
        self.userspaceFilter = userspaceFilter
        self.filterExpression = filterExpression
    }

    /// A single-pass async sequence of the file's (filtered) packets.
    public func packets() -> FilteredPackets {
        FilteredPackets(
            base: source.packets(),
            filter: userspaceFilter,
            filterExpression: filterExpression)
    }

    /// `PacketSequence` with an optional userspace BPF filter applied.
    public struct FilteredPackets: AsyncSequence, Sendable {
        public typealias Element = CapturedPacket
        let base: PacketSequence
        let filter: BPFProgram?
        let filterExpression: String?

        public func makeAsyncIterator() -> AsyncIterator {
            var cache: [LinkType: BPFProgram] = [:]
            if let filter { cache[filter.linkType] = filter }
            return AsyncIterator(
                base: base.makeAsyncIterator(),
                filterExpression: filterExpression,
                programsByLinkType: cache)
        }

        public struct AsyncIterator: AsyncIteratorProtocol {
            var base: PacketSequence.AsyncIterator
            let filterExpression: String?
            var programsByLinkType: [LinkType: BPFProgram]

            public mutating func next() async throws -> CapturedPacket? {
                while let packet = try await base.next() {
                    guard let filterExpression else { return packet }
                    let program: BPFProgram
                    if let cached = programsByLinkType[packet.linkType] {
                        program = cached
                    } else {
                        let compiled = try BPFProgram(filterExpression, linkType: packet.linkType)
                        programsByLinkType[packet.linkType] = compiled
                        program = compiled
                    }
                    if !program.matches(packet) { continue }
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
/// the filter evaluated in userspace.
///
/// Needs no special privileges.
public func openFileSource(path: String, filter: String? = nil) throws -> FileSource {
    let url = URL(fileURLWithPath: path)

    // Classic pcap magic (either byte order, µs or ns timestamps) keeps the
    // streaming libpcap path; anything else is handed to the pure-Swift
    // reader, which knows pcapng.
    let handle = try FileHandle(forReadingFrom: url)
    defer { try? handle.close() }
    let magicBytes = try handle.read(upToCount: 4) ?? Data()
    let magic =
        magicBytes.count == 4
        ? magicBytes.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        : 0
    let classicMagics: Set<UInt32> = [
        0xA1B2_C3D4, 0xD4C3_B2A1,  // microsecond, LE/BE
        0xA1B2_3C4D, 0x4D3C_B2A1,  // nanosecond, LE/BE
    ]

    if classicMagics.contains(magic) {
        let reader = try PcapFileReader(path: path)
        if let filter {
            try reader.setFilter(filter)
        }
        return FileSource(source: reader, userspaceFilter: nil)
    }

    let reader = try CaptureFileReader(contentsOf: url)
    let program = try filter.map {
        try BPFProgram($0, linkType: reader.linkType)
    }
    return FileSource(source: reader, userspaceFilter: program, filterExpression: filter)
}

extension CapturedPacket {
    /// On-wire byte count of the captured packet.
    public var byteCount: Int {
        data.count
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
