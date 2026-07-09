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

    fileprivate init(source: any PacketSource, userspaceFilter: BPFProgram?) {
        self.source = source
        self.userspaceFilter = userspaceFilter
    }

    /// A single-pass async sequence of the file's (filtered) packets.
    public func packets() -> FilteredPackets {
        FilteredPackets(base: source.packets(), filter: userspaceFilter)
    }

    /// `PacketSequence` with an optional userspace BPF filter applied.
    public struct FilteredPackets: AsyncSequence, Sendable {
        public typealias Element = CapturedPacket
        let base: PacketSequence
        let filter: BPFProgram?

        public func makeAsyncIterator() -> AsyncIterator {
            AsyncIterator(base: base.makeAsyncIterator(), filter: filter)
        }

        public struct AsyncIterator: AsyncIteratorProtocol {
            var base: PacketSequence.AsyncIterator
            let filter: BPFProgram?

            public mutating func next() async throws -> CapturedPacket? {
                while let packet = try await base.next() {
                    if let filter, !filter.matches(packet) { continue }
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
    let magicBytes = try handle.read(upToCount: 4) ?? Data()
    try handle.close()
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
    return FileSource(source: reader, userspaceFilter: program)
}

extension CapturedPacket {
    /// On-wire byte count of the captured packet.
    public var byteCount: Int {
        data.count
    }
}
