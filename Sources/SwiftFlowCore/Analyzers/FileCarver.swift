import Foundation
import SwiftPacketCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// One carved file: its hashes, sniffed type, size, and direction. A plain
/// value type carried on a ``Transaction`` (and later published as its own
/// event by the F7 facade).
public struct FileObject: Codable, Sendable, Equatable {
    /// A Zeek-style file id (`F` + base62).
    public var fuid: String
    /// The analyzer that produced the file (`"HTTP"`).
    public var source: String
    /// Whether the client sent the file (an upload / request body) rather
    /// than received it (a download / response body).
    public var fromClient: Bool
    /// The sniffed MIME type, or nil if unrecognized.
    public var mimeType: String?
    /// Total body bytes seen — the whole body, even past any detection
    /// inspect limit; the hashes cover all of it.
    public var totalBytes: Int
    /// Empty when MD5 was turned off (``AnalyzerRegistry/computesMD5``).
    public var md5: String
    public var sha256: String
    /// The name that the protocol gives, as for an attachment.
    public var name: String?

    public init(
        fuid: String, source: String, fromClient: Bool, mimeType: String?,
        totalBytes: Int, md5: String, sha256: String, name: String? = nil
    ) {
        self.name = name
        self.fuid = fuid
        self.source = source
        self.fromClient = fromClient
        self.mimeType = mimeType
        self.totalBytes = totalBytes
        self.md5 = md5
        self.sha256 = sha256
    }
}

/// An analyzer that carves files, so ``AnalyzerRegistry`` can tell it whether
/// to compute their MD5.
protocol FileCarvingAnalyzer: ProtocolAnalyzer {
    init(connection: TCPConnectionID, computesMD5: Bool)
}

/// Streams a message body through SHA-256 and optionally MD5, tracks its size,
/// and keeps a short prefix for MIME sniffing — so a file is hashed **in full
/// without ever buffering the whole thing**. This
/// hash-past-the-inspect-cap property is the carver's key correctness
/// point: detection buffers stay bounded while hashes stay exact.
///
/// `@unchecked` because swift-crypto's Linux hash contexts (`SHA256`,
/// `Insecure.MD5`) lack the `Sendable` annotation CryptoKit's carry on
/// Apple platforms; they are value-semantic structs with no shared state,
/// and every `FileHasher` copy owns its own.
struct FileHasher: @unchecked Sendable {
    private var sha256 = SHA256()
    /// `nil` when MD5 is turned off.
    private var md5: Insecure.MD5?
    private(set) var totalBytes = 0
    private var prefix: [UInt8] = []
    private let prefixLimit = 512

    init(computesMD5: Bool) {
        md5 = computesMD5 ? Insecure.MD5() : nil
    }

    /// Feeds `bytes` (a body chunk) into the running hashes.
    mutating func update(_ bytes: Data) {
        bytes.withUnsafeBytes { update($0) }
    }

    /// Feeds `bytes` (a body chunk) into the running hashes.
    mutating func update(_ bytes: ArraySlice<UInt8>) {
        bytes.withUnsafeBytes { update($0) }
    }

    mutating func update(_ raw: UnsafeRawBufferPointer) {
        guard !raw.isEmpty else { return }
        sha256.update(bufferPointer: raw)
        md5?.update(bufferPointer: raw)
        totalBytes += raw.count
        if prefix.count < prefixLimit {
            prefix.append(contentsOf: raw.prefix(prefixLimit - prefix.count))
        }
    }

    /// Finalizes into a ``FileObject``, or nil if no body bytes were seen.
    func finalize(source: String, fromClient: Bool) -> FileObject? {
        guard totalBytes > 0 else { return nil }
        return FileObject(
            fuid: FileUID.generate(),
            source: source,
            fromClient: fromClient,
            mimeType: MIMESniffer.sniff(prefix),
            totalBytes: totalBytes,
            md5: md5.map { Self.hex($0.finalize()) } ?? "",
            sha256: Self.hex(sha256.finalize())
        )
    }

    private static func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 {
        String(unsafeUninitializedCapacity: 64) { text in
            var count = 0
            for byte in digest {
                for digit in [byte >> 4, byte & 15] {
                    text[count] = digit < 10 ? 0x30 + digit : 0x57 + digit
                    count += 1
                }
            }
            return count
        }
    }
}

/// Puts the parts of one file in order and hashes it.
struct FileAssembler: Sendable {
    private var hasher: FileHasher
    private var next: UInt64 = 0
    /// The parts that arrived ahead of their turn.
    private var waiting: [UInt64: Data] = [:]
    private(set) var waitingBytes = 0
    /// A part is missing or was replaced.
    private var isBroken = false

    init(computesMD5: Bool) { hasher = FileHasher(computesMD5: computesMD5) }

    /// Takes the part that starts at `offset`. `room` is how much may wait.
    mutating func add(_ data: Data, at offset: UInt64, room: inout Int, isWrite: Bool = false) {
        guard !isBroken, !data.isEmpty else { return }
        guard offset <= next else {
            guard data.count <= room, waiting[offset] == nil else { return lose(&room) }
            waiting[offset] = Data(data)
            waitingBytes += data.count
            room -= data.count
            return
        }
        guard offset == next else {
            // Reading a part again brings nothing new, writing one may.
            if isWrite { isBroken = true }
            return
        }
        hasher.update(data)
        next += UInt64(data.count)
        while let part = waiting.removeValue(forKey: next) {
            hasher.update(part)
            next += UInt64(part.count)
            waitingBytes -= part.count
            room += part.count
        }
    }

    /// Notes that a part is missing.
    mutating func lose(_ room: inout Int) {
        room += waitingBytes
        (isBroken, waiting, waitingBytes) = (true, [:], 0)
    }

    /// The whole file, or `nil` if a part is missing.
    func finalize(source: String, fromClient: Bool) -> FileObject? {
        isBroken || !waiting.isEmpty ? nil : hasher.finalize(source: source, fromClient: fromClient)
    }
}

/// Content-based file-type detection from leading magic bytes, re-exporting
/// `SwiftPacketCore.MIMESniffer` (images, archives, executables, audio/video,
/// documents, PEM, markup, and ASCII text) without ambiguity when callers
/// import both `SwiftFlow` and `SwiftPacket`.
public typealias MIMESniffer = SwiftPacketCore.MIMESniffer

/// Generates Zeek-style file ids: an `F` prefix plus 17 base62 characters.
public enum FileUID {
    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        FlowUID.generate(prefix: "F", using: &generator)
    }

    public static func generate() -> String {
        var generator = SystemRandomNumberGenerator()
        return generate(using: &generator)
    }
}
