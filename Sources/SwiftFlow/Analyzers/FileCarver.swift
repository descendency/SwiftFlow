import Foundation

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
    public var md5: String
    public var sha256: String

    public init(
        fuid: String, source: String, fromClient: Bool, mimeType: String?,
        totalBytes: Int, md5: String, sha256: String
    ) {
        self.fuid = fuid
        self.source = source
        self.fromClient = fromClient
        self.mimeType = mimeType
        self.totalBytes = totalBytes
        self.md5 = md5
        self.sha256 = sha256
    }
}

/// Streams a message body through SHA-256 and MD5, tracks its size, and
/// keeps a short prefix for MIME sniffing — so a file is hashed **in full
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
    private var md5 = Insecure.MD5()
    private(set) var totalBytes = 0
    private var prefix: [UInt8] = []
    private let prefixLimit = 512

    /// Feeds `bytes` (a body chunk) into the running hashes.
    mutating func update(_ bytes: ArraySlice<UInt8>) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeBytes { raw in
            sha256.update(bufferPointer: raw)
            md5.update(bufferPointer: raw)
        }
        totalBytes += bytes.count
        if prefix.count < prefixLimit {
            prefix.append(contentsOf: bytes.prefix(prefixLimit - prefix.count))
        }
    }

    /// Finalizes into a ``FileObject``, or nil if no body bytes were seen.
    func finalize(fuid: String, source: String, fromClient: Bool) -> FileObject? {
        guard totalBytes > 0 else { return nil }
        return FileObject(
            fuid: fuid,
            source: source,
            fromClient: fromClient,
            mimeType: MIMESniffer.sniff(prefix),
            totalBytes: totalBytes,
            md5: Self.hex(md5.finalize()),
            sha256: Self.hex(sha256.finalize())
        )
    }

    private static func hex<D: Sequence>(_ digest: D) -> String where D.Element == UInt8 {
        digest.map { String(format: "%02x", $0) }.joined()
    }
}

/// Minimal content-based file-type detection from the leading bytes — the
/// common magic numbers, in the spirit of Zeek's file-type signatures. Not
/// exhaustive; unknown content returns nil.
///
/// *Candidate to migrate down into SwiftPacket:* a pure function of bytes.
public enum MIMESniffer {
    public static func sniff(_ bytes: [UInt8]) -> String? {
        guard !bytes.isEmpty else { return nil }

        if bytes.starts(with: [0x89, 0x50, 0x4E, 0x47]) { return "image/png" }
        if bytes.starts(with: [0xFF, 0xD8, 0xFF]) { return "image/jpeg" }
        if bytes.starts(with: [0x47, 0x49, 0x46, 0x38]) { return "image/gif" }
        if bytes.count >= 12,
            bytes.starts(with: [0x52, 0x49, 0x46, 0x46]),
            bytes[8..<12].elementsEqual([0x57, 0x45, 0x42, 0x50])
        {
            return "image/webp"
        }
        if bytes.starts(with: [0x25, 0x50, 0x44, 0x46]) { return "application/pdf" }  // %PDF
        if bytes.starts(with: [0x50, 0x4B, 0x03, 0x04]) { return "application/zip" }  // PK..
        if bytes.starts(with: [0x1F, 0x8B]) { return "application/gzip" }
        if bytes.starts(with: [0x42, 0x5A, 0x68]) { return "application/x-bzip2" }  // BZh
        if bytes.starts(with: [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00]) { return "application/x-xz" }
        if bytes.starts(with: [0x28, 0xB5, 0x2F, 0xFD]) { return "application/zstd" }
        if bytes.starts(with: [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
            return "application/x-7z-compressed"
        }
        if bytes.starts(with: [0x7F, 0x45, 0x4C, 0x46]) { return "application/x-executable" }  // ELF
        if bytes.starts(with: [0x4D, 0x5A]) { return "application/x-dosexec" }  // MZ (PE)
        if bytes.starts(with: [0xCF, 0xFA, 0xED, 0xFE])
            || bytes.starts(with: [0xFE, 0xED, 0xFA, 0xCF])
            || bytes.starts(with: [0xCE, 0xFA, 0xED, 0xFE])
            || bytes.starts(with: [0xFE, 0xED, 0xFA, 0xCE])
            || bytes.starts(with: [0xCA, 0xFE, 0xBA, 0xBE])
        {
            return "application/x-mach-binary"
        }
        if bytes.starts(with: [0x00, 0x61, 0x73, 0x6D]) { return "application/wasm" }
        if bytes.starts(with: [0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33, 0x00]) {
            return "application/vnd.sqlite3"
        }
        if bytes.count >= 8, bytes[4..<8].elementsEqual([0x66, 0x74, 0x79, 0x70]) {
            return "video/mp4"
        }
        if bytes.starts(with: [0x42, 0x4D]) { return "image/bmp" }
        if bytes.starts(with: [0x25, 0x21, 0x50, 0x53]) { return "application/postscript" }

        // Trim leading ASCII whitespace for text-based markup checks.
        let trimmed = bytes.drop { $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D }
        if startsWithCaseInsensitive(trimmed, "<!doctype html")
            || startsWithCaseInsensitive(trimmed, "<html")
        {
            return "text/html"
        }
        if startsWithCaseInsensitive(trimmed, "<?xml") { return "text/xml" }
        // Fall back to text if the prefix is all printable/whitespace ASCII.
        if bytes.allSatisfy({ $0 == 9 || $0 == 10 || $0 == 13 || (0x20...0x7E).contains($0) }) {
            return "text/plain"
        }
        return nil
    }

    private static func startsWithCaseInsensitive(
        _ slice: ArraySlice<UInt8>, _ asciiLower: StaticString
    ) -> Bool {
        let target = asciiLower.utf8CodeUnitCount
        guard slice.count >= target else { return false }
        return asciiLower.withUTF8Buffer { expected in
            var idx = slice.startIndex
            for i in 0..<target {
                var b = slice[idx]
                if b >= 0x41 && b <= 0x5A { b += 0x20 }
                if b != expected[i] { return false }
                idx = slice.index(after: idx)
            }
            return true
        }
    }
}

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
