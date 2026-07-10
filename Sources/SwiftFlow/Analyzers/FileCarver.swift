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
        sha256.update(data: Data(bytes))
        md5.update(data: Data(bytes))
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
        func startsWith(_ prefix: [UInt8]) -> Bool {
            bytes.count >= prefix.count && Array(bytes.prefix(prefix.count)) == prefix
        }

        if startsWith([0x89, 0x50, 0x4E, 0x47]) { return "image/png" }
        if startsWith([0xFF, 0xD8, 0xFF]) { return "image/jpeg" }
        if startsWith([0x47, 0x49, 0x46, 0x38]) { return "image/gif" }
        if startsWith([0x25, 0x50, 0x44, 0x46]) { return "application/pdf" }  // %PDF
        if startsWith([0x50, 0x4B, 0x03, 0x04]) { return "application/zip" }  // PK..
        if startsWith([0x1F, 0x8B]) { return "application/gzip" }
        if startsWith([0x7F, 0x45, 0x4C, 0x46]) { return "application/x-executable" }  // ELF
        if startsWith([0x4D, 0x5A]) { return "application/x-dosexec" }  // MZ (PE)
        if startsWith([0x42, 0x4D]) { return "image/bmp" }
        if startsWith([0x25, 0x21, 0x50, 0x53]) { return "application/postscript" }
        if startsWith(Array("<!DOCTYPE html".utf8)) || startsWith(Array("<html".utf8)) {
            return "text/html"
        }
        if startsWith(Array("<?xml".utf8)) { return "text/xml" }
        // Fall back to text if the prefix is all printable/whitespace ASCII.
        if !bytes.isEmpty,
            bytes.allSatisfy({ $0 == 9 || $0 == 10 || $0 == 13 || (0x20...0x7E).contains($0) })
        {
            return "text/plain"
        }
        return nil
    }
}

/// Generates Zeek-style file ids: an `F` prefix plus 17 base62 characters.
public enum FileUID {
    private static let alphabet = Array(
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )

    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        var uid = "F"
        for _ in 0..<17 {
            uid.append(alphabet[Int.random(in: 0..<alphabet.count, using: &generator)])
        }
        return uid
    }
}
