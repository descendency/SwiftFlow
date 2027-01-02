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
    /// The size of the whole file, even past any detection inspect limit. The
    /// hashes cover all of it.
    public var totalBytes: Int
    /// How many of its bytes were not moved, or not seen. SMB and SFTP may move
    /// any part of a file. `nil` if all of it was seen, and 0 if something is
    /// missing but nobody knows how much.
    public var missingBytes: Int?
    /// Empty when MD5 was turned off (``AnalyzerRegistry/computesMD5``), and
    /// for the same reasons as ``sha256``.
    public var md5: String
    /// Empty whenever ``md5`` is.
    public var sha1: String
    /// Empty when the hash is not known: a part is missing, or the parts came
    /// so far out of order that they would have needed too much memory.
    public var sha256: String
    /// The name that the protocol gives, as for an attachment.
    public var name: String?
    /// When its first byte that was hashed arrived, since the start of the
    /// capture, and how long it then took. `nil` without an engine.
    public var start: Duration?
    public var duration: Duration?
    /// What the file says about itself, if it is a Windows program or a message of OCSP.
    public var contents: FileContents?
    /// The copy on the disk, if there is one; see ``FileStore``.
    public var saved: SavedFile?

    public init(
        fuid: String, source: String, fromClient: Bool, mimeType: String?,
        totalBytes: Int, md5: String, sha256: String, name: String? = nil, missingBytes: Int? = nil,
        sha1: String = ""
    ) {
        self.sha1 = sha1
        self.name = name
        self.missingBytes = missingBytes
        self.fuid = fuid
        self.source = source
        self.fromClient = fromClient
        self.mimeType = mimeType
        self.totalBytes = totalBytes
        self.md5 = md5
        self.sha256 = sha256
    }
}

/// An analyzer that carves files, so ``AnalyzerRegistry`` can tell it what
/// to do with them.
protocol FileCarvingAnalyzer: ProtocolAnalyzer {
    init(connection: TCPConnectionID, fileOptions: FileOptions)
}

/// Streams a message body through SHA-256 and optionally MD5 and SHA-1, tracks its size,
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
    private var sha1: Insecure.SHA1?
    private(set) var totalBytes = 0
    private(set) var prefix: [UInt8] = []
    private let prefixLimit = 512
    private var inspector = FileInspector()
    private let options: FileOptions
    private var writer: FileWriter?
    private var fuid: String?
    private var times: (first: Duration, last: Duration)?
    /// `nil` if nothing is missing, 0 if something is.
    private var missingBytes: Int?

    init(fileOptions: FileOptions) {
        options = fileOptions
        md5 = options.computesMD5 ? Insecure.MD5() : nil
        sha1 = options.computesMD5 ? Insecure.SHA1() : nil
    }

    /// Bytes of the file are missing. What follows still counts, but the hashes
    /// do not hold. 0 if nobody knows how many.
    mutating func lose(_ count: Int) {
        missingBytes = (missingBytes ?? 0) + count
        inspector.lose()
        writer?.cutOff()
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
        if let now = options.clock?.now { times = (times?.first ?? now, now) }
        if missingBytes == nil {
            sha256.update(bufferPointer: raw)
            md5?.update(bufferPointer: raw)
            sha1?.update(bufferPointer: raw)
        }
        if let store = options.store {
            if writer == nil {
                let id = FileUID.generate()
                fuid = id
                writer = FileWriter(store: store, fuid: id)
                if missingBytes != nil { writer?.cutOff() }
            }
            writer?.append(raw)
        }
        totalBytes += raw.count
        inspector.update(raw)
        // What follows a missing part does not tell the type.
        if missingBytes == nil, prefix.count < prefixLimit {
            prefix.append(contentsOf: raw.prefix(prefixLimit - prefix.count))
        }
    }

    /// Finalizes into a ``FileObject``, or nil if no body bytes were seen.
    /// Without hashes if a part is missing, or if the caller knows that the file
    /// is more than this.
    func finalize(source: String, fromClient: Bool, isWhole: Bool = true) -> FileObject? {
        guard totalBytes > 0 else { return nil }
        let isWhole = isWhole && missingBytes == nil
        let fuid = fuid ?? FileUID.generate()
        let contents = inspector.contents(totalBytes: totalBytes, isWhole: isWhole)
        var file = FileObject(
            fuid: fuid,
            source: source,
            fromClient: fromClient,
            mimeType: contents?.mimeType ?? MIMESniffer.sniff(prefix),
            totalBytes: totalBytes + (missingBytes ?? 0),
            md5: isWhole ? md5.map { Self.hex($0.finalize()) } ?? "" : "",
            sha256: isWhole ? Self.hex(sha256.finalize()) : "",
            missingBytes: missingBytes,
            sha1: isWhole ? sha1.map { Self.hex($0.finalize()) } ?? "" : ""
        )
        file.contents = contents
        if let times { (file.start, file.duration) = (times.first, times.last - times.first) }
        file.saved = writer?.finish(name: "\(source)-\(fuid)", isWhole: isWhole)
        return file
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

/// Puts the parts of one file together, in whatever order they come, and hashes
/// it.
///
/// What is read goes into the hash at once if it is in order, and waits
/// otherwise. What is written is kept until the end while the file is small,
/// since programs often write its first bytes again at the end.
struct FileAssembler: Sendable {
    private let fromClient: Bool
    private var hasher: FileHasher
    /// How far the hash is.
    private var next: UInt64 = 0
    /// The parts that arrived ahead of their turn, by where they start.
    private var waiting: [(start: UInt64, data: Data)] = []
    /// The start of a file that is written.
    private var kept: Data?
    private var heldBytes = 0
    /// What was moved.
    private var seen = ByteRanges()
    /// The size that the protocol told.
    private var size: UInt64?
    /// The hash does not hold what the file does, or nobody knows.
    private var isBroken = false
    /// Some message of the connection is missing.
    private var isUncertain = false
    private static let keptLimit: UInt64 = 4 << 20

    init(fileOptions: FileOptions, fromClient: Bool) {
        hasher = FileHasher(fileOptions: fileOptions)
        self.fromClient = fromClient
        kept = fromClient ? Data() : nil
    }

    /// Takes the part that starts at `start`. `room` is how many bytes the files
    /// of the connection may still hold.
    mutating func add(_ data: Data, at start: UInt64, room: inout Int) {
        guard !data.isEmpty, let end = Self.end(start, data.count) else { return }
        seen.insert(start..<end)
        guard !isBroken else { return }
        if kept != nil {
            if end <= Self.keptLimit, keep(data, at: Int(start), room: &room) { return }
            spill(&room)
        }
        if start > next { return wait(data, at: start, room: &room) }
        if start < next {
            // Reading a part again brings nothing new, writing one may.
            if fromClient { return stop(&room) }
            guard end > next else { return }
            hash(data.dropFirst(Int(next - start)))
        } else {
            hash(data)
        }
        drain(&room)
    }

    /// Takes back a part that the server did not accept.
    mutating func fail(_ start: UInt64, _ count: Int, _ room: inout Int) {
        guard let end = Self.end(start, count), start < end else { return }
        seen.remove(start..<end)
        if kept == nil { stop(&room) }
    }

    /// Notes how large the file was when it was opened.
    mutating func expect(_ size: UInt64) { self.size = max(size, self.size ?? 0) }

    /// Notes a change of the size, which cuts off what was written behind it.
    mutating func setSize(_ size: UInt64, _ room: inout Int) {
        self.size = size
        guard seen.end > size else { return }
        seen.remove(size..<seen.end)
        if kept != nil {
            let count = kept!.count
            kept = Data(kept!.prefix(Int(clamping: size)))
            hold(kept!.count - count, &room)
        } else if fromClient {
            stop(&room)
        }
    }

    /// Notes that a message is missing, which may have held any part.
    mutating func lose() { isUncertain = true }

    /// Gives back what it holds.
    func release(_ room: inout Int) { room += heldBytes }

    /// The file, with hashes if all of it was seen. `nil` if nothing was moved.
    func finalize(source: String) -> FileObject? {
        guard seen.count > 0 else { return nil }
        let total = max(size ?? 0, seen.end)
        let missing = total - seen.count
        var hasher = hasher
        var isKnown = missing == 0 && !isBroken
        // A lost message can hide the end of a file, or a change to it.
        if isUncertain, fromClient || size == nil { isKnown = false }
        if let kept {
            hasher.update(kept.prefix(Int(clamping: missing == 0 ? total : seen.head)))
        } else if UInt64(hasher.totalBytes) != total {
            isKnown = false
        }
        // Nothing was hashed if the start of the file is missing.
        var file =
            hasher.finalize(source: source, fromClient: fromClient, isWhole: isKnown)
            ?? FileObject(
                fuid: FileUID.generate(), source: source, fromClient: fromClient, mimeType: nil,
                totalBytes: 0, md5: "", sha256: "")
        if seen.head == 0 { (file.mimeType, file.contents) = (nil, nil) }
        file.totalBytes = Int(clamping: total)
        file.missingBytes = missing > 0 ? Int(clamping: missing) : nil
        return file
    }

    private static func end(_ start: UInt64, _ count: Int) -> UInt64? {
        let (end, isTooFar) = start.addingReportingOverflow(UInt64(count))
        return isTooFar ? nil : end
    }

    private mutating func hold(_ count: Int, _ room: inout Int) {
        heldBytes += count
        room -= count
    }

    private mutating func hash(_ data: Data) {
        hasher.update(data)
        next += UInt64(data.count)
    }

    private mutating func keep(_ data: Data, at start: Int, room: inout Int) -> Bool {
        let more = start + data.count - kept!.count
        guard more <= room else { return false }
        if start == kept!.count {
            kept!.append(data)
        } else {
            if more > 0 { kept!.append(Data(count: more)) }
            kept!.replaceSubrange(start..<(start + data.count), with: data)
        }
        if more > 0 { hold(more, &room) }
        return true
    }

    /// The file is too large to keep. From here on, it is hashed in order.
    private mutating func spill(_ room: inout Int) {
        guard let content = kept else { return }
        kept = nil
        hold(-content.count, &room)
        for range in seen.ranges where range.lowerBound < content.count {
            let part = content[Int(range.lowerBound)..<min(Int(clamping: range.upperBound), content.count)]
            if range.lowerBound == 0 { hash(part) } else { wait(part, at: range.lowerBound, room: &room) }
        }
    }

    private mutating func wait(_ data: Data, at start: UInt64, room: inout Int) {
        guard !isBroken else { return }
        guard data.count <= room else { return stop(&room) }
        let place = waiting.firstIndex { $0.start >= start } ?? waiting.count
        // Two parts for one place may differ if the client writes.
        if fromClient {
            let overlaps =
                place < waiting.count && waiting[place].start < start + UInt64(data.count)
                || place > 0 && waiting[place - 1].start + UInt64(waiting[place - 1].data.count) > start
            if overlaps { return stop(&room) }
        } else if place < waiting.count, waiting[place].start == start, waiting[place].data.count >= data.count {
            return
        }
        waiting.insert((start, Data(data)), at: place)
        hold(data.count, &room)
    }

    private mutating func drain(_ room: inout Int) {
        var count = 0
        while count < waiting.count, waiting[count].start <= next {
            let part = waiting[count]
            let known = next - part.start
            if known < UInt64(part.data.count) { hash(part.data.dropFirst(Int(known))) }
            hold(-part.data.count, &room)
            count += 1
        }
        waiting.removeFirst(count)
    }

    /// Gives up on the hash.
    private mutating func stop(_ room: inout Int) {
        (isBroken, waiting, kept) = (true, [], nil)
        hold(-heldBytes, &room)
    }
}

/// Which bytes of a file were moved.
struct ByteRanges: Sendable {
    /// In order, and with a gap between each two.
    private(set) var ranges: [Range<UInt64>] = []
    private(set) var count: UInt64 = 0
    /// More gaps than this are not told apart, and what would make another is
    /// not counted.
    private static let limit = 4096

    var end: UInt64 { ranges.last?.upperBound ?? 0 }
    /// How far the file goes without a gap.
    var head: UInt64 { ranges.first.map { $0.lowerBound == 0 ? $0.upperBound : 0 } ?? 0 }

    mutating func insert(_ new: Range<UInt64>) {
        if let last = ranges.last, last.upperBound == new.lowerBound {
            ranges[ranges.count - 1] = last.lowerBound..<new.upperBound
            count += UInt64(new.count)
            return
        }
        let first = place { $0.upperBound < new.lowerBound }
        let after = place { $0.lowerBound <= new.upperBound }
        guard first < after || ranges.count < Self.limit else { return }
        var joined = new
        for range in ranges[first..<after] {
            joined = min(joined.lowerBound, range.lowerBound)..<max(joined.upperBound, range.upperBound)
            count -= UInt64(range.count)
        }
        count += UInt64(joined.count)
        ranges.replaceSubrange(first..<after, with: [joined])
    }

    mutating func remove(_ old: Range<UInt64>) {
        let first = place { $0.upperBound <= old.lowerBound }
        let after = place { $0.lowerBound < old.upperBound }
        guard first < after else { return }
        var rest: [Range<UInt64>] = []
        for range in ranges[first..<after] {
            count -= UInt64(range.count)
            if range.lowerBound < old.lowerBound { rest.append(range.lowerBound..<old.lowerBound) }
            if range.upperBound > old.upperBound { rest.append(old.upperBound..<range.upperBound) }
        }
        for range in rest { count += UInt64(range.count) }
        ranges.replaceSubrange(first..<after, with: rest)
    }

    /// How many ranges `isBefore` holds for. They come first.
    private func place(_ isBefore: (Range<UInt64>) -> Bool) -> Int {
        var (low, high) = (0, ranges.count)
        while low < high {
            let middle = (low + high) / 2
            if isBefore(ranges[middle]) { low = middle + 1 } else { high = middle }
        }
        return low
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
