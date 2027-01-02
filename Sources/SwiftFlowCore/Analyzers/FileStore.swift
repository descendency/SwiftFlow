import Foundation

/// What to do with the files that analyzers find.
public struct FileOptions: Sendable, ExpressibleByBooleanLiteral {
    /// Whether files get an MD5 and a SHA-1 as well as a SHA-256.
    public var computesMD5: Bool
    /// Where to save the files. `nil` saves none.
    public var store: FileStore?
    /// Tells when the parts of a file arrive. An engine has one.
    var clock: FileClock?

    public init(computesMD5: Bool = true, store: FileStore? = nil) {
        self.computesMD5 = computesMD5
        self.store = store
    }

    /// Whether to compute the MD5 and the SHA-1.
    public init(booleanLiteral value: Bool) { self.init(computesMD5: value) }
}

/// The time of the packet that an engine is reading.
///
/// `@unchecked Sendable` because one engine, which reads one packet after the
/// other, owns it together with its analyzers.
final class FileClock: @unchecked Sendable {
    var now = Duration.zero
}

/// Where a file was saved.
public struct SavedFile: Codable, Sendable, Equatable {
    /// The name in the directory of the ``FileStore``, such as `HTTP-FqJ5…`.
    public var name: String
    public var bytes: Int
    /// The rest of the file is not there: it was too large, or part of it was
    /// not captured.
    public var isCutOff: Bool

    public init(name: String, bytes: Int, isCutOff: Bool) { (self.name, self.bytes, self.isCutOff) = (name, bytes, isCutOff) }
}

/// Saves the content of files in a directory.
///
/// The names consist of the protocol and the ``FileObject/fuid``, never of
/// anything that comes from the network. Only the user who runs the program
/// can read the files. What they contain is as dangerous as it was on the network.
///
/// `@unchecked Sendable` because a lock guards what it changes.
public final class FileStore: @unchecked Sendable {
    public struct Limits: Sendable {
        /// The most bytes to save of one file.
        public var bytesPerFile: Int
        /// The most bytes to save of all files together.
        public var totalBytes: Int

        public init(bytesPerFile: Int = 100 << 20, totalBytes: Int = 10 << 30) {
            self.bytesPerFile = max(1, bytesPerFile)
            self.totalBytes = max(0, totalBytes)
        }
    }

    public let directory: String
    public let limits: Limits
    private let lock = NSLock()
    private var left: Int
    private var counts = (files: 0, cutOff: 0, unsaved: 0)

    /// Creates the directory if there is none.
    public init(directory: String, limits: Limits = Limits()) throws {
        self.directory = directory
        self.limits = limits
        left = limits.totalBytes
        try FileManager.default.createDirectory(
            atPath: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    /// How many files were saved, and how many of them only in part.
    public var savedFiles: (total: Int, cutOff: Int) { lock.withLock { (counts.files, counts.cutOff) } }
    /// How many files were not saved, because there was no more room for them
    /// or the disk did not take them.
    public var unsavedFiles: Int { lock.withLock { counts.unsaved } }

    /// Takes up to `count` bytes from what may still be saved.
    fileprivate func reserve(_ count: Int) -> Int {
        lock.withLock {
            let granted = min(count, left)
            left -= granted
            return granted
        }
    }

    fileprivate func release(_ count: Int) { lock.withLock { left += count } }

    fileprivate func note(_ file: SavedFile?) {
        lock.withLock {
            guard let file else { return counts.unsaved += 1 }
            counts.files += 1
            if file.isCutOff { counts.cutOff += 1 }
        }
    }
}

/// Saves one file. Small files are written in one go, and no file stays open
/// between two writes, so any number of them can be under way.
///
/// `@unchecked Sendable` because it belongs to the hasher of one file.
final class FileWriter: @unchecked Sendable {
    private static let bufferLimit = 64 << 10

    private let store: FileStore
    private let path: String
    private var buffer = Data()
    /// What was taken from the room of the store.
    private var reserved = 0
    private var written = 0
    private var isCutOff = false
    private var hasFailed = false
    private var isFinished = false

    init(store: FileStore, fuid: String) {
        self.store = store
        path = "\(store.directory)/.\(fuid).part"
    }

    deinit {
        // Nobody reported the file.
        guard !isFinished else { return }
        discard()
    }

    func append(_ bytes: UnsafeRawBufferPointer) {
        guard !isCutOff, !hasFailed, !bytes.isEmpty else { return }
        let wanted = min(bytes.count, store.limits.bytesPerFile - reserved)
        let granted = store.reserve(wanted)
        reserved += granted
        if granted < bytes.count { isCutOff = true }
        buffer.append(contentsOf: bytes.prefix(granted))
        if buffer.count >= Self.bufferLimit { flush() }
    }

    /// Nothing that follows is the next part of the file.
    func cutOff() { isCutOff = true }

    /// Gives the file its name. `nil` if none was saved.
    func finish(name: String, isWhole: Bool) -> SavedFile? {
        flush()
        isFinished = true
        guard !hasFailed, written > 0, rename(path, "\(store.directory)/\(name)") == 0 else {
            discard()
            store.note(nil)
            return nil
        }
        let file = SavedFile(name: name, bytes: written, isCutOff: isCutOff || !isWhole)
        store.note(file)
        return file
    }

    private func flush() {
        guard !buffer.isEmpty, !hasFailed else { return }
        // A link or a file that somebody else put there is not followed.
        let flags = O_WRONLY | O_APPEND | O_NOFOLLOW | O_CLOEXEC | (written == 0 ? O_CREAT | O_EXCL : 0)
        let file = open(path, flags, 0o600)
        guard file >= 0 else { return fail() }
        defer { close(file) }
        let isWritten = buffer.withUnsafeBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let count = write(file, bytes.baseAddress! + offset, bytes.count - offset)
                if count < 0, errno == EINTR { continue }
                guard count > 0 else { return false }
                offset += count
            }
            return true
        }
        written += buffer.count
        buffer = Data()
        if !isWritten { fail() }
    }

    private func fail() {
        hasFailed = true
        buffer = Data()
    }

    private func discard() {
        if written > 0 { unlink(path) }
        store.release(reserved)
        reserved = 0
    }
}
