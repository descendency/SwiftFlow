import Foundation
import Testing

@testable import SwiftFlowCore

/// Files saved on the disk.
@Suite("File store")
struct FileStoreTests {
    private func directory() -> String {
        FileManager.default.temporaryDirectory.appendingPathComponent("files-\(UUID())").path
    }

    private func names(_ directory: String) throws -> [String] {
        try FileManager.default.contentsOfDirectory(atPath: directory).sorted()
    }

    private func save(_ parts: [String], _ store: FileStore, lost: Int? = nil) -> FileObject? {
        var hasher = FileHasher(fileOptions: FileOptions(store: store))
        for part in parts { hasher.update(Data(part.utf8)) }
        if let lost { hasher.lose(lost) }
        return hasher.finalize(source: "TEST", fromClient: false)
    }

    @Test("A file is saved under the name of its protocol and its ID, for its owner only")
    func saves() throws {
        let path = directory()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let store = try FileStore(directory: path)
        let big = String(repeating: "0123456789", count: 30_000)
        for content in ["a", big] {
            let file = try #require(save([content, "b"], store))
            let saved = try #require(file.saved)
            #expect(saved == SavedFile(name: "TEST-\(file.fuid)", bytes: content.utf8.count + 1, isCutOff: false))
            let full = "\(path)/\(saved.name)"
            #expect(try String(contentsOfFile: full, encoding: .utf8) == content + "b")
            let mode = try FileManager.default.attributesOfItem(atPath: full)[.posixPermissions] as? Int
            #expect(mode == 0o600)
        }
        #expect(store.savedFiles == (2, 0) && store.unsavedFiles == 0)
        #expect(try names(path).count == 2)
    }

    @Test("Limits cut files off, and the hash still covers all of it")
    func limits() throws {
        let path = directory()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let store = try FileStore(directory: path, limits: .init(bytesPerFile: 4, totalBytes: 6))
        let first = try #require(save(["abc", "def"], store))
        #expect(first.saved?.bytes == 4 && first.saved?.isCutOff == true)
        #expect(first.sha256 == save(["abcdef"], store)?.sha256)
        // Two bytes were left for the second, and none for the third.
        #expect(save(["xyz"], store)?.saved == nil)
        #expect(store.savedFiles == (2, 2) && store.unsavedFiles == 1)
    }

    @Test("A file with a part missing is saved up to there")
    func incomplete() throws {
        let path = directory()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let store = try FileStore(directory: path)
        let file = try #require(save(["abc"], store, lost: 5))
        #expect(file.sha256.isEmpty && file.totalBytes == 8 && file.missingBytes == 5)
        #expect(file.saved?.bytes == 3 && file.saved?.isCutOff == true)
    }

    @Test("What nobody reports leaves nothing behind")
    func abandoned() throws {
        let path = directory()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let store = try FileStore(directory: path, limits: .init(totalBytes: 100_000))
        var hasher: FileHasher? = FileHasher(fileOptions: FileOptions(store: store))
        hasher?.update(Data(count: 90_000))
        #expect(try names(path).count == 1)
        hasher = nil
        #expect(try names(path).isEmpty)
        // Its room is free again.
        #expect(save([String(repeating: "x", count: 95_000)], store)?.saved?.isCutOff == false)
    }

    @Test("A link in the place of a file is not followed")
    func links() throws {
        let path = directory()
        defer { try? FileManager.default.removeItem(atPath: path) }
        let store = try FileStore(directory: path)
        let target = "\(path)/target"
        #expect(FileManager.default.createFile(atPath: target, contents: Data("old".utf8)))
        try FileManager.default.createSymbolicLink(atPath: "\(path)/.F1.part", withDestinationPath: target)
        let writer = FileWriter(store: store, fuid: "F1")
        Data("new".utf8).withUnsafeBytes { writer.append($0) }
        #expect(writer.finish(name: "TEST-F1", isWhole: true) == nil)
        #expect(try String(contentsOfFile: target, encoding: .utf8) == "old")
    }

    @Test("An engine tells when a file came and how long it took")
    func times() {
        let clock = FileClock()
        var options = FileOptions()
        options.clock = clock
        var hasher = FileHasher(fileOptions: options)
        for second in [3, 5, 9] {
            clock.now = .seconds(second)
            hasher.update(Data([1]))
        }
        clock.now = .seconds(20)
        let file = hasher.finalize(source: "TEST", fromClient: true)
        #expect(file?.start == .seconds(3) && file?.duration == .seconds(6) && file?.saved == nil)
    }
}
