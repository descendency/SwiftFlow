import Foundation
import SwiftPacketCore

/// Follows the operations of one SFTP session inside SSH. Everything between
/// the opening and the closing of a file is one record, with the hash of what
/// was moved.
struct SFTPReader: Sendable {
    private struct Call: Sendable {
        enum Action: Sendable {
            /// An operation with its own record.
            case simple(String)
            /// A change of the attributes of an open file.
            case change(Data, size: UInt64?)
            case open(path: String, isDirectory: Bool)
            case close(Data)
            case read(Data, offset: UInt64)
            case write(Data, offset: UInt64, Int)
            case list(Data)
        }
        let action: Action
        let start: Duration
        let bytes: Int
        var details = ProtocolDetails()
    }
    private struct OpenFile: Sendable {
        let path: String
        let isDirectory: Bool
        let start: Duration
        var details: ProtocolDetails
        /// What the client read, and what it wrote.
        var read: FileAssembler
        var written: FileAssembler
        var readBytes = 0
        var writtenBytes = 0
        var entries = 0
    }

    private let fileOptions: FileOptions
    private var buffers = [ByteQueue(), ByteQueue()]
    private var isBroken = false
    private var calls: [UInt32: Call] = [:]
    private var files: [Data: OpenFile] = [:]
    /// The sizes that the server told, to notice a file that was read in part.
    private var sizes: [String: UInt64] = [:]
    private var room = 16 << 20
    private static let maxCalls = 4096

    init(fileOptions: FileOptions) { self.fileOptions = fileOptions }

    mutating func read(_ data: Data, side: Int, id: TCPConnectionID, at now: Duration) -> [Transaction] {
        guard !isBroken else { return [] }
        buffers[side].append(data)
        var out: [Transaction] = []
        while !buffers[side].isEmpty {
            do {
                guard let packet = try SFTPPacket.parse(buffers[side].unread) else { break }
                buffers[side].removeFirst(packet.wireLength)
                if side == 0 { ask(packet, at: now) } else { out += answer(packet, id, at: now) }
            } catch {
                lose()
                break
            }
        }
        return out
    }

    mutating func lose() {
        isBroken = true
        buffers = [ByteQueue(), ByteQueue()]
        for handle in files.keys {
            files[handle]?.read.lose()
            files[handle]?.written.lose()
        }
    }

    /// Reports what is still open at the end.
    mutating func close(id: TCPConnectionID, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        for call in calls.values.sorted(by: { $0.start < $1.start }) {
            let query: String
            switch call.action {
            case .simple(let text): query = text
            case .change(let handle, _): query = "FSETSTAT \(path(handle))"
            case .open(let path, let isDirectory): query = "\(isDirectory ? "OPENDIR" : "OPEN") \(path)"
            default: continue
            }
            out.append(
                record(id, call.start, .unanswered, query, nil, (call.bytes, 0), call.details, at: now))
        }
        for file in files.values.sorted(by: { $0.start < $1.start }) {
            out.append(report(file, nil, .unanswered, id, at: now))
        }
        (calls, files) = ([:], [:])
        return out
    }

    // MARK: Requests

    private func path(_ handle: Data) -> String { files[handle]?.path ?? "?" }

    private mutating func ask(_ packet: SFTPPacket, at now: Duration) {
        guard let number = packet.id, calls.count < Self.maxCalls else { return }
        var details = ProtocolDetails()
        let action: Call.Action
        switch packet.content {
        case .open(let path, let flags, let attributes):
            let names: [(SFTPPacket.OpenFlags, String)] = [
                (.read, "read"), (.write, "write"), (.append, "append"), (.create, "create"),
                (.truncate, "truncate"), (.exclusive, "exclusive"),
            ]
            details.add("mode", names.filter { flags.contains($0.0) }.map(\.1))
            details.add(attributes)
            action = .open(path: path, isDirectory: false)
        case .openDirectory(let path): action = .open(path: path, isDirectory: true)
        case .close(let handle): action = .close(handle)
        case .read(let handle, let offset, _): action = .read(handle, offset: offset)
        case .write(let handle, let offset, let data):
            files[handle]?.written.add(data, at: offset, room: &room)
            action = .write(handle, offset: offset, data.count)
        case .readDirectory(let handle): action = .list(handle)
        case .status(let path, let follows): action = .simple("\(follows ? "STAT" : "LSTAT") \(path)")
        case .handleStatus(let handle): action = .simple("FSTAT \(path(handle))")
        case .setStatus(let path, let attributes):
            details.add(attributes)
            action = .simple("SETSTAT \(path)")
        case .setHandleStatus(let handle, let attributes):
            details.add(attributes)
            action = .change(handle, size: attributes.size)
        case .remove(let path): action = .simple("REMOVE \(path)")
        case .makeDirectory(let path, let attributes):
            details.add(attributes)
            action = .simple("MKDIR \(path)")
        case .removeDirectory(let path): action = .simple("RMDIR \(path)")
        case .realPath(let path): action = .simple("REALPATH \(path)")
        case .rename(let old, let new): action = .simple("RENAME \(old) \(new)")
        case .readLink(let path): action = .simple("READLINK \(path)")
        case .makeLink(let first, let second): action = .simple("SYMLINK \(first) \(second)")
        case .extended(let name, _): action = .simple("EXTENDED \(name)")
        default: return
        }
        calls[number] = Call(action: action, start: now, bytes: packet.wireLength, details: details)
    }

    // MARK: Answers

    private mutating func answer(_ packet: SFTPPacket, _ id: TCPConnectionID, at now: Duration) -> [Transaction] {
        guard let number = packet.id, var call = calls.removeValue(forKey: number) else { return [] }
        var text = "OK"
        var isOK = true
        switch packet.content {
        case .result(let status, let message):
            isOK = status == .ok || status == .endOfFile
            if !isOK { text = message.isEmpty ? "\(status)" : message }
        case .attributes(let attributes): call.details.add(attributes)
        case .names(let list): if case .simple = call.action { text = list.first?.name ?? text }
        default: break
        }
        switch call.action {
        case .simple(let query):
            if case .attributes(let attributes) = packet.content, let size = attributes.size, sizes.count < 1024,
                let space = query.firstIndex(of: " ") {
                sizes[String(query[query.index(after: space)...])] = size
            }
            return [
                record(
                    id, call.start, isOK ? .ok : .error, query, text, (call.bytes, packet.wireLength), call.details,
                    at: now)
            ]
        case .change(let handle, let size):
            if isOK, let size { files[handle]?.written.setSize(size, &room) }
            return [
                record(
                    id, call.start, isOK ? .ok : .error, "FSETSTAT \(path(handle))", text,
                    (call.bytes, packet.wireLength), call.details, at: now)
            ]
        case .open(let path, let isDirectory):
            if case .handle(let handle) = packet.content, files.count < 1024 {
                files[handle] = OpenFile(
                    path: path, isDirectory: isDirectory, start: call.start, details: call.details,
                    read: FileAssembler(fileOptions: fileOptions, fromClient: false),
                    written: FileAssembler(fileOptions: fileOptions, fromClient: true))
                return []
            }
            return [
                record(
                    id, call.start, isOK ? .ok : .error, "\(isDirectory ? "OPENDIR" : "OPEN") \(path)", text,
                    (call.bytes, packet.wireLength), call.details, at: now)
            ]
        case .read(let handle, let offset):
            if case .data(let data) = packet.content {
                files[handle]?.readBytes += data.count
                files[handle]?.read.add(data, at: offset, room: &room)
            } else if !isOK {
                files[handle]?.details.add("error", text)
            }
        case .write(let handle, let offset, let count):
            if isOK {
                files[handle]?.writtenBytes += count
            } else {
                files[handle]?.written.fail(offset, count, &room)
                files[handle]?.details.add("error", text)
            }
        case .list(let handle):
            if case .names(let list) = packet.content {
                files[handle]?.entries += list.count
                files[handle]?.details.add("entry", list.lazy.map(\.name))
            }
        case .close(let handle):
            guard let file = files.removeValue(forKey: handle) else { break }
            return [report(file, text, isOK ? .ok : .error, id, at: now)]
        }
        return []
    }

    private mutating func report(
        _ file: OpenFile, _ response: String?, _ status: Transaction.Status, _ id: TCPConnectionID, at now: Duration
    ) -> Transaction {
        var file = file
        if let size = sizes[file.path] {
            file.read.expect(size)
            if !file.details["mode"].contains("truncate") { file.written.expect(size) }
        }
        if file.writtenBytes > 0 { sizes[file.path] = nil }
        file.read.release(&room)
        file.written.release(&room)
        var details = file.details
        if file.readBytes > 0 { details.add("read", String(file.readBytes)) }
        if file.writtenBytes > 0 { details.add("written", String(file.writtenBytes)) }
        if file.isDirectory { details.add("entries", String(file.entries)) }
        var objects: [FileObject] = []
        for var object in [file.read, file.written].compactMap({ $0.finalize(source: "SSH") }) {
            object.name = file.path
            objects.append(object)
        }
        var transaction = record(
            id, file.start, status, "\(file.isDirectory ? "OPENDIR" : "OPEN") \(file.path)", response,
            (file.writtenBytes, file.readBytes), details, at: now)
        transaction.files = objects
        return transaction
    }

    private func record(
        _ id: TCPConnectionID, _ start: Duration, _ status: Transaction.Status, _ query: String, _ response: String?,
        _ bytes: (Int, Int), _ details: ProtocolDetails, at now: Duration
    ) -> Transaction {
        Transaction(
            type: "sftp", transport: .tcp, client: id.client, server: id.server, start: start,
            latency: response == nil ? nil : max(.zero, now - start), status: status, query: query,
            response: response, bytesOut: bytes.0, bytesIn: bytes.1, details: details)
    }
}

extension ProtocolDetails {
    fileprivate mutating func add(_ attributes: SFTPPacket.Attributes) {
        add("size", attributes.size.map { String($0) })
        add("permissions", attributes.mode.map { String($0, radix: 8) })
        add("owner", attributes.userID.map { "\($0):\(attributes.groupID ?? 0)" })
    }
}
