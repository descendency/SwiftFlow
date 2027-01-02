import Foundation
import SwiftPacketCore

/// Reads the header fields and the parts of a mail message while it passes,
/// so that attachments of any size are hashed and only a few lines are kept.
///
/// It finds the same parts as `MIMEEntity`, which needs the whole message.
struct MailReader: Sendable {
    /// What one part of a message is, in the order in which the parts start.
    struct Part: Sendable {
        let type: String
        let transferEncoding: String
        /// The name of the file that the part holds.
        let name: String?
        /// An attachment, or another part with a file name.
        fileprivate(set) var content: FileHasher?
    }

    /// A part that has not ended.
    private struct Entity: Sendable {
        /// What the lines between the parts of this one start with.
        var mark: [UInt8]?
        /// The line that ends the last part has passed.
        var hasEnded = false
        var content: PartContent?
        /// The place in `parts`.
        var index: Int?
        /// Reads a message that is in base64. There is at most one.
        var enclosed: [MailReader] = []
        var decoder = MIMEText.Base64Decoder()
    }

    private static let maxHeaderBytes = 1 << 18
    private static let maxParts = 256
    private static let maxDepth = 16
    private static let dash = UInt8(ascii: "-")

    /// The header of the message, or nil while it is arriving.
    private(set) var message: MIMEEntity?
    private(set) var parts: [Part] = []
    private var open: [Entity] = []
    /// The header fields that have arrived, while a part has no body yet.
    private var header: Data? = Data()
    /// The start of a line whose end has not arrived.
    private var rest = Data()
    /// The first byte to come starts a line.
    private var isLineStart = true
    private let depth: Int
    private let fileOptions: FileOptions

    init(fileOptions: FileOptions, depth: Int = 0) {
        self.fileOptions = fileOptions
        self.depth = depth
    }

    mutating func append(_ data: Data) {
        var data = data
        if !rest.isEmpty {
            rest.append(data)
            data = rest
        }
        let count = data.withUnsafeBytes { read($0, isLast: false) }
        rest = count == data.count ? Data() : Data(data.dropFirst(count))
    }

    /// Reads what it can of `bytes`, and returns how much that was. The rest
    /// has to come again with what follows it.
    private mutating func read(_ bytes: UnsafeRawBufferPointer, isLast: Bool) -> Int {
        var offset = 0
        while offset < bytes.count {
            let rest = UnsafeRawBufferPointer(rebasing: bytes[offset...])
            guard header != nil || isLineStart && rest[0] == Self.dash else {
                offset += readContent(rest)
                continue
            }
            // Boundaries and header fields are whole lines.
            let feed = Self.lineFeed(in: rest, from: 0)
            if feed == nil, !isLast, rest.count < (header == nil ? 4096 : Self.maxHeaderBytes) { break }
            let line = UnsafeRawBufferPointer(rebasing: rest[..<(feed.map { $0 + 1 } ?? rest.count)])
            if let (level, isEnd) = boundary(line) {
                close(above: level)
                for index in 0...level { add(line, to: index) }
                open[level].hasEnded = isEnd || feed == nil
                if !open[level].hasEnded {
                    // What has parts is no file, but they may be.
                    open[level].content = nil
                    header = Data()
                }
            } else {
                let isEmpty = line[0] == 0x0A || line[0] == 0x0D && (line.count == 1 || line[1] == 0x0A)
                if header != nil, !isEmpty, !isField(line) {
                    // The body began without an empty line.
                    startBody()
                    continue
                }
                // The parts around this one hold its header too.
                for index in open.indices { add(line, to: index) }
                if header == nil {
                    isLineStart = feed != nil
                } else if isEmpty {
                    startBody()
                } else {
                    header?.append(contentsOf: line)
                }
            }
            offset += line.count
        }
        return offset
    }

    /// Ends the message and all parts that are open.
    mutating func finish() {
        _ = rest.withUnsafeBytes { read($0, isLast: true) }
        rest = Data()
        close(above: -1)
    }

    private static func lineFeed(in bytes: UnsafeRawBufferPointer, from start: Int) -> Int? {
        guard start < bytes.count, let base = bytes.baseAddress,
            let found = memchr(base + start, 0x0A, bytes.count - start)
        else { return nil }
        return UnsafeRawPointer(found) - base
    }

    /// Reads lines up to one that may be a boundary.
    private mutating func readContent(_ bytes: UnsafeRawBufferPointer) -> Int {
        var end = bytes.count
        isLineStart = false
        if open.contains(where: { $0.mark != nil && !$0.hasEnded }) {
            var position = 0
            while let feed = Self.lineFeed(in: bytes, from: position) {
                position = feed + 1
                if position == bytes.count || bytes[position] == Self.dash {
                    isLineStart = true
                    end = position
                    break
                }
            }
        } else {
            isLineStart = bytes[bytes.count - 1] == 0x0A
        }
        let content = UnsafeRawBufferPointer(rebasing: bytes[..<end])
        for index in open.indices { add(content, to: index) }
        return end
    }

    /// The part whose boundary `line` is, and whether it is its last one.
    private func boundary(_ line: UnsafeRawBufferPointer) -> (level: Int, isEnd: Bool)? {
        guard line.count > 2, line[0] == Self.dash, line[1] == Self.dash else { return nil }
        // A boundary of an outer part also ends the parts in it.
        for (level, entity) in open.enumerated() {
            guard let mark = entity.mark, !entity.hasEnded, line.starts(with: mark) else { continue }
            var rest = line[mark.count...]
            let isEnd = rest.starts(with: [Self.dash, Self.dash])
            if isEnd { rest = rest.dropFirst(2) }
            if rest.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D || $0 == 0x0A }) { return (level, isEnd) }
        }
        return nil
    }

    /// Whether `line` is a header field, or goes on with one.
    private func isField(_ line: UnsafeRawBufferPointer) -> Bool {
        guard let header, header.count + line.count <= Self.maxHeaderBytes else { return false }
        if line[0] == 0x20 || line[0] == 0x09 { return true }
        guard let colon = line.firstIndex(of: 0x3A), colon > 0 else { return false }
        return !String(decoding: line[..<colon], as: UTF8.self).trimmingCharacters(in: .whitespaces).contains(" ")
    }

    private mutating func startBody() {
        let entity = MIMEEntity(header ?? Data())
        header = nil
        if message == nil { message = entity }
        let type = entity.contentType
        var next = Entity()
        if parts.count < Self.maxParts {
            let name = entity.fileName
            next.index = parts.count
            parts.append(Part(type: type.value, transferEncoding: entity.transferEncoding, name: name, content: nil))
            if entity.isAttachment || name != nil {
                next.content = PartContent(transferEncoding: entity.transferEncoding, fileOptions: fileOptions)
            }
        }
        var startsMessage = false
        if depth + open.count < Self.maxDepth {
            if type.value.hasPrefix("multipart/"), let boundary = type["boundary"], !boundary.isEmpty {
                next.mark = Array("--\(boundary)".utf8)
            } else if type.value == "message/rfc822" || type.value == "message/global" {
                if entity.transferEncoding == "base64" {
                    next.enclosed = [MailReader(fileOptions: fileOptions, depth: depth + open.count + 1)]
                } else {
                    startsMessage = true
                }
            }
        }
        open.append(next)
        if startsMessage { header = Data() }
    }

    private mutating func add(_ bytes: UnsafeRawBufferPointer, to index: Int) {
        open[index].content?.add(bytes)
        if !open[index].enclosed.isEmpty {
            open[index].enclosed[0].append(Data(open[index].decoder.decode(bytes)))
        }
    }

    /// Ends the parts in the one at `level`.
    private mutating func close(above level: Int) {
        while header != nil { startBody() }
        while open.count > level + 1 {
            var entity = open.removeLast()
            entity.content?.finish(keepsLineBreak: level < 0)
            if let index = entity.index { parts[index].content = entity.content?.hasher }
            for var message in entity.enclosed {
                message.append(Data(entity.decoder.finish()))
                message.finish()
                parts += message.parts.prefix(Self.maxParts - parts.count)
            }
        }
    }
}

/// Decodes and hashes the content of a part.
private struct PartContent: Sendable {
    private enum Encoding: Sendable {
        case none
        case base64(MIMEText.Base64Decoder)
        /// The start of an escape whose end has not arrived.
        case quotedPrintable(Data)
    }

    private(set) var hasher: FileHasher
    private var encoding: Encoding
    /// The last line break. It is not in the part if a boundary follows.
    private var lineBreak = Data()

    init(transferEncoding: String, fileOptions: FileOptions) {
        hasher = FileHasher(fileOptions: fileOptions)
        switch transferEncoding {
        case "base64": encoding = .base64(MIMEText.Base64Decoder())
        case "quoted-printable": encoding = .quotedPrintable(Data())
        default: encoding = .none
        }
    }

    mutating func add(_ bytes: UnsafeRawBufferPointer) {
        guard bytes.count > 1 else {
            lineBreak.append(contentsOf: bytes)
            let all = lineBreak
            lineBreak = Data()
            all.withUnsafeBytes { split($0) }
            return
        }
        if !lineBreak.isEmpty {
            lineBreak.withUnsafeBytes { decode($0) }
            lineBreak = Data()
        }
        split(bytes)
    }

    private mutating func split(_ bytes: UnsafeRawBufferPointer) {
        var end = bytes.count
        if end > 0, bytes[end - 1] == 0x0A { end -= 1 }
        if end > 0, bytes[end - 1] == 0x0D { end -= 1 }
        lineBreak.append(contentsOf: bytes[end...])
        decode(UnsafeRawBufferPointer(rebasing: bytes[..<end]))
    }

    private mutating func decode(_ bytes: UnsafeRawBufferPointer) {
        guard !bytes.isEmpty else { return }
        switch encoding {
        case .none:
            hasher.update(bytes)
        case .base64(var decoder):
            hasher.update(decoder.decode(bytes)[...])
            encoding = .base64(decoder)
        case .quotedPrintable(var text):
            text.append(contentsOf: bytes)
            // An escape is two digits, or blanks and a line break.
            var end = text.endIndex
            while let mark = text[..<end].suffix(1024).lastIndex(of: 0x3D) {
                let rest = text[(mark + 1)..<end]
                guard rest.count < 2 || rest.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0D }) else { break }
                end = mark
            }
            hasher.update(MIMEText.quotedPrintable(text[..<end]))
            encoding = .quotedPrintable(Data(text[end...]))
        }
    }

    mutating func finish(keepsLineBreak: Bool) {
        if keepsLineBreak { lineBreak.withUnsafeBytes { decode($0) } }
        switch encoding {
        case .none: break
        case .base64(var decoder): hasher.update(decoder.finish()[...])
        case .quotedPrintable(let text): hasher.update(MIMEText.quotedPrintable(text))
        }
    }
}
