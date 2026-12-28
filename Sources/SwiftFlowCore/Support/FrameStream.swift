import Foundation

/// Cuts one direction of a stream into length-prefixed messages.
///
/// A message is skipped by its length when its content is not wanted, so its
/// size does not matter, and after a loss the stream is picked up again at a
/// delivery that looks like the start of a message.
struct FrameStream: Sendable {
    struct Header: Sendable {
        /// The byte that tells messages apart.
        var type: UInt8
        var bodyBytes: Int
    }

    struct Frame: Sendable {
        var type: UInt8
        /// The body, or as much of its start as was wanted.
        var body: Data
        /// The size of the whole message, header included.
        var bytes: Int
    }

    /// The most that is buffered of one message.
    static let maximumBodyBytes = 1_048_576

    var buffer = ByteQueue()
    /// The front of the buffer is the start of a message.
    var isAligned: Bool
    private var bytesToSkip = 0
    private let headerBytes: Int

    init(headerBytes: Int, isAligned: Bool = true) {
        self.headerBytes = headerBytes
        self.isAligned = isAligned
    }

    mutating func append(_ data: Data) {
        if bytesToSkip >= data.count {
            bytesToSkip -= data.count
            return
        }
        buffer.append(data)
        if bytesToSkip > 0 {
            buffer.removeFirst(bytesToSkip)
            bytesToSkip = 0
        }
    }

    /// Notes that `length` bytes will never come.
    mutating func lose(_ length: Int) {
        buffer.removeAll()
        if bytesToSkip >= length {
            bytesToSkip -= length  // they were not wanted anyway
        } else {
            bytesToSkip = 0
            isAligned = false
        }
    }

    /// Takes the next message off the front.
    ///
    /// - Parameters:
    ///   - header: Reads the header, `nil` if it is not a valid one.
    ///   - starts: Whether a header and the first body byte can start a
    ///     message right after a loss.
    ///   - wanted: How much of the body to return.
    mutating func next(
        header: (Data) -> Header?,
        starts: (Header, UInt8?) -> Bool = { _, _ in true },
        wanted: (Header) -> Int
    ) -> Frame? {
        guard !buffer.isEmpty, isAligned || buffer.count >= headerBytes else {
            if !isAligned { buffer.removeAll() }
            return nil
        }
        guard buffer.count >= headerBytes else { return nil }
        let bytes = buffer.unread
        let bodyStart = bytes.startIndex + headerBytes
        guard let found = header(bytes),
            isAligned || starts(found, bodyStart < bytes.endIndex ? bytes[bodyStart] : nil)
                && continues(after: found, in: bytes, header: header)
        else {
            buffer.removeAll()
            isAligned = false
            return nil
        }
        isAligned = true
        let kept = min(found.bodyBytes, wanted(found), Self.maximumBodyBytes)
        guard buffer.count >= headerBytes + kept else { return nil }
        let frame = Frame(
            type: found.type, body: bytes[bodyStart..<(bodyStart + kept)],
            bytes: headerBytes + found.bodyBytes)
        let available = buffer.count
        buffer.removeFirst(frame.bytes)
        bytesToSkip = max(0, frame.bytes - available)
        return frame
    }

    /// Whether what follows the first message in the delivery, if anything
    /// does, is a message too.
    private func continues(after first: Header, in bytes: Data, header: (Data) -> Header?) -> Bool {
        let next = headerBytes + first.bodyBytes
        guard next + headerBytes <= bytes.count else { return true }
        return header(bytes[(bytes.startIndex + next)...]) != nil
    }
}
