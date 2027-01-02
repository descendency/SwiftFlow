import Foundation

/// Reads the values of a Redis stream (RESP2, RESP3) one after the other.
///
/// Bytes are consumed as they come, so a value split over many deliveries is
/// read once, not once per delivery, and only the text a transaction shows is
/// kept, however large the value.
struct RESPReader: Sendable {
    struct Value: Sendable, Equatable {
        /// A short rendering: the text itself, `(nil)`, or an element count.
        var text = ""
        /// The elements, when this is an array of strings and nothing else.
        var arguments: [String] = []
        /// The first strings and numbers in an array that is a reply. Kept only
        /// if ``RESPReader/keepsElements``.
        var elements: [String] = []
        var isTruncated = false
        var isError = false
        /// Sent by the server on its own (RESP3), not as a reply.
        var isPush = false
        var bytes = 0
        /// Which kinds of values this is made of, a bit for each in
        /// ``RESPReader/kindNames``.
        fileprivate var kinds: UInt32 = 0
        /// Their names, those of lists first.
        var kindNames: [String] {
            RESPReader.kindNames.indices.filter { kinds >> UInt32($0) & 1 != 0 }.map { RESPReader.kindNames[$0] }
        }
    }

    private static let kindMarkers = Array("*%~>|+-:$_#,(!=".utf8)
    private static let kindNames = [
        "array", "map", "set", "push", "attribute", "simple-string", "error", "integer", "bulk-string", "null",
        "boolean", "double", "big-number", "bulk-error", "verbatim-string", "null-bulk-string", "null-array",
    ]
    private mutating func note(_ marker: UInt8) {
        guard !readsCommands, let index = Self.kindMarkers.firstIndex(of: marker) else { return }
        value.kinds |= 1 << UInt32(index)
    }

    enum Outcome: Sendable, Equatable { case incomplete, malformed, value(Value) }

    private static let maximumDepth = 32
    private static let maximumLineBytes = 65_536

    /// Bytes kept of one string.
    private let textLimit: Int
    /// Reads commands rather than replies: collects ``Value/arguments`` and
    /// accepts commands typed as plain text.
    private let readsCommands: Bool
    /// Keep the first elements of replies, to tell what the server sends by
    /// itself.
    var keepsElements = false

    private var value = Value()
    /// Elements still to come in each open aggregate, outermost first.
    private var open: [Int] = []
    private var isFlatStrings = true
    /// The string being read: its marker, the content bytes to come, whether
    /// its line end is, and what is kept of it.
    private var stringMarker: UInt8 = 0
    private var stringBytesLeft = 0
    private var stringLength = 0
    private var kept: [UInt8] = []
    /// The value so far is a RESP3 attribute, which only decorates the next.
    private var isAttribute = false

    init(readsCommands: Bool, textLimit: Int) {
        self.readsCommands = readsCommands
        self.textLimit = textLimit
    }

    mutating func reset() {
        let keepsElements = keepsElements
        self = RESPReader(readsCommands: readsCommands, textLimit: textLimit)
        self.keepsElements = keepsElements
    }

    /// Whether a delivery that starts with `byte` can start a value. Used to
    /// find the way back into a stream after a loss.
    func canStart(with byte: UInt8) -> Bool {
        readsCommands ? byte == UInt8(ascii: "*") : Self.markers.contains(byte)
    }

    private static let markers = Set("+-:$*_#,(!=%~>|".utf8)

    /// Takes the next value off `queue`. After ``Outcome/malformed`` the rest
    /// of the stream cannot be read without finding a new start.
    mutating func next(in queue: inout ByteQueue) -> Outcome {
        var used = 0
        let outcome = queue.unread.withUnsafeBytes { read($0, &used) }
        queue.removeFirst(used)
        return outcome
    }

    private mutating func read(_ bytes: UnsafeRawBufferPointer, _ position: inout Int) -> Outcome {
        while true {
            if stringMarker != 0 {
                let count = min(stringBytesLeft, bytes.count - position)
                if count > 0 {
                    let room = min(count, max(0, textLimit - kept.count))
                    kept.append(contentsOf: bytes[position..<(position + room)])
                    position += count
                    value.bytes += count
                    stringBytesLeft -= count
                }
                guard stringBytesLeft == 0, bytes.count - position >= 2 else { return .incomplete }
                guard bytes[position] == 0x0D, bytes[position + 1] == 0x0A else { return .malformed }
                position += 2
                value.bytes += 2
                let marker = stringMarker
                stringMarker = 0
                var text = String(decoding: kept, as: UTF8.self)
                if stringLength > textLimit {
                    text += "..."
                    value.isTruncated = true
                }
                kept.removeAll(keepingCapacity: true)
                if let outcome = finish(marker, text) { return outcome }
                continue
            }

            guard let lineEnd = Self.lineEnd(bytes, from: position) else {
                return bytes.count - position > Self.maximumLineBytes ? .malformed : .incomplete
            }
            let marker = bytes[position]
            let line = UnsafeRawBufferPointer(rebasing: bytes[(position + 1)..<max(position + 1, lineEnd)])
            let consumed = lineEnd + 2 - position
            if readsCommands, open.isEmpty, marker != UInt8(ascii: "*"), !Self.markers.contains(marker) {
                let words = Self.words(UnsafeRawBufferPointer(rebasing: bytes[position..<lineEnd]))
                position += consumed
                guard let command = words.first else { continue }  // an empty line is ignored
                guard command.count <= 32,
                    command.allSatisfy({ (0x41...0x5A).contains($0 & 0xDF) })
                else { return .malformed }
                value.bytes = consumed
                value.arguments = words.map { String(decoding: $0.prefix(textLimit), as: UTF8.self) }
                return complete()
            }
            position += consumed
            value.bytes += consumed

            switch marker {
            case UInt8(ascii: "$"), UInt8(ascii: "="), UInt8(ascii: "!"):
                guard let length = Self.integer(line), length >= -1 else { return .malformed }
                if length == -1 {
                    value.kinds |= 1 << 15
                    if let outcome = finish(UInt8(ascii: "_"), "(nil)") { return outcome }
                } else {
                    note(marker)
                    stringMarker = marker
                    stringBytesLeft = length
                    stringLength = length
                }

            case UInt8(ascii: "*"), UInt8(ascii: "~"), UInt8(ascii: ">"), UInt8(ascii: "%"),
                UInt8(ascii: "|"):
                guard let count = Self.integer(line), count >= -1, count <= Int(Int32.max),
                    open.count < Self.maximumDepth
                else { return .malformed }
                if count == -1 {
                    value.kinds |= 1 << 16
                    if let outcome = finish(UInt8(ascii: "_"), "(nil)") { return outcome }
                    continue
                }
                note(marker)
                let isMap = marker == UInt8(ascii: "%") || marker == UInt8(ascii: "|")
                if open.isEmpty {
                    value.text = "[\(count) \(isMap ? "entries" : "items")]"
                    value.isPush = marker == UInt8(ascii: ">")
                    isAttribute = marker == UInt8(ascii: "|")
                } else {
                    isFlatStrings = false
                }
                if count == 0 {
                    if let outcome = close() { return outcome }
                } else {
                    open.append(isMap ? 2 * count : count)
                }

            default:
                guard let text = Self.scalar(marker, line) else { return .malformed }
                note(marker)
                if let outcome = finish(marker, text) { return outcome }
            }
        }
    }

    /// Accounts for one complete string or scalar.
    private mutating func finish(_ marker: UInt8, _ text: String) -> Outcome? {
        if open.isEmpty {
            value.text = text
            value.isError = marker == UInt8(ascii: "-") || marker == UInt8(ascii: "!")
        } else if keepsElements || value.isPush, open.count == 1, value.elements.count < 4 {
            value.elements.append(text)
        } else if readsCommands, isFlatStrings {
            if marker == UInt8(ascii: "$") || marker == UInt8(ascii: "+") {
                if value.arguments.count < 1024 {
                    value.arguments.append(text)
                } else {
                    value.isTruncated = true
                }
            } else {
                isFlatStrings = false
            }
        }
        return close()
    }

    /// Accounts for one complete element, and for every aggregate it was the
    /// last element of. Returns the value once nothing is open.
    private mutating func close() -> Outcome? {
        while let left = open.last {
            if left > 1 {
                open[open.count - 1] = left - 1
                return nil
            }
            open.removeLast()
        }
        if isAttribute {
            let (bytes, kinds) = (value.bytes, value.kinds)
            startValue()
            (value.bytes, value.kinds) = (bytes, kinds)
            return nil
        }
        return complete()
    }

    private mutating func complete() -> Outcome {
        if !isFlatStrings { value.arguments = [] }
        defer { startValue() }
        return .value(value)
    }

    private mutating func startValue() {
        value = Value()
        isFlatStrings = true
        isAttribute = false
    }

    /// The words of a command as somebody types it. Quotes keep spaces
    /// together and stay, since they tell how the word was sent.
    private static func words(_ line: UnsafeRawBufferPointer) -> [Slice<UnsafeRawBufferPointer>] {
        var (words, start, quote, isEscaped): ([Slice<UnsafeRawBufferPointer>], Int?, UInt8?, Bool) = ([], nil, nil, false)
        for (index, byte) in line.enumerated() {
            if isEscaped {
                isEscaped = false
            } else if let open = quote {
                if byte == UInt8(ascii: "\\") { isEscaped = true } else if byte == open { quote = nil }
            } else if byte == 0x20 || byte == 0x09 {
                if let first = start { words.append(line[first..<index]) }
                start = nil
                continue
            } else if byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "'") {
                quote = byte
            }
            if start == nil { start = index }
        }
        if let first = start { words.append(line[first...]) }
        return words
    }

    private static func lineEnd(_ bytes: UnsafeRawBufferPointer, from start: Int) -> Int? {
        var index = start
        while index + 1 < bytes.count {
            if bytes[index] == 0x0D, bytes[index + 1] == 0x0A { return index }
            index += 1
        }
        return nil
    }

    private static func integer(_ line: UnsafeRawBufferPointer) -> Int? {
        guard (1...20).contains(line.count) else { return nil }
        var result = 0
        let isNegative = line[0] == UInt8(ascii: "-")
        let digits = line.dropFirst(isNegative || line[0] == UInt8(ascii: "+") ? 1 : 0)
        guard !digits.isEmpty else { return nil }
        for byte in digits {
            guard (0x30...0x39).contains(byte) else { return nil }
            let (product, overflow) = result.multipliedReportingOverflow(by: 10)
            let (sum, carry) = product.subtractingReportingOverflow(Int(byte - 0x30))
            guard !overflow, !carry else { return nil }
            result = sum
        }
        // Built as a negative number, whose range is the larger one.
        return isNegative ? result : (result == .min ? nil : -result)
    }

    private static func scalar(_ marker: UInt8, _ line: UnsafeRawBufferPointer) -> String? {
        let text = String(decoding: line, as: UTF8.self)
        switch marker {
        case UInt8(ascii: "+"), UInt8(ascii: "-"), UInt8(ascii: "("): return text
        case UInt8(ascii: ":"): return integer(line).map { "\($0)" }
        case UInt8(ascii: "_"): return line.isEmpty ? "(nil)" : nil
        case UInt8(ascii: "#"): return text == "t" ? "true" : text == "f" ? "false" : nil
        case UInt8(ascii: ","): return Double(text).map { "\($0)" }
        default: return nil
        }
    }
}
