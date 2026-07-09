/// Modular comparison of 32-bit TCP sequence numbers.
///
/// TCP sequence numbers wrap at 2³², so `<` must be interpreted in
/// serial-number space (RFC 1982): the difference is read as a signed 32-bit
/// value. Valid whenever the two numbers are within 2³¹ of each other, which
/// always holds within a single connection.
enum TCPSeq {
    /// a < b in sequence space.
    static func lt(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) < 0
    }

    /// a <= b in sequence space.
    static func le(_ a: UInt32, _ b: UInt32) -> Bool {
        Int32(bitPattern: a &- b) <= 0
    }

    /// a > b in sequence space.
    static func gt(_ a: UInt32, _ b: UInt32) -> Bool { lt(b, a) }

    /// a >= b in sequence space.
    static func ge(_ a: UInt32, _ b: UInt32) -> Bool { le(b, a) }

    /// Forward distance from `a` to `b`, assuming `a <= b` in sequence space.
    /// Returns the number of sequence positions between them (correct across
    /// a 2³² wrap thanks to the wrapping subtraction).
    static func distance(from a: UInt32, to b: UInt32) -> Int {
        Int(b &- a)
    }
}
