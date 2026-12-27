import Foundation

/// Generates Zeek-style connection identifiers: a `C` prefix followed by 17
/// base62 characters (~101 bits of randomness), e.g. `CHhAvVGS1DHFj…`. Every
/// record derived from a flow carries this UID, so records across different
/// logs (conn, http, dns, files, …) can be correlated.
public enum FlowUID {
    private static let alphabet = Array(
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ".utf8
    )

    static func generate<R: RandomNumberGenerator>(prefix: String, using generator: inout R)
        -> String
    {
        // Each draw supplies ten 6-bit values; the two in 64 that fall outside
        // the alphabet are skipped, so every character is equally likely.
        var uid = Array(prefix.utf8)
        let length = uid.count + 17
        uid.reserveCapacity(length)
        while uid.count < length {
            var bits: UInt64 = generator.next()
            for _ in 0..<10 where uid.count < length {
                let value = Int(bits & 63)
                bits >>= 6
                if value < alphabet.count { uid.append(alphabet[value]) }
            }
        }
        return String(decoding: uid, as: UTF8.self)
    }

    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        generate(prefix: "C", using: &generator)
    }

    public static func generate() -> String {
        var generator = SystemRandomNumberGenerator()
        return generate(using: &generator)
    }
}
