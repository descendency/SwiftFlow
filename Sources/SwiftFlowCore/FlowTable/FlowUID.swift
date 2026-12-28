import Foundation

/// Generates Zeek-style connection identifiers: a `C` prefix followed by 17
/// base62 characters (~101 bits of randomness), e.g. `CHhAvVGS1DHFj…`. Every
/// record derived from a flow carries this UID, so records across different
/// logs (conn, http, dns, files, …) can be correlated.
public enum FlowUID {
    static func generate<R: RandomNumberGenerator>(prefix: StaticString, using generator: inout R)
        -> String
    {
        // Each draw supplies ten 6-bit values; the two in 64 that fall outside
        // the alphabet are skipped, so every character is equally likely.
        let alphabet: StaticString =
            "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        return String(unsafeUninitializedCapacity: 18) { buffer in
            buffer[0] = prefix.utf8Start[0]
            var count = 1
            while count < 18 {
                var bits: UInt64 = generator.next()
                for _ in 0..<10 where count < 18 {
                    let value = Int(bits & 63)
                    bits >>= 6
                    if value < alphabet.utf8CodeUnitCount {
                        buffer[count] = alphabet.utf8Start[value]
                        count += 1
                    }
                }
            }
            return count
        }
    }

    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        generate(prefix: "C", using: &generator)
    }

    public static func generate() -> String {
        var generator = SystemRandomNumberGenerator()
        return generate(using: &generator)
    }
}
