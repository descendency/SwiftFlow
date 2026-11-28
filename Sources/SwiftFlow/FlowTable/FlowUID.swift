import Foundation

/// Generates Zeek-style connection identifiers: a `C` prefix followed by 17
/// base62 characters (~101 bits of randomness), e.g. `CHhAvVGS1DHFj…`. Every
/// record derived from a flow carries this UID, so records across different
/// logs (conn, http, dns, files, …) can be correlated.
public enum FlowUID {
    private static let alphabet = Array(
        "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    )

    static func generate<R: RandomNumberGenerator>(prefix: String, using generator: inout R)
        -> String
    {
        var uid = prefix
        uid.reserveCapacity(prefix.count + 17)
        for _ in 0..<17 {
            uid.append(alphabet[Int.random(in: 0..<alphabet.count, using: &generator)])
        }
        return uid
    }

    public static func generate<R: RandomNumberGenerator>(using generator: inout R) -> String {
        generate(prefix: "C", using: &generator)
    }

    public static func generate() -> String {
        var generator = SystemRandomNumberGenerator()
        return generate(using: &generator)
    }
}
