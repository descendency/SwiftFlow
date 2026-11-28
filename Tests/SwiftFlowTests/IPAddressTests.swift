import Foundation
import Testing

@testable import SwiftFlow

@Suite("IPAddress")
struct IPAddressTests {
    @Test("IPv4 parses and renders dotted-quad")
    func ipv4RoundTrip() {
        let address = IPAddress("10.0.0.2")
        #expect(address == .v4([10, 0, 0, 2]))
        #expect(address?.description == "10.0.0.2")
    }

    @Test(
        "IPv6 canonical text round-trips (RFC 5952)",
        arguments: [
            // (input, canonical output)
            ("2001:db8::1", "2001:db8::1"),
            ("2001:0db8:0000:0000:0000:0000:0000:0001", "2001:db8::1"),
            ("::1", "::1"),
            ("::", "::"),
            ("fe80::", "fe80::"),
            ("2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"),  // lone zero: no "::"
            ("2001:0:0:1:0:0:0:1", "2001:0:0:1::1"),  // longest run wins
            ("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"),  // tie: leftmost
            ("::ffff:10.0.0.2", "::ffff:a00:2"),  // embedded v4 parses
        ] as [(String, String)])
    func ipv6RoundTrip(input: String, canonical: String) {
        let address = IPAddress(input)
        #expect(address != nil)
        #expect(address?.description == canonical)
        // Re-parsing the canonical form yields the same address.
        #expect(IPAddress(canonical) == address)
    }

    @Test(
        "Malformed addresses are rejected",
        arguments: [
            "", "10.0.0", "10.0.0.256", "1.2.3.4.5", "not-an-ip",
            "+10.0.0.1", "10.+0.0.1", "-0.0.0.1",
            "1:::2", "1::2::3", "2001:db8:0:1:1:1:1:1:1", "12345::",
            "+1::2", "1::+2", "-0::1",
            ":", "1:2:3:4:5:6:7",  // seven groups without "::"
        ])
    func malformed(text: String) {
        #expect(IPAddress(text) == nil)
    }

    @Test("Bytes init infers the family from the count")
    func bytesInit() {
        #expect(IPAddress(bytes: [1, 2, 3, 4]) == .v4([1, 2, 3, 4]))
        #expect(IPAddress(bytes: [UInt8](repeating: 0, count: 16))?.isIPv6 == true)
        #expect(IPAddress(bytes: [1, 2, 3]) == nil)
    }

    @Test("Ordering is byte-lexicographic with IPv4 before IPv6")
    func ordering() {
        let low = IPAddress("10.0.0.2")!
        let high = IPAddress("192.0.2.1")!
        let v6 = IPAddress("::1")!
        #expect(low < high)
        #expect(!(high < low))
        #expect(low < v6)  // shorter (v4) sorts first
    }

    @Test("Codable round-trips as the string form")
    func codable() throws {
        let original = [IPAddress("10.0.0.2")!, IPAddress("2001:db8::1")!]
        let data = try JSONEncoder().encode(original)
        #expect(String(data: data, encoding: .utf8) == #"["10.0.0.2","2001:db8::1"]"#)
        let decoded = try JSONDecoder().decode([IPAddress].self, from: data)
        #expect(decoded == original)
    }
}
