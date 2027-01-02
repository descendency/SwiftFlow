import Foundation
import SwiftPacketCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

extension CertificateInfo.Extras {
    init(_ certificate: X509Certificate) {
        subject = certificate.subject.rfc2253
        issuer = certificate.issuer.rfc2253
        for name in certificate.subjectAlternativeNames {
            switch name {
            case .uri(let uri): uris.append(uri)
            case .email(let address): emails.append(address)
            case .ipv4, .ipv6: addresses.append(name.value)
            case .dns: break
            }
        }
        md5 = Insecure.MD5.hash(data: certificate.der).map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
        byteCount = certificate.der.count
        pathLength = certificate.basicConstraintsPathLength
        switch certificate.publicKeyAlgorithmOID {
        case "1.2.840.113549.1.1.1":
            keyType = "rsa"
            exponent = Self.exponent(in: certificate.der)
        case "1.2.840.10040.4.1": keyType = "dsa"
        case "1.2.840.10045.2.1":
            keyType = "ecdsa"
            curve = Self.curve(in: certificate.der)
        default: keyType = certificate.publicKeyAlgorithm.lowercased()
        }
    }

    /// The bytes after the OID of the public key, which are not far into a certificate.
    private static func parameters(after oid: [UInt8], in der: Data) -> ArraySlice<UInt8>? {
        der.range(of: Data(oid)).map { [UInt8](der[$0.upperBound...].prefix(3000))[...] }
    }

    /// `NULL`, then a bit string of a sequence of the modulus and the exponent.
    private static func exponent(in der: Data) -> String? {
        let oid: [UInt8] = [0x06, 9, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 1, 1, 1]
        guard var rest = parameters(after: oid, in: der), readHeader(&rest, tag: 5) == 0,
            readHeader(&rest, tag: 3) != nil, rest.popFirst() == 0, readHeader(&rest, tag: 0x30) != nil,
            let modulus = readHeader(&rest, tag: 2), rest.count > modulus
        else { return nil }
        rest = rest.dropFirst(modulus)
        guard let size = readHeader(&rest, tag: 2), (1...8).contains(size), rest.count >= size else { return nil }
        return String(rest.prefix(size).reduce(UInt64(0)) { $0 << 8 | UInt64($1) })
    }

    private static func curve(in der: Data) -> String? {
        let oid: [UInt8] = [0x06, 7, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 2, 1]
        guard var rest = parameters(after: oid, in: der), let size = readHeader(&rest, tag: 6), rest.count >= size
        else { return nil }
        return switch Array(rest.prefix(size)) {
        case [0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]: "prime256v1"
        case [0x2B, 0x81, 4, 0, 0x22]: "secp384r1"
        case [0x2B, 0x81, 4, 0, 0x23]: "secp521r1"
        case [0x2B, 0x81, 4, 0, 0x0A]: "secp256k1"
        case [0x2B, 0x81, 4, 0, 0x21]: "secp224r1"
        default: nil
        }
    }

    /// Reads a tag and a length, and returns the length.
    private static func readHeader(_ bytes: inout ArraySlice<UInt8>, tag: UInt8) -> Int? {
        guard bytes.popFirst() == tag, let first = bytes.popFirst() else { return nil }
        guard first > 127 else { return Int(first) }
        let count = Int(first & 127)
        guard (1...3).contains(count), bytes.count >= count else { return nil }
        defer { bytes = bytes.dropFirst(count) }
        return bytes.prefix(count).reduce(0) { $0 << 8 | Int($1) }
    }
}

extension X509DistinguishedName {
    /// RFC 2253: the last attribute comes first.
    fileprivate var rfc2253: String {
        attributes.reversed().map { attribute in
            var value = ""
            for (index, character) in attribute.value.enumerated() {
                let isEdge = index == 0 && "# ".contains(character)
                if isEdge || ",+\"\\<>;".contains(character) { value += "\\" }
                value.append(character)
            }
            return (attribute.shortName ?? attribute.oid) + "=" + value
        }.joined(separator: ",")
    }
}
