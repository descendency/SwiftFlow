import Foundation

/// Builds minimal but valid TLS handshake records for tests. Lengths are
/// computed, not hardcoded, so the bytes stay correct if edited. Ported
/// from SwiftBeat's fixture.
enum TLSFixture {
    /// A ClientHello record advertising `serverName` (SNI) and offering a
    /// single cipher suite.
    static func clientHello(
        serverName: String,
        cipher: UInt16 = 0x1301,
        legacyVersion: UInt16 = 0x0303
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.appendBE16(legacyVersion)
        body.append(contentsOf: [UInt8](repeating: 0, count: 32))  // random
        body.append(0)  // session id length
        body.appendBE16(2)  // cipher suites length
        body.appendBE16(cipher)
        body.append(1)  // compression methods length
        body.append(0)  // null compression

        // server_name extension (type 0).
        let host = Array(serverName.utf8)
        var sniList: [UInt8] = []
        sniList.append(0)  // name_type host_name
        sniList.appendBE16(UInt16(host.count))
        sniList.append(contentsOf: host)
        var sniExtData: [UInt8] = []
        sniExtData.appendBE16(UInt16(sniList.count))  // server_name_list length
        sniExtData.append(contentsOf: sniList)
        var ext: [UInt8] = []
        ext.appendBE16(0)  // extension type server_name
        ext.appendBE16(UInt16(sniExtData.count))
        ext.append(contentsOf: sniExtData)

        body.appendBE16(UInt16(ext.count))  // extensions length
        body.append(contentsOf: ext)

        return handshakeRecord(messageType: 1, body: body)
    }

    /// A ServerHello record selecting `cipher`, and (when
    /// `negotiatedVersion` is 1.3) carrying a supported_versions extension
    /// so the parser reports TLS 1.3.
    static func serverHello(
        cipher: UInt16 = 0x1301,
        negotiatedVersion: UInt16 = 0x0304
    ) -> [UInt8] {
        var body: [UInt8] = []
        body.appendBE16(0x0303)  // legacy_version
        body.append(contentsOf: [UInt8](repeating: 0, count: 32))  // random
        body.append(0)  // session id length
        body.appendBE16(cipher)
        body.append(0)  // compression method

        var ext: [UInt8] = []
        if negotiatedVersion != 0x0303 {
            ext.appendBE16(43)  // supported_versions
            ext.appendBE16(2)
            ext.appendBE16(negotiatedVersion)
        }
        body.appendBE16(UInt16(ext.count))
        body.append(contentsOf: ext)

        return handshakeRecord(messageType: 2, body: body)
    }

    /// A self-signed RSA test certificate (CN=test.swiftpacket.example,
    /// O=SwiftPacket Test, SAN DNS entries) — the same fixture SwiftPacket's
    /// X.509 tests verify against OpenSSL.
    static let testCertificateDER = Data(
        base64Encoded: """
            MIID+jCCAuKgAwIBAgIJAPojd3Rhayo4MA0GCSqGSIb3DQEBCwUAMIGOMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZv\
            cm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzEZMBcGA1UECgwQU3dpZnRQYWNrZXQgVGVzdDEUMBIGA1UECwwLRW5naW5l\
            ZXJpbmcxITAfBgNVBAMMGHRlc3Quc3dpZnRwYWNrZXQuZXhhbXBsZTAeFw0yNjA3MDgxMDE4NTFaFw0yNzA3MDgxMDE4NTFa\
            MIGOMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzEZMBcGA1UECgwQ\
            U3dpZnRQYWNrZXQgVGVzdDEUMBIGA1UECwwLRW5naW5lZXJpbmcxITAfBgNVBAMMGHRlc3Quc3dpZnRwYWNrZXQuZXhhbXBs\
            ZTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKtReFfu5DQPz1irXdCEvcNtTbSXi2cC6MO4itxEM1lXoN+zZdCG\
            tHEW+Dlczv0iGVL78mWdeuNpdGOxMQvTgKxrE8CTVBwxE9jVmJoVAgqHeJb1aMuJzA8VFQdEhW17OyIVFXDjtbmLMLBams2M\
            +/GRbPVv124jI0mpWFmp8Z0m61UgtiPlLSTPQ88RaWdFpCzs5dw8YVfIjjSWhzxQepB6l0RybP661lmmLX68fJfdbTeVHPex\
            FZJ7YeM8j5UIVHElUIJbujyce0rFjVBl5UdgB2/gYjMsHIMT+rD/S8zCu5grGtOmv+czYcPDoPbJTmlVTtQWaSUpHtFflW15\
            GCkCAwEAAaNZMFcwRAYDVR0RBD0wO4IYdGVzdC5zd2lmdHBhY2tldC5leGFtcGxlghkqLmFsdC5zd2lmdHBhY2tldC5leGFt\
            cGxlhwTAAAIHMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAKhyNqca6YxANwjC1Hg8de3IVFvPkcNVnst/\
            /EcQTvoga9X4h7UT273jJ5yNNQSahB8fnJ53Dl97OY+VI2YDXudsbaeGmoT5S9Q+BJZ4x1KXQt+gP/ha1fbL0zYZuZlLbbfm\
            jvNP+RAuKzuXC8cOSqM1TEO6ShPsnylb2r5bnFIiOa92IYP1Sh+7EUXXNNXqkFXWbC1iGR1PU8ZGbpfgpY0Tt8UWDL+cKiga\
            0oYE/7oQeyx3hx80kDwVrQ67zrwycj2gWVXaS6tOWTPH9wFRvN7E2c03lFsK8swuESM5ZQud4OeNONsav9te6TBSpJIm1M17\
            XNQUoiuZ/zcT0cTrDaU=
            """)!

    /// A TLS Certificate handshake message (type 11) carrying `ders` as the
    /// chain, wrapped in one handshake record.
    static func certificateRecord(ders: [Data] = [testCertificateDER]) -> [UInt8] {
        var chain: [UInt8] = []
        for der in ders {
            chain.append(contentsOf: be24(der.count))
            chain.append(contentsOf: der)
        }
        var body: [UInt8] = be24(chain.count)
        body.append(contentsOf: chain)
        return handshakeRecord(messageType: 11, body: body)
    }

    /// A 24-bit big-endian length, as TLS handshake bodies use.
    private static func be24(_ value: Int) -> [UInt8] {
        [UInt8((value >> 16) & 0xFF), UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }

    /// A ChangeCipherSpec record — in TLS ≤ 1.2 it marks the end of the
    /// cleartext part of a flight, which tells the analyzer no certificate
    /// message is coming.
    static func changeCipherSpecRecord() -> [UInt8] {
        var record: [UInt8] = []
        record.append(20)  // content type: change_cipher_spec
        record.appendBE16(0x0303)
        record.appendBE16(1)  // length
        record.append(1)
        return record
    }

    /// An alert record (level 2 fatal, description 40 handshake_failure).
    static func alertRecord() -> [UInt8] {
        var record: [UInt8] = []
        record.append(21)  // content type: alert
        record.appendBE16(0x0303)
        record.appendBE16(2)  // length
        record.append(2)  // fatal
        record.append(40)  // handshake_failure
        return record
    }

    /// Wraps a handshake message (msg_type + 24-bit length + body) in a
    /// single TLS handshake record (content type 22).
    private static func handshakeRecord(messageType: UInt8, body: [UInt8]) -> [UInt8] {
        var handshake: [UInt8] = []
        handshake.append(messageType)
        handshake.append(UInt8((body.count >> 16) & 0xFF))
        handshake.append(UInt8((body.count >> 8) & 0xFF))
        handshake.append(UInt8(body.count & 0xFF))
        handshake.append(contentsOf: body)

        var record: [UInt8] = []
        record.append(22)  // content type: handshake
        record.appendBE16(0x0301)  // record version TLS 1.0
        record.appendBE16(UInt16(handshake.count))
        record.append(contentsOf: handshake)
        return record
    }
}

extension [UInt8] {
    fileprivate mutating func appendBE16(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(value & 0xFF))
    }
}
