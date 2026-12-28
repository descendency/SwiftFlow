/// Writes one compact JSON object, in the bytes that `JSONEncoder` with sorted
/// keys and unescaped slashes gives. The encoder takes several times as long
/// as everything else a record needs.
struct JSONObjectWriter {
    private(set) var bytes: [UInt8] = []
    private var isFirst = true

    init() {
        bytes.reserveCapacity(512)
        bytes.append(UInt8(ascii: "{"))
    }

    /// Keys must be written in sorted order, and need no escaping.
    private mutating func key(_ key: StaticString) {
        if !isFirst { bytes.append(UInt8(ascii: ",")) }
        isFirst = false
        bytes.append(UInt8(ascii: "\""))
        bytes.append(
            contentsOf: UnsafeBufferPointer(start: key.utf8Start, count: key.utf8CodeUnitCount))
        bytes.append(UInt8(ascii: "\""))
        bytes.append(UInt8(ascii: ":"))
    }

    /// Writes nothing when `value` is `nil`.
    mutating func add(_ name: StaticString, _ value: String?) {
        guard let value else { return }
        key(name)
        string(value)
    }

    mutating func add(_ name: StaticString, _ value: Int?) {
        guard let value else { return }
        key(name)
        bytes.append(contentsOf: String(value).utf8)
    }

    mutating func add(_ name: StaticString, _ values: [String]) {
        key(name)
        bytes.append(UInt8(ascii: "["))
        for (index, value) in values.enumerated() {
            if index > 0 { bytes.append(UInt8(ascii: ",")) }
            string(value)
        }
        bytes.append(UInt8(ascii: "]"))
    }

    mutating func add(_ name: StaticString, _ body: (inout JSONObjectWriter) -> Void) {
        key(name)
        bytes.append(UInt8(ascii: "{"))
        isFirst = true
        body(&self)
        bytes.append(UInt8(ascii: "}"))
        isFirst = false
    }

    /// The whole object.
    consuming func finish() -> String {
        bytes.append(UInt8(ascii: "}"))
        return String(decoding: bytes, as: UTF8.self)
    }

    private mutating func string(_ value: String) {
        bytes.append(UInt8(ascii: "\""))
        var value = value
        value.withUTF8 { text in
            var copied = 0
            for index in text.indices {
                let byte = text[index]
                guard byte < 0x20 || byte == UInt8(ascii: "\"") || byte == UInt8(ascii: "\\") else {
                    continue
                }
                bytes.append(contentsOf: text[copied..<index])
                copied = index + 1
                bytes.append(UInt8(ascii: "\\"))
                switch byte {
                case 0x08: bytes.append(UInt8(ascii: "b"))
                case 0x09: bytes.append(UInt8(ascii: "t"))
                case 0x0A: bytes.append(UInt8(ascii: "n"))
                case 0x0C: bytes.append(UInt8(ascii: "f"))
                case 0x0D: bytes.append(UInt8(ascii: "r"))
                case 0..<0x20:
                    let digits = StaticString("0123456789abcdef").utf8Start
                    bytes.append(contentsOf: "u00".utf8)
                    bytes.append(digits[Int(byte >> 4)])
                    bytes.append(digits[Int(byte & 0xF)])
                default: bytes.append(byte)
                }
            }
            bytes.append(contentsOf: text[copied...])
        }
        bytes.append(UInt8(ascii: "\""))
    }
}

extension EveRecord {
    /// The record as one line of JSON, the same as encoding it.
    var jsonLine: String {
        var line = JSONObjectWriter()
        // An event type is also the name of its object, which sorts between
        // the shared fields.
        if case .alert(let alert, _) = payload {
            line.add("alert") {
                $0.add("action", alert.action)
                $0.add("category", alert.category)
                $0.add("gid", alert.gid)
                $0.add("rev", alert.rev)
                $0.add("severity", alert.severity)
                $0.add("signature", alert.signature)
                $0.add("signature_id", alert.signatureID)
            }
        }
        line.add("app_proto", appProto)
        line.add("community_id", communityID)
        line.add("dest_ip", destinationIP)
        line.add("dest_port", destinationPort.map(Int.init))
        switch payload {
        case .dns(let type, let query, let qtype, let rcode, let answers):
            line.add("dns") {
                if !answers.isEmpty { $0.add("answers", answers) }
                $0.add("rcode", rcode)
                $0.add("rrname", query)
                $0.add("rrtype", qtype)
                $0.add("type", type)
            }
        case .dtls:
            addTLS("dtls", to: &line)
        default: break
        }
        line.add("event_type", eventType)
        switch payload {
        case .fileinfo(let fuid, let mimeType, let size, let md5, let sha256):
            line.add("fileinfo") {
                $0.add("fileid", fuid)
                $0.add("magic", mimeType)
                $0.add("md5", md5.isEmpty ? nil : md5)
                $0.add("sha256", sha256)
                $0.add("size", size)
            }
        case .flow(
            let state, _, let pktsToServer, let pktsToClient, let bytesToServer, let bytesToClient,
            let history, let ja4t, let ja4ts):
            line.add("flow") {
                $0.add("bytes_toclient", bytesToClient)
                $0.add("bytes_toserver", bytesToServer)
                $0.add("history", history)
                $0.add("ja4t", ja4t)
                $0.add("ja4ts", ja4ts)
                $0.add("pkts_toclient", pktsToClient)
                $0.add("pkts_toserver", pktsToServer)
                $0.add("state", state)
            }
        case .http(let method, let host, let url, let userAgent, let status, let ja4h):
            line.add("http") {
                $0.add("hostname", host)
                $0.add("http_method", method)
                $0.add("http_user_agent", userAgent)
                $0.add("ja4h", ja4h)
                $0.add("status", status)
                $0.add("url", url)
            }
        default: break
        }
        line.add("proto", proto)
        if case .quic(let version, let sni, let alpn, let cipher, let ja4, let ja4s, let cyu) = payload {
            line.add("quic") {
                $0.add("alpn", alpn)
                $0.add("cipher", cipher)
                $0.add("cyu", cyu)
                $0.add("ja4", ja4)
                $0.add("ja4s", ja4s)
                $0.add("sni", sni)
                $0.add("version", version)
            }
        }
        line.add("src_ip", sourceIP)
        line.add("src_port", sourcePort.map(Int.init))
        if case .ssh(
            let client, let server, let hassh, let hasshServer, let keyAlgorithm, let keyFingerprint) =
            payload
        {
            line.add("ssh") {
                if client != nil || hassh != nil {
                    $0.add("client") {
                        $0.add("hassh", hassh)
                        $0.add("software_version", client)
                    }
                }
                if server != nil || hasshServer != nil || keyAlgorithm != nil || keyFingerprint != nil {
                    $0.add("server") {
                        $0.add("hassh", hasshServer)
                        $0.add("host_key_alg", keyAlgorithm)
                        $0.add("host_key_fingerprint", keyFingerprint)
                        $0.add("software_version", server)
                    }
                }
            }
        }
        line.add("timestamp", timestamp)
        if case .tls = payload { addTLS("tls", to: &line) }
        return line.finish()
    }

    private func addTLS(_ name: StaticString, to line: inout JSONObjectWriter) {
        switch payload {
        case .tls(
            let sni, let version, let cipher, let ja3, let ja3s, let ja4, let ja4s, let subject,
            let issuer, let ja4x),
            .dtls(
                let sni, let version, let cipher, let ja3, let ja3s, let ja4, let ja4s, let subject,
                let issuer, let ja4x):
            line.add(name) {
                $0.add("cipher", cipher)
                $0.add("issuer", issuer)
                if let ja3 { $0.add("ja3") { $0.add("hash", ja3) } }
                if let ja3s { $0.add("ja3s") { $0.add("hash", ja3s) } }
                $0.add("ja4", ja4)
                $0.add("ja4s", ja4s)
                $0.add("ja4x", ja4x)
                $0.add("sni", sni)
                $0.add("subject", subject)
                $0.add("version", version)
            }
        default: break
        }
    }
}
