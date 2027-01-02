import Foundation
import SwiftPacketCore

/// What the header fields of a request and its answer say that no
/// ``TransactionField`` has, for all versions of HTTP.
extension ProtocolDetails {
    mutating func add(requestHeaders headers: [HTTPHeader]) {
        for header in headers {
            // Most fields are none of these, so their length is looked at first.
            switch header.name.utf8.count {
            case 5 where header.isNamed("range"): add("range", header.value)
            case 6 where header.isNamed("origin"): add("origin", header.value)
            case 6 where header.isNamed("expect"): add("expect", header.value.lowercased())
            case 7 where header.isNamed("referer"): add("referer", header.value)
            case 7 where header.isNamed("upgrade"): add("upgrade", header.value)
            case 8 where header.isNamed("if-match") || header.isNamed("if-range"):
                add("conditional", header.name.lowercased())
            case 12 where header.isNamed("content-type"): add("requestType", mediaType(header.value))
            case 13 where header.isNamed("authorization"): add("auth", authenticationScheme(header.value))
            case 13 where header.isNamed("if-none-match"): add("conditional", "if-none-match")
            case 15 where header.isNamed("accept-language"): add("language", header.value)
            case 15 where header.isNamed("x-forwarded-for"): add("forwarded", header.value)
            case 16 where header.isNamed("content-encoding"): add("requestCoding", header.value.lowercased())
            case 17 where header.isNamed("if-modified-since"): add("conditional", "if-modified-since")
            case 19 where header.isNamed("if-unmodified-since"): add("conditional", "if-unmodified-since")
            case 19 where header.isNamed("proxy-authorization"):
                add("proxyAuth", authenticationScheme(header.value))
            case 29 where header.isNamed("access-control-request-method"): add("cors", header.value)
            default: break
            }
        }
    }

    mutating func add(responseHeaders headers: [HTTPHeader]) {
        for header in headers {
            switch header.name.utf8.count {
            case 6 where header.isNamed("server"): add("server", header.value)
            case 8 where header.isNamed("location"): add("location", header.value)
            case 10 where header.isNamed("set-cookie"):
                // The value may be a credential.
                add("setCookie", String(header.value.prefix { $0 != "=" }))
            case 12 where header.isNamed("content-type"): add("responseType", mediaType(header.value))
            case 13 where header.isNamed("content-range"): add("contentRange", header.value)
            case 16 where header.isNamed("content-encoding"): add("coding", header.value.lowercased())
            case 16 where header.isNamed("www-authenticate"): add("challenge", authenticationScheme(header.value))
            case 18 where header.isNamed("proxy-authenticate"):
                add("challenge", authenticationScheme(header.value))
            default: break
            }
        }
    }

    private func mediaType(_ value: String) -> String {
        let end = value.utf8.firstIndex(of: UInt8(ascii: ";")) ?? value.endIndex
        return value[..<end].trimmingCharacters(in: .whitespaces).lowercased()
    }
    private func authenticationScheme(_ value: String) -> String {
        value.prefix { $0 != " " }.lowercased()
    }
}

extension HTTPHeader {
    /// Whether the field is called `name`, which must be lowercase ASCII.
    func isNamed(_ name: StaticString) -> Bool {
        self.name.utf8.elementsEqual(
            UnsafeBufferPointer(start: name.utf8Start, count: name.utf8CodeUnitCount)
        ) { byte, expected in
            (byte >= 0x41 && byte <= 0x5A ? byte | 0x20 : byte) == expected
        }
    }
}

/// Counts the messages of one side of a WebSocket without keeping them.
struct WebSocketSide: Sendable {
    private var head = Data()
    private var left: UInt64 = 0
    private(set) var texts = 0, binaries = 0
    private(set) var closeCode: UInt16?
    private(set) var isBroken = false

    mutating func stop() { isBroken = true }

    mutating func receive(_ bytes: Data) {
        var bytes = bytes
        while !bytes.isEmpty, !isBroken, closeCode == nil {
            if left > 0 {
                let skipped = Int(min(left, UInt64(bytes.count)))
                bytes = bytes.dropFirst(skipped)
                left -= UInt64(skipped)
                continue
            }
            head.append(bytes.removeFirst())
            guard head.count >= 2 else { continue }
            let length = head[head.startIndex + 1] & 0x7F
            let isControl = head.first! & 8 != 0
            guard head.first! & 0x30 == 0, !isControl || length < 126 else {
                isBroken = true
                return
            }
            let extra = length == 127 ? 8 : length == 126 ? 2 : 0
            let isMasked = head[head.startIndex + 1] & 0x80 != 0
            let start = 2 + extra + (isMasked ? 4 : 0)
            guard head.count >= start else { continue }
            let size =
                extra == 0
                ? UInt64(length) : head.dropFirst(2).prefix(extra).reduce(0) { $0 << 8 | UInt64($1) }
            if head.first! & 15 == 8 {
                guard head.count >= start + Int(size) else { continue }
                // 1005 stands for a close without a code.
                closeCode = (try? WebSocketFrame.parse(head))??.closeCode ?? 1005
                return
            }
            switch head.first! & 15 {
            case 1: texts += 1
            case 2: binaries += 1
            default: break
            }
            left = size
            head.removeAll(keepingCapacity: true)
        }
    }
}

/// Counts the messages of one side of a gRPC call without keeping them.
struct GRPCSide: Sendable {
    private var head: [UInt8] = []
    private var left = 0
    private(set) var messages = 0

    mutating func receive(_ bytes: Data) {
        var bytes = bytes
        while !bytes.isEmpty {
            if left > 0 {
                let skipped = min(left, bytes.count)
                bytes = bytes.dropFirst(skipped)
                left -= skipped
                continue
            }
            let taken = bytes.prefix(5 - head.count)
            head += taken
            bytes = bytes.dropFirst(taken.count)
            guard head.count == 5 else { return }
            left = head[1...].reduce(0) { $0 << 8 | Int($1) }
            head.removeAll(keepingCapacity: true)
            messages += 1
        }
    }
}

/// The transaction of a WebSocket, which follows that of the request that
/// opened it.
struct WebSocketRecord: Sendable {
    private let opening: Transaction
    private let start: Duration
    private var client = WebSocketSide(), server = WebSocketSide()
    private var bytesOut = 0, bytesIn = 0

    /// What the request and its `answer` say about the frames.
    private var facts = ProtocolFacts()

    init(opening: Transaction, answer: [HTTPHeader], at now: Duration) {
        self.opening = opening
        start = now
        facts.add("host", opening.bufferText(.httpHost))
        facts.add("uri", opening.bufferText(.httpUri))
        facts.add("userAgent", opening.bufferText(.httpUserAgent))
        func add(_ header: some StringProtocol, _ value: String, _ protocols: String, _ extensions: String) {
            switch header.lowercased() {
            case "sec-websocket-protocol": facts.add(protocols, Self.items(value))
            case "sec-websocket-extensions": facts.add(extensions, Self.items(value))
            default: break
            }
        }
        for line in (opening.bufferText(.httpHeader) ?? "").split(whereSeparator: \.isNewline) {
            guard let colon = line.firstIndex(of: ":") else { continue }
            add(
                line[..<colon], String(line[line.index(after: colon)...]), "clientProtocol", "clientExtension")
        }
        for header in answer { add(header.name, header.value, "protocol", "serverExtension") }
    }
    private static func items(_ list: String) -> [String] {
        list.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
    }

    mutating func receive(_ bytes: Data, fromServer: Bool) {
        if fromServer {
            bytesIn += bytes.count
            server.receive(bytes)
        } else {
            bytesOut += bytes.count
            client.receive(bytes)
        }
    }

    /// Without some of its bytes, the rest of a side cannot be read.
    mutating func lose(fromServer: Bool) {
        if fromServer { server.stop() } else { client.stop() }
    }

    /// The first close says why the connection ends. The other side repeats it.
    private var closeCode: UInt16? { [server, client].compactMap(\.closeCode).max() }

    func transaction(at now: Duration) -> Transaction {
        let code = closeCode
        var details = ProtocolDetails()
        for (name, side) in [("client", client), ("server", server)] {
            if side.texts > 0 { details.add(name, "\(side.texts) text") }
            if side.binaries > 0 { details.add(name, "\(side.binaries) binary") }
        }
        let path = opening.query.map { String($0.drop { $0 != " " }.dropFirst()) }
        let response = code.map { code in
            code == 1005 ? "close" : "close \(code)" + (WebSocketFrame.closeCodeName(code).map { " \($0)" } ?? "")
        }
        let status: Transaction.Status =
            code == nil ? .unanswered : code == 1005 || code == 1000 || code == 1001 ? .ok : .error
        var buffers: [TransactionField: [UInt8]] = [:]
        for field in [TransactionField.httpHost, .httpUri] { buffers[field] = opening.buffers[field] }
        return Transaction(
            type: "websocket", transport: opening.transport, client: opening.client, server: opening.server,
            start: start, latency: code == nil ? nil : max(.zero, now - start), status: status, query: path,
            response: response, bytesOut: bytesOut, bytesIn: bytesIn, buffers: buffers, details: details,
            facts: [facts])
    }
}
