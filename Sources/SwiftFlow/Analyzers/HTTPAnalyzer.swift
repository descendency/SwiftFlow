import Foundation
import SwiftPacket

/// A fully parsed HTTP message and its size on the reassembled stream.
struct CompletedHTTPMessage {
    /// The framed head (start line + headers), from SwiftPacket's framer.
    let head: HTTPMessage
    let byteCount: Int
    /// The raw header lines (everything after the start line, up to but not
    /// including the blank line) — the `.httpHeader` buffer.
    let headerBlock: [UInt8]
    /// The message body, captured up to the parser's inspect limit — the
    /// `.httpRequestBody` / `.httpResponseBody` buffer.
    let body: [UInt8]
    /// The full body hashed and type-sniffed by the file carver (covers the
    /// whole body, not just the inspect-limited `body`); nil when the
    /// message had no body.
    let file: FileObject?
}

/// Incrementally parses one direction of an HTTP/1.x conversation.
///
/// The *stateless* part — framing a message head and deciding how its body
/// is delimited (RFC 7230 §3.3.3) — is SwiftPacket's `HTTPFramer`; this
/// type owns the *stateful* remainder: accumulating bytes across deliveries,
/// walking chunked bodies, capping the inspected body, and streaming every
/// body through the file carver.
///
/// Fed reassembled bytes (which may arrive split across any number of
/// calls), it returns one completed message at a time, buffering the
/// remainder. It deliberately stops after each completed message so the
/// caller can update correlation state (e.g. pop the request queue) before
/// the next message's body framing is decided — which is what makes
/// HEAD-response framing correct under pipelining.
///
/// Explicitly `Sendable` (rather than relying on inference) so a future
/// non-Sendable member fails here, at the declaration, on every platform —
/// not at `HTTPConnectionAnalyzer`'s use site on one of them.
struct HTTPDirectionParser: Sendable {
    enum Role { case request, response }

    private enum State {
        case head
        case length(remaining: Int)
        case chunkSize
        case chunkData(remaining: Int)
        case chunkDataCRLF
        case trailers
        case untilClose
    }

    private let role: Role
    /// Cap on body bytes retained for detection (the rest is still counted
    /// and hashed, not kept).
    private let bodyInspectLimit: Int
    /// Cap on buffered bytes while waiting for a complete header block;
    /// exceeded means the stream isn't parseable HTTP (bound every stateful
    /// structure).
    private let maxHeadBytes = 1 << 16
    private var bytes: [UInt8] = []
    private var readOffset = 0
    private var state: State = .head
    private var pendingHead: HTTPMessage?
    private var messageBytes = 0
    private var capturedHeaderBlock: [UInt8] = []
    private var capturedBody: [UInt8] = []
    /// Streams the full body through SHA-256/MD5 for the files framework
    /// (independent of the inspect-limited `capturedBody`). Both directions
    /// carve: responses are downloads, request bodies are uploads.
    private var fileHasher = FileHasher()
    private var generator = SystemRandomNumberGenerator()

    private var availableCount: Int { bytes.count - readOffset }

    init(role: Role, bodyInspectLimit: Int = 4096) {
        self.role = role
        self.bodyInspectLimit = bodyInspectLimit
    }

    /// Appends `data` and returns the next completed message, if one
    /// finished. Call repeatedly with empty data to drain pipelined
    /// messages. `requestMethod` is the method of the request this response
    /// answers (front of the pending queue); used only for response HEAD
    /// framing, ignored for requests.
    mutating func consume(_ data: Data, requestMethod: String?) -> CompletedHTTPMessage? {
        if !data.isEmpty {
            bytes.append(contentsOf: data)
        }
        let message = advance(requestMethod: requestMethod)
        compactIfNeeded()
        return message
    }

    /// At connection close, completes an in-progress until-close response
    /// (whose body ends exactly at close).
    mutating func finishAtClose() -> CompletedHTTPMessage? {
        if case .untilClose = state, pendingHead != nil {
            return complete()
        }
        return nil
    }

    /// Discards buffered state after a reassembly gap: the byte stream can
    /// no longer be trusted to be message-aligned.
    mutating func reset() {
        bytes.removeAll()
        readOffset = 0
        state = .head
        pendingHead = nil
        messageBytes = 0
        capturedHeaderBlock.removeAll()
        capturedBody.removeAll()
        fileHasher = FileHasher()
    }

    private mutating func advance(requestMethod: String?) -> CompletedHTTPMessage? {
        while true {
            switch state {
            case .head:
                guard let headerEnd = indexOfCRLFCRLF() else {
                    if availableCount > maxHeadBytes { reset() }
                    return nil
                }
                let headSliceEnd = readOffset + headerEnd + 4
                switch HTTPFramer.parse(Data(bytes[readOffset..<headSliceEnd])) {
                case .incomplete:
                    if availableCount > maxHeadBytes { reset() }
                    return nil
                case .notHTTP:
                    // Unrecognizable start line: give up on this stream.
                    reset()
                    return nil
                case .message(let head):
                    guard head.headerLength >= 4, head.headerLength <= availableCount else {
                        reset()
                        return nil
                    }
                    // The header lines are everything after the start line
                    // (the `.httpHeader` buffer). `headerLength` includes
                    // the terminating CRLFCRLF.
                    let headRange = readOffset..<(readOffset + head.headerLength - 4)
                    if let firstCRLF = firstCRLF(in: bytes[headRange]) {
                        capturedHeaderBlock = Array(bytes[(firstCRLF + 2)..<headRange.upperBound])
                    } else {
                        capturedHeaderBlock = []
                    }
                    consumeFront(head.headerLength)
                    pendingHead = head
                    switch bodyPlan(for: head, requestMethod: requestMethod) {
                    case .none:
                        return complete()
                    case .length(let n):
                        if n < 0 {
                            reset()
                            return nil
                        }
                        if n == 0 { return complete() }
                        state = .length(remaining: n)
                    case .chunked:
                        state = .chunkSize
                    case .untilClose:
                        state = .untilClose
                    }
                }

            case .length(let remaining):
                let take = min(remaining, availableCount)
                if take > 0 { consumeBody(take) }
                let left = remaining - take
                if left == 0 { return complete() }
                state = .length(remaining: left)
                return nil

            case .chunkSize:
                guard let lineEnd = indexOfCRLF() else {
                    if availableCount > maxHeadBytes { reset() }
                    return nil
                }
                let line = String(decoding: bytes[readOffset..<(readOffset + lineEnd)], as: UTF8.self)
                consumeFront(lineEnd + 2)
                let sizeField = (line.split(separator: ";").first.map(String.init) ?? line)
                    .trimmingCharacters(in: .whitespaces)
                guard !sizeField.isEmpty,
                    sizeField.utf8.allSatisfy({
                        (0x30...0x39).contains($0)
                            || (0x41...0x46).contains($0)
                            || (0x61...0x66).contains($0)
                    }),
                    let size = Int(sizeField, radix: 16), size >= 0
                else {
                    reset()
                    return nil
                }
                state = size == 0 ? .trailers : .chunkData(remaining: size)

            case .chunkData(let remaining):
                let take = min(remaining, availableCount)
                if take > 0 { consumeBody(take) }
                let left = remaining - take
                if left > 0 {
                    state = .chunkData(remaining: left)
                    return nil
                }
                state = .chunkDataCRLF

            case .chunkDataCRLF:
                if availableCount < 2 { return nil }
                guard bytes[readOffset] == 13, bytes[readOffset + 1] == 10 else {
                    reset()
                    return nil
                }
                consumeFront(2)  // trailing CRLF after chunk data
                state = .chunkSize

            case .trailers:
                guard let lineEnd = indexOfCRLF() else {
                    if availableCount > maxHeadBytes { reset() }
                    return nil
                }
                let isBlankLine = lineEnd == 0
                consumeFront(lineEnd + 2)
                if isBlankLine { return complete() }
                // Otherwise it was a trailer header; keep reading.

            case .untilClose:
                if availableCount > 0 {
                    consumeBody(availableCount)
                }
                return nil
            }
        }
    }

    /// The body delimiter for `head`. SwiftPacket's framer supplies the
    /// RFC 7230 header-based plan; the two stream-context overrides — a
    /// response to a HEAD request is bodiless regardless of its headers,
    /// and so are 1xx/204/304 even with framing headers present — live
    /// here, because only the correlating stream consumer knows them.
    private func bodyPlan(for head: HTTPMessage, requestMethod: String?) -> HTTPBodyFraming {
        if role == .response {
            if requestMethod?.uppercased() == "HEAD" {
                return .none
            }
            if case let .response(_, status, _) = head.kind,
                (100..<200).contains(status) || status == 204 || status == 304
            {
                return .none
            }
        }
        return head.bodyFraming
    }

    private mutating func complete() -> CompletedHTTPMessage {
        let file = fileHasher.finalize(
            fuid: FileUID.generate(using: &generator),
            source: "HTTP",
            fromClient: role == .request)
        let message = CompletedHTTPMessage(
            head: pendingHead!,
            byteCount: messageBytes,
            headerBlock: capturedHeaderBlock,
            body: capturedBody,
            file: file
        )
        pendingHead = nil
        messageBytes = 0
        capturedHeaderBlock = []
        capturedBody = []
        fileHasher = FileHasher()
        state = .head
        return message
    }

    private mutating func consumeFront(_ count: Int) {
        messageBytes += count
        readOffset += count
    }

    private mutating func compactIfNeeded() {
        if readOffset == bytes.count {
            bytes.removeAll(keepingCapacity: bytes.capacity <= maxHeadBytes)
            readOffset = 0
        } else if readOffset >= 4096 && readOffset * 2 >= bytes.count {
            bytes.removeFirst(readOffset)
            readOffset = 0
        }
    }

    /// Consumes `count` body bytes, retaining up to `bodyInspectLimit` of
    /// them for detection; the full body streams through the file carver.
    private mutating func consumeBody(_ count: Int) {
        let range = readOffset..<(readOffset + count)
        if capturedBody.count < bodyInspectLimit {
            let room = bodyInspectLimit - capturedBody.count
            capturedBody.append(contentsOf: bytes[readOffset..<(readOffset + min(count, room))])
        }
        fileHasher.update(bytes[range])
        consumeFront(count)
    }

    /// The index of the first CR-LF in `slice`, or nil.
    private func firstCRLF(in slice: ArraySlice<UInt8>) -> Int? {
        guard slice.count >= 2 else { return nil }
        var i = slice.startIndex
        let limit = slice.endIndex - 1
        while i < limit {
            if slice[i] == 13, slice[i + 1] == 10 { return i }
            i += 1
        }
        return nil
    }

    /// Offset (relative to `readOffset`) of the first CR-LF in unread bytes.
    private func indexOfCRLF() -> Int? {
        guard availableCount >= 2 else { return nil }
        var i = readOffset
        let limit = bytes.count - 1
        while i < limit {
            if bytes[i] == 13, bytes[i + 1] == 10 { return i - readOffset }
            i += 1
        }
        return nil
    }

    /// Offset (relative to `readOffset`) of the first `\r\n\r\n` in unread bytes.
    private func indexOfCRLFCRLF() -> Int? {
        guard availableCount >= 4 else { return nil }
        var i = readOffset
        let limit = bytes.count - 3
        while i < limit {
            if bytes[i] == 13, bytes[i + 1] == 10, bytes[i + 2] == 13, bytes[i + 3] == 10 {
                return i - readOffset
            }
            i += 1
        }
        return nil
    }
}

/// Per-connection HTTP/1.x analyzer.
///
/// Client→server bytes feed a request parser, server→client bytes feed a
/// response parser, and a FIFO queue pairs each response with the oldest
/// unanswered request (correct for HTTP/1.1, which serves responses in
/// request order, including pipelining). Emits the shared ``Transaction``
/// schema; request and response bodies are carved as ``FileObject``s in
/// both directions (uploads and downloads).
public struct HTTPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [80, 8080, 8000, 8888]

    /// The opening bytes start with an HTTP method token followed by a
    /// space (a request line).
    public static func matchesContent(_ data: Data) -> Bool {
        let methods = [
            "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ",
            "CONNECT ", "TRACE ",
        ]
        let prefix = String(decoding: data.prefix(8), as: UTF8.self)
        return methods.contains { prefix.hasPrefix($0) }
    }

    private struct PendingRequest {
        let method: String
        let target: String
        let host: String?
        let userAgent: String?
        let cookie: String?
        let headerBlock: [UInt8]
        let body: [UInt8]
        let file: FileObject?
        let requestTime: Duration
        let bytes: Int
    }

    private let id: TCPConnectionID
    private var requestParser = HTTPDirectionParser(role: .request)
    private var responseParser = HTTPDirectionParser(role: .response)
    private var pending: [PendingRequest] = []
    private var pendingHeadIndex = 0
    /// Upper bound on unanswered pipelined requests retained per connection.
    private let maxPendingRequests = 1024

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    /// Requests awaiting a response on this connection.
    public var pendingRequestCount: Int { pending.count - pendingHeadIndex }

    private var oldestPending: PendingRequest? {
        pendingHeadIndex < pending.count ? pending[pendingHeadIndex] : nil
    }

    private mutating func popPending() -> PendingRequest? {
        guard pendingHeadIndex < pending.count else { return nil }
        let request = pending[pendingHeadIndex]
        pendingHeadIndex += 1
        if pendingHeadIndex == pending.count {
            pending.removeAll(keepingCapacity: false)
            pendingHeadIndex = 0
        } else if pendingHeadIndex >= 64 && pendingHeadIndex * 2 >= pending.count {
            pending.removeFirst(pendingHeadIndex)
            pendingHeadIndex = 0
        }
        return request
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            ingestRequests(data, at: now)
            return []
        case .data(.serverToClient, let data):
            return ingestResponses(data, at: now)
        case .gap(.clientToServer, _):
            requestParser.reset()
            return []
        case .gap(.serverToClient, _):
            responseParser.reset()
            return []
        case .closed:
            return finish(at: now)
        }
    }

    private mutating func ingestRequests(_ data: Data, at now: Duration) {
        var input = data
        while let message = requestParser.consume(input, requestMethod: nil) {
            input = Data()
            guard case let .request(method, target, _) = message.head.kind else { continue }
            if pendingRequestCount >= maxPendingRequests {
                _ = popPending()
            }
            pending.append(
                PendingRequest(
                    method: method,
                    target: target,
                    host: message.head.header("Host"),
                    userAgent: message.head.header("User-Agent"),
                    cookie: message.head.header("Cookie"),
                    headerBlock: message.headerBlock,
                    body: message.body,
                    file: message.file,
                    requestTime: now,
                    bytes: message.byteCount
                ))
        }
    }

    private mutating func ingestResponses(_ data: Data, at now: Duration) -> [Transaction] {
        var events: [Transaction] = []
        var input = data
        while let message = responseParser.consume(input, requestMethod: oldestPending?.method) {
            input = Data()
            if let event = pairResponse(message, at: now) {
                events.append(event)
            }
        }
        return events
    }

    private mutating func finish(at now: Duration) -> [Transaction] {
        var events: [Transaction] = []
        if let message = responseParser.finishAtClose(),
            let event = pairResponse(message, at: now)
        {
            events.append(event)
        }
        for request in pending[pendingHeadIndex...] {
            var event = Transaction(
                type: "http",
                transport: .tcp,
                client: id.client,
                server: id.server,
                start: request.requestTime,
                latency: nil,
                status: .unanswered,
                query: "\(request.method) \(request.target)",
                response: nil,
                bytesOut: request.bytes,
                bytesIn: 0,
                buffers: buffers(for: request)
            )
            event.files = [request.file].compactMap { $0 }
            events.append(event)
        }
        pending.removeAll()
        pendingHeadIndex = 0
        return events
    }

    /// Detection buffers derived from a request.
    private func buffers(for request: PendingRequest) -> [TransactionField: [UInt8]] {
        var buffers: [TransactionField: [UInt8]] = [
            .httpMethod: Array(request.method.utf8),
            .httpUri: Array(request.target.utf8),
        ]
        if let host = request.host { buffers[.httpHost] = Array(host.utf8) }
        if let userAgent = request.userAgent { buffers[.httpUserAgent] = Array(userAgent.utf8) }
        if let cookie = request.cookie { buffers[.httpCookie] = Array(cookie.utf8) }
        if !request.headerBlock.isEmpty { buffers[.httpHeader] = request.headerBlock }
        if !request.body.isEmpty { buffers[.httpRequestBody] = request.body }
        return buffers
    }

    private mutating func pairResponse(
        _ message: CompletedHTTPMessage,
        at now: Duration
    ) -> Transaction? {
        guard case let .response(_, status, reason) = message.head.kind else { return nil }
        // Interim 1xx responses (100 Continue, 102 Processing, 103 Early
        // Hints) precede the final response for the same request; do not pop
        // the pending request queue. (101 Switching Protocols terminates the
        // HTTP/1.1 exchange and pairs normally.)
        if (100..<200).contains(status), status != 101 {
            return nil
        }

        let responseText = reason.isEmpty ? "\(status)" : "\(status) \(reason)"

        guard let request = popPending() else {
            var buffers: [TransactionField: [UInt8]] = [
                .httpStatus: Array("\(status)".utf8)
            ]
            if !message.body.isEmpty { buffers[.httpResponseBody] = message.body }
            var event = Transaction(
                type: "http",
                transport: .tcp,
                client: id.client,
                server: id.server,
                start: now,
                latency: nil,
                status: .unmatched,
                query: nil,
                response: responseText,
                bytesOut: 0,
                bytesIn: message.byteCount,
                buffers: buffers
            )
            event.files = [message.file].compactMap { $0 }
            return event
        }

        var buffers = buffers(for: request)
        buffers[.httpStatus] = Array("\(status)".utf8)
        if !message.body.isEmpty { buffers[.httpResponseBody] = message.body }
        var event = Transaction(
            type: "http",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: request.requestTime,
            latency: now - request.requestTime,
            status: status >= 400 ? .error : .ok,
            query: "\(request.method) \(request.target)",
            response: responseText,
            bytesOut: request.bytes,
            bytesIn: message.byteCount,
            buffers: buffers
        )
        event.files = [request.file, message.file].compactMap { $0 }
        return event
    }
}
