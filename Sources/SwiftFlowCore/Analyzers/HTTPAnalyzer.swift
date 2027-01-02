import Foundation
import SwiftPacketCore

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
    /// message had no body, or part of it is missing.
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
        /// At a chunk-size line (or the final chunk and its trailers).
        case chunkStart
        case chunkData(remaining: Int)
        /// At the CRLF that ends a chunk's data.
        case chunkEnd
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
    /// Longest final chunk the framer accepts: size line plus trailers.
    private let maxFinalChunkBytes = HTTPChunkFramer.maximumSizeLineBytes + 16_384 + 2
    private var bytes: [UInt8] = []
    private var readOffset = 0
    private var headProgress = HTTPFramer.HeadProgress()
    private var state: State = .head
    /// The head of the message whose body is still arriving.
    private(set) var pendingHead: HTTPMessage?
    private(set) var messageBytes = 0
    /// Whether part of the current body was lost, so it has no valid hash.
    private var bodyIsIncomplete = false
    /// Set after a gap that may have ended anywhere: the next message starts
    /// at the first bytes that look like one.
    private var isResyncing = false
    private(set) var capturedHeaderBlock: [UInt8] = []
    private(set) var capturedBody: [UInt8] = []
    private let fileOptions: FileOptions
    /// Streams the full body through SHA-256/MD5 for the files framework
    /// (independent of the inspect-limited `capturedBody`). Both directions
    /// carve: responses are downloads, request bodies are uploads. Created
    /// with the first body byte, since most messages have none.
    private var fileHasher: FileHasher?

    private var availableCount: Int { bytes.count - readOffset }
    /// What follows the messages so far.
    var unread: Data { Data(bytes[readOffset...]) }

    init(role: Role, fileOptions: FileOptions, bodyInspectLimit: Int = 4096) {
        self.role = role
        self.fileOptions = fileOptions
        self.bodyInspectLimit = bodyInspectLimit
    }

    /// Appends `data` and returns the next completed message, if one
    /// finished. Call repeatedly with empty data to drain pipelined
    /// messages. `requestMethod` is the method of the request this response
    /// answers (front of the pending queue); used only for response HEAD
    /// framing, ignored for requests.
    mutating func consume(_ data: Data, requestMethod: String?) -> CompletedHTTPMessage? {
        let rest = takeBody(from: data)
        if !rest.isEmpty {
            let start = bytes.count
            bytes.append(contentsOf: rest)
            if isResyncing { resync(deliveryStart: start) }
        }
        let message = advance(requestMethod: requestMethod)
        compactIfNeeded()
        return message
    }

    /// At connection close, completes the message still in progress: whole if
    /// its body ends at close, otherwise cut short.
    mutating func finishAtClose() -> CompletedHTTPMessage? {
        guard pendingHead != nil else { return nil }
        switch state {
        case .untilClose: break
        case .length(let remaining), .chunkData(let remaining): lose(remaining)
        default: lose(0)
        }
        return complete()
    }

    /// Accounts for `length` bytes lost to a reassembly gap. A gap within a
    /// body whose length is known leaves the stream aligned; after any other,
    /// the next message has to be found again. Returns the message that the
    /// gap ended, if its head had arrived.
    mutating func skipGap(_ length: Int) -> CompletedHTTPMessage? {
        if availableCount == 0 {
            switch state {
            case .length(let remaining) where length < remaining:
                state = .length(remaining: remaining - length)
                lose(length)
                return nil
            case .length(let remaining) where length == remaining:
                lose(length)
                return complete()
            case .chunkData(let remaining) where length <= remaining:
                state = .chunkData(remaining: remaining - length)
                lose(length)
                return nil
            case .untilClose:
                lose(length)
                return nil
            default:
                break
            }
        }
        var message: CompletedHTTPMessage?
        if pendingHead != nil {
            if case .length(let remaining) = state { lose(remaining) } else { lose(0) }
            message = complete()
        }
        reset()
        isResyncing = true
        return message
    }

    private mutating func lose(_ count: Int) {
        bodyIsIncomplete = true
        if fileHasher == nil { fileHasher = FileHasher(fileOptions: fileOptions) }
        fileHasher?.lose(count)
    }

    /// Gives up on the body of the current message, whose sender never sent
    /// it, and expects a new message next.
    mutating func abandonBody() {
        reset()
    }

    /// Drops buffered bytes up to the first that look like the start of a
    /// message. `deliveryStart` is where the newest delivery begins; a request
    /// can follow the lost bytes directly, without a line break.
    private mutating func resync(deliveryStart: Int) {
        func startsMessage(at index: Int) -> Bool {
            let window = bytes[index...].prefix(16)
            guard role == .response else { return HTTPConnectionAnalyzer.matchesContent(Data(window)) }
            // "HTTP/1.1 200"
            let start = window.startIndex
            return window.count >= 12 && window.starts(with: "HTTP/1.".utf8)
                && window[start + 8] == 0x20
                && window[(start + 9)..<(start + 12)].allSatisfy { (0x30...0x39).contains($0) }
        }
        let found = (readOffset..<bytes.count).first { index in
            let isCandidate =
                role == .response
                ? bytes[index] == 0x48
                : index == deliveryStart || index == readOffset || bytes[index - 1] == 10
            return isCandidate && startsMessage(at: index)
        }
        if let found {
            readOffset = found
            isResyncing = false
        } else {
            // A start may be split across deliveries.
            readOffset = max(readOffset, bytes.count - 16)
        }
        headProgress = HTTPFramer.HeadProgress()
    }

    /// Discards buffered state once the byte stream can no longer be trusted
    /// to be message-aligned.
    mutating func reset() {
        bytes.removeAll()
        readOffset = 0
        headProgress = HTTPFramer.HeadProgress()
        state = .head
        pendingHead = nil
        messageBytes = 0
        capturedHeaderBlock.removeAll()
        capturedBody.removeAll()
        fileHasher = nil
        bodyIsIncomplete = false
        isResyncing = false
    }

    private mutating func advance(requestMethod: String?) -> CompletedHTTPMessage? {
        while true {
            switch state {
            case .head:
                guard !isResyncing else { return nil }
                // An empty line before a message is ignored (RFC 9112 §2.2).
                while readOffset < bytes.count,
                    bytes[readOffset] == 13 || bytes[readOffset] == 10
                {
                    readOffset += 1
                }
                let result = bytes.withUnsafeBytes { buffer in
                    HTTPFramer.parse(UnsafeRawBufferPointer(rebasing: buffer[readOffset...]), resuming: &headProgress)
                }
                switch result {
                case .incomplete:
                    if availableCount > maxHeadBytes { reset() }
                    return nil
                case .notHTTP:
                    // Unrecognizable start line: give up on this stream.
                    reset()
                    return nil
                case .message(let head):
                    headProgress = HTTPFramer.HeadProgress()
                    guard head.headerLength >= 4, head.headerLength <= availableCount else {
                        reset()
                        return nil
                    }
                    // SwiftPacket 0.4 exposes `rawHeaderBlock` directly (header
                    // lines only, excluding start line and terminating CRLFCRLF).
                    capturedHeaderBlock = Array(head.rawHeaderBlock)
                    consumeFront(head.headerLength)
                    pendingHead = head
                    if role == .response, head.opensTunnel(forRequestMethod: requestMethod) {
                        return complete()
                    }
                    let framing = head.bodyFraming(
                        forRequestMethod: role == .response ? requestMethod : nil)
                    switch framing {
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
                        state = .chunkStart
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

            case .chunkStart:
                guard availableCount > 0 else { return nil }
                switch HTTPChunkFramer.parseSizeLine(bytes[readOffset...]) {
                case .incomplete:
                    return nil
                case .malformed:
                    reset()
                    return nil
                case .size(0, _):
                    let window = min(availableCount, maxFinalChunkBytes)
                    switch HTTPChunkFramer.parseChunk(
                        Data(bytes[readOffset..<(readOffset + window)]))
                    {
                    case .incomplete:
                        if availableCount > maxFinalChunkBytes { reset() }
                        return nil
                    case let .finalChunk(_, consumed):
                        consumeFront(consumed)
                        return complete()
                    case .malformed, .chunk:
                        reset()
                        return nil
                    }
                case let .size(size, lineLength):
                    consumeFront(lineLength)
                    state = .chunkData(remaining: size)
                }

            case .chunkData(let remaining):
                let take = min(remaining, availableCount)
                if take > 0 { consumeBody(take) }
                guard take == remaining else {
                    state = .chunkData(remaining: remaining - take)
                    return nil
                }
                state = .chunkEnd

            case .chunkEnd:
                guard availableCount >= 2 else { return nil }
                guard bytes[readOffset] == 13, bytes[readOffset + 1] == 10 else {
                    reset()
                    return nil
                }
                consumeFront(2)
                state = .chunkStart

            case .untilClose:
                if availableCount > 0 {
                    consumeBody(availableCount)
                }
                return nil
            }
        }
    }

    private mutating func complete() -> CompletedHTTPMessage {
        let file = fileHasher?.finalize(source: "HTTP", fromClient: role == .request)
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
        fileHasher = nil
        bodyIsIncomplete = false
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

    /// Consumes `count` buffered body bytes.
    private mutating func consumeBody(_ count: Int) {
        bytes[readOffset..<(readOffset + count)].withUnsafeBytes { note(body: $0) }
        consumeFront(count)
    }

    /// Retains the inspected part of the body, up to the first missing byte, and
    /// hashes all of it.
    private mutating func note(body: UnsafeRawBufferPointer) {
        if !bodyIsIncomplete, capturedBody.count < bodyInspectLimit {
            capturedBody.append(contentsOf: body.prefix(bodyInspectLimit - capturedBody.count))
        }
        if fileHasher == nil { fileHasher = FileHasher(fileOptions: fileOptions) }
        fileHasher?.update(body)
    }

    /// Consumes the body bytes at the front of a delivery straight from it,
    /// without buffering them, and returns the rest. Body bytes are retained
    /// for detection up to `bodyInspectLimit`; all of them stream through the
    /// file carver.
    private mutating func takeBody(from data: Data) -> Data {
        guard availableCount == 0, !data.isEmpty else { return data }
        let count: Int
        switch state {
        case .length(let remaining):
            count = min(remaining, data.count)
            state = .length(remaining: remaining - count)
        case .chunkData(let remaining):
            count = min(remaining, data.count)
            state = .chunkData(remaining: remaining - count)
        case .untilClose:
            count = data.count
        case .head, .chunkStart, .chunkEnd:
            return data
        }
        data.prefix(count).withUnsafeBytes { note(body: $0) }
        messageBytes += count
        return data.dropFirst(count)
    }
}

extension HTTPMessage {
    /// Whether this response ends HTTP on its connection: a protocol switch,
    /// or the success of a CONNECT (which has no body, RFC 9110 §9.3.6).
    func opensTunnel(forRequestMethod method: String?) -> Bool {
        guard case let .response(_, status, _) = kind else { return false }
        return status == 101 || (method == "CONNECT" && (200..<300).contains(status))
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
///
/// A connection that opens with the HTTP/2 preface is handed to
/// ``HTTP2ConnectionAnalyzer``, whose transactions are of type `"http2"`.
public struct HTTPConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer, TunnelingAnalyzer {
    public static let defaultPorts: [UInt16] = [80, 8080, 8000, 8888]

    /// The opening bytes start with an HTTP method token followed by a
    /// space (a request line).
    public static func matchesContent(_ data: Data) -> Bool {
        switch data.first {
        case UInt8(ascii: "G"): data.hasPrefix("GET ")
        case UInt8(ascii: "P"):
            data.hasPrefix("POST ") || data.hasPrefix("PUT ") || data.hasPrefix("PATCH ")
        case UInt8(ascii: "H"): data.hasPrefix("HEAD ")
        case UInt8(ascii: "D"): data.hasPrefix("DELETE ")
        case UInt8(ascii: "O"): data.hasPrefix("OPTIONS ")
        case UInt8(ascii: "C"): data.hasPrefix("CONNECT ")
        case UInt8(ascii: "T"): data.hasPrefix("TRACE ")
        default: false
        }
    }

    /// Redis also has a `GET`, so the version must follow.
    public static func claims(_ data: Data) -> Bool {
        guard matchesContent(data), let end = data.firstIndex(of: 0x0D) else { return false }
        return data[..<end].dropLast().suffix(8).elementsEqual(" HTTP/1.".utf8)
    }

    private struct PendingRequest {
        let method: String
        let target: String
        let host: String?
        let userAgent: String?
        let cookie: String?
        let ja4h: String?
        let anomalies: [String]
        let headerBlock: [UInt8]
        let body: [UInt8]
        var file: FileObject?
        let requestTime: Duration
        let bytes: Int
        var details: ProtocolDetails
        /// Nil for most requests.
        var tokens: HTTPLogins.Tokens?
        /// Whether a gap in the server's bytes may have swallowed the response.
        var mayHaveLostResponse = false
    }

    private let id: TCPConnectionID
    private let fileOptions: FileOptions
    /// What was delivered before the client's first bytes told HTTP/1.x and
    /// HTTP/2 apart, or `nil` once they did.
    private var opening: [(event: ConnectionStreamEvent, at: Duration)]? = []
    private var clientOpening = Data()
    private var openingBytes = 0
    private var serverHasOpened = false
    private static let maxOpeningBytes = 65_536
    private var http2: HTTP2ConnectionAnalyzer?
    private var requestParser: HTTPDirectionParser
    private var responseParser: HTTPDirectionParser
    private var pending: [PendingRequest] = []
    private var pendingHeadIndex = 0
    /// Upper bound on unanswered pipelined requests retained per connection.
    private let maxPendingRequests = 1024
    /// Set once the connection stops carrying HTTP (a WebSocket upgrade, a
    /// CONNECT tunnel). Later bytes belong to another protocol.
    private var tunneled = false
    /// What a proxy connected.
    private var opened: OpenedTunnel?
    /// What the client sends after a CONNECT. The answer decides to whom it belongs.
    private var held: Data?
    private static let maxHeldBytes = 65_536
    /// What it carries instead, if that is a WebSocket.
    /// An array, as the record is large and few connections have one.
    private var sockets: [WebSocketRecord] = []
    /// When the request whose body is still arriving was first seen.
    private var requestInProgressSince: Duration?
    /// The interim answers to it.
    private var interim: [String] = []
    /// Whether that request already got its final response.
    private var requestInProgressIsAnswered = false
    /// The NTLM logins of this connection, once there is one.
    private var logins: HTTPLogins?
    private var endedLogins: [Transaction] = []

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, fileOptions: true)
    }

    /// Creates an analyzer that treats files as `fileOptions` says.
    public init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.id = connection
        self.fileOptions = fileOptions
        self.requestParser = HTTPDirectionParser(role: .request, fileOptions: fileOptions)
        self.responseParser = HTTPDirectionParser(role: .response, fileOptions: fileOptions)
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

    public var connectionDetails: ProtocolDetails {
        mutating get { http2?.connectionDetails ?? ProtocolDetails() }
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        if opening != nil { return open(with: event, at: now) }
        if let transactions = http2?.handle(event, at: now) { return transactions }
        return handleHTTP1(event, at: now)
    }

    /// Chooses the version by the client's first bytes. An HTTP/2 server may
    /// send its settings before them, a frame whose first byte is zero.
    private mutating func open(
        with event: ConnectionStreamEvent, at now: Duration
    ) -> [Transaction] {
        let preface = HTTP2.connectionPreface
        var isHTTP2 = false
        if case .data(let direction, let data) = event {
            if direction == .clientToServer {
                clientOpening.append(data.prefix(preface.count - clientOpening.count))
            }
            openingBytes += data.count
            let isHTTP1Response =
                direction == .serverToClient && !serverHasOpened && data.first != 0
            if direction == .serverToClient { serverHasOpened = true }
            if preface.starts(with: clientOpening), !isHTTP1Response,
                openingBytes <= Self.maxOpeningBytes
            {
                isHTTP2 = clientOpening.count == preface.count
                if !isHTTP2 {
                    opening?.append((event, now))
                    return []
                }
            }
        }
        let held = opening ?? []
        opening = nil
        clientOpening = Data()
        if isHTTP2 { http2 = HTTP2ConnectionAnalyzer(connection: id, fileOptions: fileOptions) }
        guard !held.isEmpty else { return handle(event, at: now) }
        var transactions: [Transaction] = []
        for (event, at) in held { transactions += handle(event, at: at) }
        return transactions + handle(event, at: now)
    }

    private mutating func handleHTTP1(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(let direction, let data) where tunneled:
            if !sockets.isEmpty { sockets[0].receive(data, fromServer: direction == .serverToClient) }
            return []
        case .gap(let direction, _) where tunneled:
            if !sockets.isEmpty { sockets[0].lose(fromServer: direction == .serverToClient) }
            return []
        case .data(.clientToServer, let data):
            return ingestRequests(data, at: now)
        case .data(.serverToClient, let data):
            return ingestResponses(data, at: now)
        case .gap(.clientToServer, let length):
            held = nil
            if let message = requestParser.skipGap(length) {
                return enqueue(message, at: now)
            }
            return []
        case .gap(.serverToClient, let length):
            let wasInBody = responseParser.pendingHead != nil
            var events: [Transaction] = []
            if let message = responseParser.skipGap(length) {
                if let event = pairResponse(message, at: now) { events.append(event) }
            } else if !wasInBody {
                for index in pending.indices { pending[index].mayHaveLostResponse = true }
            }
            return events
        case .closed:
            return finish(at: now)
        }
    }

    private mutating func ingestRequests(_ data: Data, at now: Duration) -> [Transaction] {
        if let held {
            self.held = held + data
            return held.count + data.count > Self.maxHeldBytes ? release(at: now) : []
        }
        // A client told not to send its body (a final response to `Expect:
        // 100-continue`) goes on to its next request.
        if requestInProgressIsAnswered, requestParser.capturedBody.isEmpty,
            requestParser.pendingHead?.header("Expect") != nil,
            Self.matchesContent(data)
        {
            requestParser.abandonBody()
            requestInProgressIsAnswered = false
        }
        var events: [Transaction] = []
        var input = data
        while let message = requestParser.consume(input, requestMethod: nil) {
            input = Data()
            events += enqueue(message, at: now)
            if case .request("CONNECT", _, _) = message.head.kind {
                held = requestParser.unread
                requestParser.reset()
                break
            }
        }
        if requestParser.pendingHead == nil {
            requestInProgressSince = nil
        } else if requestInProgressSince == nil {
            requestInProgressSince = now
        }
        return events
    }

    /// Reads what the client sent after a CONNECT as further requests.
    private mutating func release(at now: Duration) -> [Transaction] {
        guard let bytes = held else { return [] }
        held = nil
        return bytes.isEmpty ? [] : ingestRequests(bytes, at: now)
    }

    /// Queues a completed request for its response. Returns the requests whose
    /// responses were lost: a client that sends another request after a gap has
    /// had its earlier answers.
    private mutating func enqueue(_ message: CompletedHTTPMessage, at now: Duration)
        -> [Transaction]
    {
        requestInProgressSince = nil
        guard !requestInProgressIsAnswered else {
            requestInProgressIsAnswered = false
            return []
        }
        guard
            var request = makeRequest(
                message.head, headerBlock: message.headerBlock, body: message.body,
                file: message.file, bytes: message.byteCount, at: now)
        else { return [] }
        request.details.add("interim", interim)
        interim = []
        var lost: [Transaction] = []
        while oldestPending?.mayHaveLostResponse == true, let request = popPending() {
            lost.append(unanswered(request))
        }
        if pendingRequestCount >= maxPendingRequests, let oldest = popPending() {
            lost.append(unanswered(oldest))
        }
        pending.append(request)
        return lost
    }

    private func makeRequest(
        _ head: HTTPMessage, headerBlock: [UInt8], body: [UInt8], file: FileObject?, bytes: Int,
        at time: Duration
    ) -> PendingRequest? {
        guard case let .request(method, target, version) = head.kind else { return nil }
        // One pass, looking only at names of the right length: comparing every
        // name with each of these costs more than the rest of the request.
        var host: String?
        var userAgent: String?
        var cookie: String?
        var tokens: HTTPLogins.Tokens?
        for header in head.headers {
            switch header.name.utf8.count {
            case 4 where host == nil && header.isNamed("host"): host = header.value
            case 6 where header.isNamed("cookie"):
                cookie = cookie.map { "\($0); \(header.value)" } ?? header.value
            case 10 where userAgent == nil && header.isNamed("user-agent"):
                userAgent = header.value
            case 13 where header.isNamed("authorization"):
                if let token = HTTPLogins.token(header.value) { tokens = .init(server: token, proxy: tokens?.proxy) }
            case 19 where header.isNamed("proxy-authorization"):
                if let token = HTTPLogins.token(header.value) { tokens = .init(server: tokens?.server, proxy: token) }
            default: break
            }
        }
        var details = ProtocolDetails()
        if version != "HTTP/1.1" { details.add("version", version) }
        details.add(requestHeaders: head.headers)
        return PendingRequest(
            method: method,
            target: target,
            host: host,
            userAgent: userAgent,
            cookie: cookie,
            ja4h: head.ja4h,
            anomalies: Self.anomalyLabels(head.anomalies),
            headerBlock: headerBlock,
            body: body,
            file: file,
            requestTime: time,
            bytes: bytes,
            details: details,
            tokens: tokens)
    }

    /// Follows the NTLM logins in a request and its answer.
    private mutating func noteLogin(_ request: PendingRequest, _ status: Int?, _ answer: [HTTPHeader], at now: Duration) {
        guard let tokens = request.tokens else { return }
        if logins == nil { logins = HTTPLogins(id) }
        endedLogins += logins!.note(tokens, sentAt: request.requestTime, status: status, answer: answer, at: now)
    }

    private mutating func takeEndedLogins() -> [Transaction] {
        defer { if !endedLogins.isEmpty { endedLogins = [] } }
        return endedLogins
    }

    /// The request whose body is still arriving, as far as it got.
    private func requestInProgress() -> PendingRequest? {
        guard !requestInProgressIsAnswered, let head = requestParser.pendingHead,
            let since = requestInProgressSince
        else { return nil }
        return makeRequest(
            head, headerBlock: requestParser.capturedHeaderBlock, body: requestParser.capturedBody,
            file: nil, bytes: requestParser.messageBytes, at: since)
    }

    /// The method of the request the next response answers.
    private var methodAwaitingResponse: String? {
        if let oldestPending { return oldestPending.method }
        guard !requestInProgressIsAnswered,
            case let .request(method, _, _)? = requestParser.pendingHead?.kind
        else { return nil }
        return method
    }

    private mutating func ingestResponses(_ data: Data, at now: Duration) -> [Transaction] {
        var events: [Transaction] = []
        var input = data
        while let message = responseParser.consume(input, requestMethod: methodAwaitingResponse) {
            input = Data()
            let opensTunnel = message.head.opensTunnel(forRequestMethod: methodAwaitingResponse)
            let event = pairResponse(message, at: now)
            if let event {
                events.append(event)
                if let tracker = event.trackerTransaction(answer: message) { events.append(tracker) }
            }
            if !endedLogins.isEmpty { events += takeEndedLogins() }
            if opensTunnel {
                tunneled = true
                if message.head.header("Upgrade")?.lowercased() == "websocket", let event {
                    var socket = WebSocketRecord(opening: event, answer: message.head.headers, at: now)
                    // Frames may share the segment of the answer.
                    socket.receive(responseParser.unread, fromServer: true)
                    socket.receive(requestParser.unread, fromServer: false)
                    sockets = [socket]
                } else if let event, event.mayOpenTunnel {
                    opened = openedTunnel(to: event.bufferText(.httpUri) ?? "")
                }
                requestParser.reset()
                responseParser.reset()
                break
            }
            if held != nil, methodAwaitingResponse != "CONNECT" { events += release(at: now) }
        }
        return events
    }

    /// The connection that a CONNECT asked for, such as `mail.example.test:993`.
    private func openedTunnel(to target: String) -> OpenedTunnel {
        var tunnel = OpenedTunnel(port: target.split(separator: ":").last.flatMap { UInt16($0.prefix { $0 != " " }) })
        // The first bytes may share the segment of the head.
        if let held, !held.isEmpty { tunnel.rest.append(.data(.clientToServer, held)) }
        if !responseParser.unread.isEmpty { tunnel.rest.append(.data(.serverToClient, responseParser.unread)) }
        return tunnel
    }

    func openedTunnel(at now: Duration) -> OpenedTunnel? {
        guard var tunnel = opened else { return nil }
        var rest = self
        rest.requestInProgressSince = nil
        tunnel.ended = rest.finish(at: now)
        return tunnel
    }

    private mutating func finish(at now: Duration) -> [Transaction] {
        var events: [Transaction] = []
        for socket in sockets { events.append(socket.transaction(at: now)) }
        sockets = []
        if let message = responseParser.finishAtClose(),
            let event = pairResponse(message, at: now)
        {
            events.append(event)
            if let tracker = event.trackerTransaction(answer: message) { events.append(tracker) }
        }
        // Most connections end with nothing open, and a request is large to copy.
        if pendingHeadIndex < pending.count {
            for request in pending[pendingHeadIndex...] {
                let event = unanswered(request)
                events += [event, event.trackerTransaction(answer: nil)].compactMap { $0 }
            }
        }
        for request in pending.dropFirst(pendingHeadIndex) where request.tokens != nil { noteLogin(request, nil, [], at: now) }
        if requestInProgressSince != nil, var request = requestInProgress() {
            request.file = requestParser.finishAtClose()?.file
            events.append(unanswered(request))
        }
        if let logins {
            var logins = logins
            events += takeEndedLogins() + logins.finish()
            self.logins = nil
        }
        pending.removeAll()
        pendingHeadIndex = 0
        return events
    }

    private func unanswered(_ request: PendingRequest) -> Transaction {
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
            buffers: buffers(for: request),
            details: request.details
        )
        event.files = [request.file].compactMap { $0 }
        event.noteOCSP(method: request.method, path: request.target)
        return event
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
        if let ja4h = request.ja4h { buffers[.httpJa4h] = Array(ja4h.utf8) }
        if !request.anomalies.isEmpty {
            buffers[.httpAnomalies] = Array(request.anomalies.joined(separator: ",").utf8)
        }
        if !request.headerBlock.isEmpty { buffers[.httpHeader] = request.headerBlock }
        if !request.body.isEmpty { buffers[.httpRequestBody] = request.body }
        return buffers
    }

    private static func anomalyLabels(_ anomalies: HTTPFramingAnomalies) -> [String] {
        guard !anomalies.isEmpty else { return [] }
        var labels: [String] = []
        if anomalies.contains(.conflictingContentLengthAndTransferEncoding) {
            labels.append("cl_te_conflict")
        }
        if anomalies.contains(.multipleDifferentContentLengths) {
            labels.append("conflicting_content_length")
        }
        if anomalies.contains(.duplicateContentLength) {
            labels.append("duplicate_content_length")
        }
        if anomalies.contains(.invalidContentLength) {
            labels.append("invalid_content_length")
        }
        if anomalies.contains(.bareLineFeed) {
            labels.append("bare_lf")
        }
        if anomalies.contains(.obsoleteLineFolding) {
            labels.append("obs_fold")
        }
        return labels
    }

    private mutating func pairResponse(
        _ message: CompletedHTTPMessage,
        at now: Duration
    ) -> Transaction? {
        guard case let .response(version, status, reason) = message.head.kind else { return nil }
        // Interim 1xx responses (100 Continue, 102 Processing, 103 Early
        // Hints) precede the final response for the same request; do not pop
        // the pending request queue. (101 Switching Protocols terminates the
        // HTTP/1.1 exchange and pairs normally.)
        if (100..<200).contains(status), status != 101 {
            if pendingHeadIndex < pending.count {
                pending[pendingHeadIndex].details.add("interim", "\(status)")
            } else if requestInProgressSince != nil {
                interim.append("\(status)")
            }
            return nil
        }

        let responseText = reason.isEmpty ? "\(status)" : "\(status) \(reason)"
        let responseAnomalies = Self.anomalyLabels(message.head.anomalies)

        var answered = popPending()
        if answered == nil, let inProgress = requestInProgress() {
            // Servers may answer before the request's body is complete.
            answered = inProgress
            requestInProgressIsAnswered = true
            answered?.details.add("interim", interim)
            answered?.details.add("stream", "early-answer")
            interim = []
        }
        if let answered { noteLogin(answered, status, message.head.headers, at: now) }
        var details = answered?.details ?? ProtocolDetails()
        details.add(responseHeaders: message.head.headers)
        guard let request = answered else {
            var buffers: [TransactionField: [UInt8]] = [
                .httpStatus: Array("\(status)".utf8), .httpVersion: Array(version.utf8),
            ]
            if !responseAnomalies.isEmpty {
                buffers[.httpAnomalies] = Array(responseAnomalies.joined(separator: ",").utf8)
            }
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
                buffers: buffers,
                details: details
            )
            event.files = [message.file].compactMap { $0 }
            event.noteOCSP(method: nil, path: nil)
            return event
        }

        var buffers = buffers(for: request)
        buffers[.httpStatus] = Array("\(status)".utf8)
        buffers[.httpVersion] = Array(version.utf8)
        if !responseAnomalies.isEmpty {
            var merged = request.anomalies
            for label in responseAnomalies where !merged.contains(label) {
                merged.append(label)
            }
            buffers[.httpAnomalies] = Array(merged.joined(separator: ",").utf8)
        }
        if !message.body.isEmpty { buffers[.httpResponseBody] = message.body }
        var event = Transaction(
            type: "http",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: request.requestTime,
            latency: max(.zero, now - request.requestTime),
            status: status >= 400 ? .error : .ok,
            query: "\(request.method) \(request.target)",
            response: responseText,
            bytesOut: request.bytes,
            bytesIn: message.byteCount,
            buffers: buffers,
            details: details
        )
        event.files = [request.file, message.file].compactMap { $0 }
        event.noteOCSP(method: request.method, path: request.target)
        return event
    }
}
