import Foundation
import SwiftPacketCore

/// Per-direction HTTP/2 binary frame + HPACK dynamic-table parser (RFC 9113 / RFC 7541).
struct HTTP2DirectionParser: Sendable {
    enum Event: Sendable {
        case headers(streamID: UInt32, headers: [HTTPHeader], endStream: Bool, wireBytes: Int)
        case data(streamID: UInt32, payload: Data, endStream: Bool, wireBytes: Int)
        case rstStream(streamID: UInt32, errorCode: UInt32)
        /// A request the server makes on the client's behalf.
        case pushPromise(streamID: UInt32, headers: [HTTPHeader])
        /// Limits this side announced. They bind what the *peer* sends, so
        /// they apply to the opposite direction's parser.
        case settings(headerTableSize: Int?, maxFrameSize: Int?)
    }

    private struct PendingHeaderBlock: Sendable {
        let streamID: UInt32
        let endStream: Bool
        /// Set when the block belongs to a PUSH_PROMISE.
        let promisedStreamID: UInt32?
        var block: Data
        var wireBytes: Int
    }

    private let isClient: Bool
    private var prefaceChecked = false
    private var buffer = ByteQueue()
    private var dynamicTable = HPACKDynamicTable(maxSize: 4096)
    private var maxFrameSize = HTTP2.defaultMaxFrameSize
    private var pendingHeaders: PendingHeaderBlock?
    private let maxBufferBytes = 4 * 1024 * 1024
    private let maxHeaderBlockBytes = 256 * 1024
    /// Set once frame alignment or header-compression state is lost. Neither
    /// can be recovered within a connection, and guessing would misreport
    /// every later request.
    private var failed = false

    init(isClient: Bool) {
        self.isClient = isClient
    }

    mutating func consume(_ data: Data) -> [Event] {
        guard !failed else { return [] }
        buffer.append(data)
        if buffer.count > maxBufferBytes {
            fail()
            return []
        }

        if isClient && !prefaceChecked {
            let preface = HTTP2.connectionPreface
            guard buffer.count >= preface.count else { return [] }
            if buffer.unread.prefix(preface.count).elementsEqual(preface) {
                buffer.removeFirst(preface.count)
            }
            prefaceChecked = true
        }

        var events: [Event] = []
        while !failed, buffer.count >= 9 {
            switch HTTP2Framer.parseFrame(buffer.unread, maximumFrameSize: maxFrameSize) {
            case .incomplete:
                return events
            case .malformed:
                fail()
            case let .frame(frame, consumed):
                buffer.removeFirst(consumed)
                processFrame(frame, wireBytes: consumed, into: &events)
            }
        }
        return events
    }

    /// Stops parsing this direction for good.
    mutating func fail() {
        failed = true
        buffer.removeAll()
        pendingHeaders = nil
    }

    /// Applies limits announced by the peer. Only increases matter: an
    /// encoder that shrinks its table says so in its next header block, and
    /// blocks sent before it saw the new limit still use the old one.
    mutating func applyPeerSettings(headerTableSize: Int?, maxFrameSize: Int?) {
        if let headerTableSize, headerTableSize > dynamicTable.protocolMaxSize {
            dynamicTable.protocolMaxSize = headerTableSize
        }
        if let maxFrameSize { self.maxFrameSize = max(self.maxFrameSize, maxFrameSize) }
    }

    /// Decodes a complete header block, or gives the direction up: a block
    /// that was not decoded leaves the dynamic table out of step.
    private mutating func appendHeaders(
        _ header: PendingHeaderBlock, to events: inout [Event]
    ) {
        guard let decoded = try? HPACKDecoder.decode(header.block, dynamicTable: &dynamicTable) else {
            fail()
            return
        }
        if let promised = header.promisedStreamID {
            events.append(.pushPromise(streamID: promised, headers: decoded))
        } else {
            events.append(
                .headers(
                    streamID: header.streamID, headers: decoded, endStream: header.endStream,
                    wireBytes: header.wireBytes))
        }
    }

    private mutating func processFrame(
        _ frame: HTTP2Frame, wireBytes: Int, into events: inout [Event]
    ) {
        let header = frame.header
        switch header.type {
        case .settings:
            // RFC 9113 §6.5: each setting is 6 bytes (id: UInt16, value: UInt32).
            if !header.flags.contains(.ack) {
                let p = frame.payload
                var off = 0
                let base = p.startIndex
                var headerTableSize: Int?
                var frameSize: Int?
                while off + 6 <= p.count {
                    let id = UInt16(p[base + off]) << 8 | UInt16(p[base + off + 1])
                    let val =
                        UInt32(p[base + off + 2]) << 24 | UInt32(p[base + off + 3]) << 16
                        | UInt32(p[base + off + 4]) << 8 | UInt32(p[base + off + 5])
                    off += 6
                    if id == 0x0001 {  // SETTINGS_HEADER_TABLE_SIZE
                        headerTableSize = Int(min(val, 262_144))
                    } else if id == 0x0005, val >= 16_384, val <= 16_777_215 {  // SETTINGS_MAX_FRAME_SIZE
                        frameSize = Int(val)
                    }
                }
                if headerTableSize != nil || frameSize != nil {
                    events.append(
                        .settings(headerTableSize: headerTableSize, maxFrameSize: frameSize))
                }
            }

        case .headers, .pushPromise:
            guard header.streamID != 0, let fragment = frame.headerBlockFragment else { return }
            let block = PendingHeaderBlock(
                streamID: header.streamID,
                endStream: header.type == .headers && header.flags.contains(.endStream),
                promisedStreamID: frame.promisedStreamID,
                block: fragment,
                wireBytes: wireBytes)
            if header.flags.contains(.endHeaders) {
                appendHeaders(block, to: &events)
            } else if fragment.count <= maxHeaderBlockBytes {
                pendingHeaders = block
            } else {
                fail()
            }

        case .continuation:
            guard var pending = pendingHeaders, pending.streamID == header.streamID,
                let fragment = frame.headerBlockFragment
            else { return }
            if pending.block.count + fragment.count > maxHeaderBlockBytes {
                fail()
                return
            }
            pending.block.append(fragment)
            pending.wireBytes += wireBytes
            if header.flags.contains(.endHeaders) {
                pendingHeaders = nil
                appendHeaders(pending, to: &events)
            } else {
                pendingHeaders = pending
            }

        case .data:
            guard header.streamID != 0, let payload = frame.dataPayload else { return }
            events.append(
                .data(
                    streamID: header.streamID,
                    payload: payload,
                    endStream: header.flags.contains(.endStream),
                    wireBytes: wireBytes))

        case .rstStream:
            guard header.streamID != 0, frame.payload.count >= 4 else { return }
            let p = frame.payload
            let b = p.startIndex
            let code =
                UInt32(p[b]) << 24 | UInt32(p[b + 1]) << 16
                | UInt32(p[b + 2]) << 8 | UInt32(p[b + 3])
            events.append(.rstStream(streamID: header.streamID, errorCode: code))

        default:
            break
        }
    }
}

/// Per-connection stateful HTTP/2 analyzer (`h2c` cleartext or decrypted `h2`).
///
/// Built on SwiftPacketCore 0.4's stateless `HTTP2Framer` and `HPACKDecoder`:
/// owns per-direction `HPACKDynamicTable` state, correlates multiplexed streams
/// by 31-bit stream ID across `HEADERS` / `CONTINUATION` / `DATA` / `RST_STREAM`,
/// streams request & response bodies through `FileHasher` for full file carving,
/// and emits `"http2"` ``Transaction``s with the standard `.http*` detection buffers.
public struct HTTP2ConnectionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    /// Cleartext `h2c` is detected via connection preface DPD (or invoked inside
    /// `TLSConnectionAnalyzer` when ALPN negotiates `"h2"`). Callers can also
    /// register explicit ports via `AnalyzerRegistry.register(_:ports:)`.
    public static let defaultPorts: [UInt16] = []

    /// Matches the 24-byte HTTP/2 connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`).
    public static func matchesContent(_ data: Data) -> Bool {
        data.hasPrefix("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    private struct StreamState: Sendable {
        let start: Duration
        var method: String?
        var path: String?
        var authority: String?
        var userAgent: String?
        var cookie: String?
        var requestHeaderBlock: [UInt8] = []
        var request = BodyCapture()
        var statusCode: Int?
        var response = BodyCapture()
        var bytesOut = 0
        var bytesIn = 0
        var clientEnded = false
        var serverEnded = false

        /// Applies the header fields of a request, from the client or promised
        /// by the server. A block can name one large table entry hundreds of
        /// times, so what is kept of it has a limit.
        mutating func apply(requestHeaders headers: [HTTPHeader]) {
            let keepsBlock = requestHeaderBlock.isEmpty
            for header in headers {
                // HTTP/2 field names are lowercase (RFC 9113 §8.2.1).
                switch header.name {
                case ":method": method = header.value
                case ":path": path = header.value
                case ":authority": authority = header.value
                case "host": if authority == nil { authority = header.value }
                case "user-agent": userAgent = header.value
                case "cookie":
                    let length = cookie?.utf8.count ?? 0
                    if length + header.value.utf8.count <= HTTP2ConnectionAnalyzer.maxHeaderBytes {
                        cookie = cookie.map { "\($0); \(header.value)" } ?? header.value
                    }
                default: break
                }
                if keepsBlock, !header.name.hasPrefix(":"),
                    requestHeaderBlock.count + header.name.utf8.count + header.value.utf8.count
                        <= HTTP2ConnectionAnalyzer.maxHeaderBytes
                {
                    requestHeaderBlock.append(contentsOf: header.name.utf8)
                    requestHeaderBlock.append(contentsOf: ": ".utf8)
                    requestHeaderBlock.append(contentsOf: header.value.utf8)
                    requestHeaderBlock.append(contentsOf: "\r\n".utf8)
                }
            }
        }
    }

    /// One message body: its start for detection, and a hash of all of it.
    private struct BodyCapture: Sendable {
        private(set) var inspected: [UInt8] = []
        /// Created with the first byte, since most requests have no body.
        private var hasher: FileHasher?

        mutating func append(_ payload: Data, computesMD5: Bool) {
            guard !payload.isEmpty else { return }
            if inspected.count < HTTP2ConnectionAnalyzer.bodyInspectLimit {
                inspected.append(
                    contentsOf: payload.prefix(
                        HTTP2ConnectionAnalyzer.bodyInspectLimit - inspected.count))
            }
            if hasher == nil { hasher = FileHasher(computesMD5: computesMD5) }
            hasher?.update(payload)
        }

        func file(fromClient: Bool) -> FileObject? {
            hasher?.finalize(source: "HTTP2", fromClient: fromClient)
        }
    }

    /// Cap on the header text, and on the cookies, kept per request.
    private static let maxHeaderBytes = 65_536
    private static let bodyInspectLimit = 4096

    private let computesMD5: Bool
    private let id: TCPConnectionID
    private let maxConcurrentStreams = 1024
    private var clientParser = HTTP2DirectionParser(isClient: true)
    private var serverParser = HTTP2DirectionParser(isClient: false)
    private var streams: [UInt32: StreamState] = [:]
    /// The highest stream each side has opened. Stream IDs only grow, so a
    /// lower one that is not in `streams` has ended, and what still arrives on
    /// it was in flight when it did.
    private var lastClientStream: UInt32 = 0
    private var lastServerStream: UInt32 = 0

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, computesMD5: true)
    }

    /// Creates an analyzer that computes files' MD5 only if `computesMD5`; see
    /// ``AnalyzerRegistry/computesMD5``.
    public init(connection: TCPConnectionID, computesMD5: Bool) {
        self.id = connection
        self.computesMD5 = computesMD5
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            var out: [Transaction] = []
            for frameEvent in clientParser.consume(data) {
                applyClient(frameEvent, at: now, into: &out)
            }
            return out

        case .data(.serverToClient, let data):
            var out: [Transaction] = []
            for frameEvent in serverParser.consume(data) {
                applyServer(frameEvent, at: now, into: &out)
            }
            return out

        case .gap(.clientToServer, _):
            clientParser.fail()
            return []

        case .gap(.serverToClient, _):
            serverParser.fail()
            return []

        case .closed:
            return finish(at: now)
        }
    }

    /// Takes a stream's state out for mutation (so its buffers are not
    /// copied), creating it if new; `nil` if the stream has already ended. The
    /// oldest stream is reported as it stands to stay within
    /// `maxConcurrentStreams`.
    private mutating func takeOrOpenStream(
        _ streamID: UInt32, at now: Duration, into transactions: inout [Transaction]
    ) -> StreamState? {
        if let state = streams.removeValue(forKey: streamID) { return state }
        if streamID % 2 == 1 {
            guard streamID > lastClientStream else { return nil }
            lastClientStream = streamID
        } else {
            guard streamID > lastServerStream else { return nil }
            lastServerStream = streamID
        }
        if streams.count >= maxConcurrentStreams,
            let oldest = streams.min(by: { $0.value.start < $1.value.start })
        {
            streams.removeValue(forKey: oldest.key)
            if let transaction = cutShort(oldest.value, at: now) { transactions.append(transaction) }
        }
        return StreamState(start: now)
    }

    /// Reports `state` if both sides are done with it, or else keeps it.
    private mutating func putBack(
        _ state: StreamState, for streamID: UInt32, at now: Duration,
        into transactions: inout [Transaction]
    ) {
        if state.serverEnded {
            transactions.append(makeTransaction(state, statusOverride: nil, at: now))
        } else {
            streams[streamID] = state
        }
    }

    private mutating func applyClient(
        _ event: HTTP2DirectionParser.Event, at now: Duration,
        into transactions: inout [Transaction]
    ) {
        switch event {
        case let .headers(streamID, headers, endStream, wireBytes):
            guard var state = takeOrOpenStream(streamID, at: now, into: &transactions) else {
                return
            }
            state.bytesOut += wireBytes
            state.apply(requestHeaders: headers)
            if endStream { state.clientEnded = true }
            putBack(state, for: streamID, at: now, into: &transactions)

        case let .data(streamID, payload, endStream, wireBytes):
            guard var state = streams.removeValue(forKey: streamID) else { return }
            state.bytesOut += wireBytes
            state.request.append(payload, computesMD5: computesMD5)
            if endStream { state.clientEnded = true }
            putBack(state, for: streamID, at: now, into: &transactions)

        case let .rstStream(streamID, _):
            reset(streamID, at: now, into: &transactions)

        case .pushPromise:
            break  // clients cannot push

        case let .settings(headerTableSize, maxFrameSize):
            serverParser.applyPeerSettings(
                headerTableSize: headerTableSize, maxFrameSize: maxFrameSize)
        }
    }

    private mutating func applyServer(
        _ event: HTTP2DirectionParser.Event, at now: Duration,
        into transactions: inout [Transaction]
    ) {
        switch event {
        case let .headers(streamID, headers, endStream, wireBytes):
            guard var state = takeOrOpenStream(streamID, at: now, into: &transactions) else {
                return
            }
            state.bytesIn += wireBytes
            if let statusText = headers.first(where: { $0.name == ":status" })?.value,
                let code = Int(statusText)
            {
                // Ignore interim 1xx status codes (e.g. 103 Early Hints).
                if !(100..<200).contains(code) {
                    state.statusCode = code
                }
            }
            if endStream { state.serverEnded = true }
            putBack(state, for: streamID, at: now, into: &transactions)

        case let .data(streamID, payload, endStream, wireBytes):
            guard var state = streams.removeValue(forKey: streamID) else { return }
            state.bytesIn += wireBytes
            state.response.append(payload, computesMD5: computesMD5)
            if endStream { state.serverEnded = true }
            putBack(state, for: streamID, at: now, into: &transactions)

        case let .rstStream(streamID, _):
            reset(streamID, at: now, into: &transactions)

        case let .pushPromise(streamID, headers):
            guard streamID % 2 == 0,
                var state = takeOrOpenStream(streamID, at: now, into: &transactions)
            else { return }
            state.apply(requestHeaders: headers)
            state.clientEnded = true
            streams[streamID] = state

        case let .settings(headerTableSize, maxFrameSize):
            clientParser.applyPeerSettings(
                headerTableSize: headerTableSize, maxFrameSize: maxFrameSize)
        }
    }

    private mutating func reset(
        _ streamID: UInt32, at now: Duration, into transactions: inout [Transaction]
    ) {
        guard let state = streams.removeValue(forKey: streamID) else { return }
        transactions.append(makeTransaction(state, statusOverride: .error, at: now))
    }

    /// The transaction of a stream that will not be followed to its end.
    private func cutShort(_ state: StreamState, at now: Duration) -> Transaction? {
        if state.statusCode != nil { return makeTransaction(state, statusOverride: nil, at: now) }
        if state.method != nil {
            return makeTransaction(state, statusOverride: .unanswered, at: now)
        }
        return nil
    }

    private mutating func finish(at now: Duration) -> [Transaction] {
        let remaining = streams.values.sorted { $0.start < $1.start }
        streams.removeAll()
        return remaining.compactMap { cutShort($0, at: now) }
    }

    private func makeTransaction(
        _ state: StreamState,
        statusOverride: Transaction.Status?,
        at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if let method = state.method { buffers[.httpMethod] = Array(method.utf8) }
        if let path = state.path { buffers[.httpUri] = Array(path.utf8) }
        if let host = state.authority { buffers[.httpHost] = Array(host.utf8) }
        if let ua = state.userAgent { buffers[.httpUserAgent] = Array(ua.utf8) }
        if let cookie = state.cookie { buffers[.httpCookie] = Array(cookie.utf8) }
        if !state.requestHeaderBlock.isEmpty { buffers[.httpHeader] = state.requestHeaderBlock }
        if !state.request.inspected.isEmpty {
            buffers[.httpRequestBody] = state.request.inspected
        }
        if !state.response.inspected.isEmpty {
            buffers[.httpResponseBody] = state.response.inspected
        }
        if let code = state.statusCode { buffers[.httpStatus] = Array("\(code)".utf8) }

        let query: String? =
            if let m = state.method, let p = state.path { "\(m) \(p)" } else { state.method }
        let response: String? = state.statusCode.map { "\($0)" }

        let status: Transaction.Status
        if let statusOverride {
            status = statusOverride
        } else if let code = state.statusCode {
            status = state.method == nil ? .unmatched : (code >= 400 ? .error : .ok)
        } else {
            status = .unanswered
        }

        let latency: Duration? =
            (status == .ok || status == .error) && state.method != nil
            ? (now >= state.start ? now - state.start : .zero)
            : nil

        var tx = Transaction(
            type: "http2",
            transport: .tcp,
            client: id.client,
            server: id.server,
            start: state.start,
            latency: latency,
            status: status,
            query: query,
            response: response,
            bytesOut: state.bytesOut,
            bytesIn: state.bytesIn,
            buffers: buffers)

        // A body that did not reach its end has no meaningful hash.
        tx.files = [
            state.clientEnded ? state.request.file(fromClient: true) : nil,
            state.serverEnded ? state.response.file(fromClient: false) : nil,
        ].compactMap { $0 }
        return tx
    }
}
