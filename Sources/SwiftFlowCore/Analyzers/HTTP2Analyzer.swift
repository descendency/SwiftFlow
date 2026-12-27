import Foundation
import SwiftPacketCore

/// Per-direction HTTP/2 binary frame + HPACK dynamic-table parser (RFC 9113 / RFC 7541).
struct HTTP2DirectionParser: Sendable {
    enum Event: Sendable {
        case headers(streamID: UInt32, headers: [HTTPHeader], endStream: Bool, wireBytes: Int)
        case data(streamID: UInt32, payload: Data, endStream: Bool, wireBytes: Int)
        case rstStream(streamID: UInt32, errorCode: UInt32)
        /// Limits this side announced. They bind what the *peer* sends, so
        /// they apply to the opposite direction's parser.
        case settings(headerTableSize: Int?, maxFrameSize: Int?)
    }

    private struct PendingHeaderBlock: Sendable {
        let streamID: UInt32
        let endStream: Bool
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
        _ block: Data, streamID: UInt32, endStream: Bool, wireBytes: Int,
        to events: inout [Event]
    ) {
        guard let decoded = try? HPACKDecoder.decode(block, dynamicTable: &dynamicTable) else {
            fail()
            return
        }
        events.append(
            .headers(
                streamID: streamID, headers: decoded, endStream: endStream, wireBytes: wireBytes))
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
                        headerTableSize = Int(min(val, 65_536))
                    } else if id == 0x0005, val >= 16_384, val <= 16_777_215 {  // SETTINGS_MAX_FRAME_SIZE
                        frameSize = Int(val)
                    }
                }
                if headerTableSize != nil || frameSize != nil {
                    events.append(
                        .settings(headerTableSize: headerTableSize, maxFrameSize: frameSize))
                }
            }

        case .headers:
            guard header.streamID != 0, let fragment = frame.headerBlockFragment else { return }
            let endStream = header.flags.contains(.endStream)
            if header.flags.contains(.endHeaders) {
                appendHeaders(
                    fragment, streamID: header.streamID, endStream: endStream,
                    wireBytes: wireBytes, to: &events)
            } else if fragment.count <= maxHeaderBlockBytes {
                pendingHeaders = PendingHeaderBlock(
                    streamID: header.streamID,
                    endStream: endStream,
                    block: Data(fragment),
                    wireBytes: wireBytes)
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
                appendHeaders(
                    pending.block, streamID: pending.streamID, endStream: pending.endStream,
                    wireBytes: pending.wireBytes, to: &events)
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
        HTTP2Framer.looksLikeHTTP2Preface(data)
    }

    private struct StreamState: Sendable {
        let start: Duration
        var method: String?
        var path: String?
        var authority: String?
        var userAgent: String?
        var cookies: [String] = []
        var requestHeaderBlock: [UInt8] = []
        var requestBody: [UInt8] = []
        var requestHasher: FileHasher
        var statusCode: Int?
        var responseBody: [UInt8] = []
        var responseHasher: FileHasher
        var bytesOut = 0
        var bytesIn = 0
        var clientEnded = false
        var serverEnded = false

        init(start: Duration, computesMD5: Bool) {
            self.start = start
            requestHasher = FileHasher(computesMD5: computesMD5)
            responseHasher = FileHasher(computesMD5: computesMD5)
        }
    }

    private let computesMD5: Bool
    private let id: TCPConnectionID
    private let bodyInspectLimit: Int
    private let maxConcurrentStreams: Int
    private var clientParser = HTTP2DirectionParser(isClient: true)
    private var serverParser = HTTP2DirectionParser(isClient: false)
    private var streams: [UInt32: StreamState] = [:]

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, computesMD5: true)
    }

    /// Creates an analyzer that computes files' MD5 only if `computesMD5`; see
    /// ``AnalyzerRegistry/computesMD5``.
    public init(connection: TCPConnectionID, computesMD5: Bool) {
        self.id = connection
        self.computesMD5 = computesMD5
        self.bodyInspectLimit = 4096
        self.maxConcurrentStreams = 1024
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            var out: [Transaction] = []
            for frameEvent in clientParser.consume(data) {
                if let tx = applyClient(frameEvent, at: now) { out.append(tx) }
            }
            return out

        case .data(.serverToClient, let data):
            var out: [Transaction] = []
            for frameEvent in serverParser.consume(data) {
                if let tx = applyServer(frameEvent, at: now) { out.append(tx) }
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
    /// copied), creating it if new. The oldest stream is dropped to stay
    /// within `maxConcurrentStreams`.
    private mutating func takeOrOpenStream(_ streamID: UInt32, at now: Duration) -> StreamState {
        if let state = streams.removeValue(forKey: streamID) { return state }
        if streams.count >= maxConcurrentStreams,
            let oldest = streams.min(by: { $0.value.start < $1.value.start })
        {
            streams.removeValue(forKey: oldest.key)
        }
        return StreamState(start: now, computesMD5: computesMD5)
    }

    private mutating func applyClient(
        _ event: HTTP2DirectionParser.Event, at now: Duration
    ) -> Transaction? {
        switch event {
        case let .headers(streamID, headers, endStream, wireBytes):
            var state = takeOrOpenStream(streamID, at: now)
            state.bytesOut += wireBytes
            var rawHeaderLines = ""
            for h in headers {
                let lower = h.name.lowercased()
                switch lower {
                case ":method": state.method = h.value
                case ":path": state.path = h.value
                case ":authority": state.authority = h.value
                case "host": if state.authority == nil { state.authority = h.value }
                case "user-agent": state.userAgent = h.value
                case "cookie": state.cookies.append(h.value)
                default: break
                }
                if !lower.hasPrefix(":") {
                    rawHeaderLines += "\(h.name): \(h.value)\r\n"
                }
            }
            if state.requestHeaderBlock.isEmpty && !rawHeaderLines.isEmpty {
                state.requestHeaderBlock = Array(rawHeaderLines.utf8)
            }
            if endStream { state.clientEnded = true }
            if state.serverEnded {
                return finalizeTransaction(state, statusOverride: nil, at: now)
            }
            streams[streamID] = state
            return nil

        case let .data(streamID, payload, endStream, wireBytes):
            guard var state = streams.removeValue(forKey: streamID) else { return nil }
            state.bytesOut += wireBytes
            if !payload.isEmpty {
                if state.requestBody.count < bodyInspectLimit {
                    let room = bodyInspectLimit - state.requestBody.count
                    state.requestBody.append(contentsOf: payload.prefix(room))
                }
                state.requestHasher.update(payload)
            }
            if endStream { state.clientEnded = true }
            if state.serverEnded {
                return finalizeTransaction(state, statusOverride: nil, at: now)
            }
            streams[streamID] = state
            return nil

        case let .rstStream(streamID, _):
            guard let state = streams.removeValue(forKey: streamID) else { return nil }
            return finalizeTransaction(state, statusOverride: .error, at: now)

        case let .settings(headerTableSize, maxFrameSize):
            serverParser.applyPeerSettings(
                headerTableSize: headerTableSize, maxFrameSize: maxFrameSize)
            return nil
        }
    }

    private mutating func applyServer(
        _ event: HTTP2DirectionParser.Event, at now: Duration
    ) -> Transaction? {
        switch event {
        case let .headers(streamID, headers, endStream, wireBytes):
            var state = takeOrOpenStream(streamID, at: now)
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
            if state.serverEnded {
                return finalizeTransaction(state, statusOverride: nil, at: now)
            }
            streams[streamID] = state
            return nil

        case let .data(streamID, payload, endStream, wireBytes):
            guard var state = streams.removeValue(forKey: streamID) else { return nil }
            state.bytesIn += wireBytes
            if !payload.isEmpty {
                if state.responseBody.count < bodyInspectLimit {
                    let room = bodyInspectLimit - state.responseBody.count
                    state.responseBody.append(contentsOf: payload.prefix(room))
                }
                state.responseHasher.update(payload)
            }
            if endStream { state.serverEnded = true }
            if state.serverEnded {
                return finalizeTransaction(state, statusOverride: nil, at: now)
            }
            streams[streamID] = state
            return nil

        case let .rstStream(streamID, _):
            guard let state = streams.removeValue(forKey: streamID) else { return nil }
            return finalizeTransaction(state, statusOverride: .error, at: now)

        case let .settings(headerTableSize, maxFrameSize):
            clientParser.applyPeerSettings(
                headerTableSize: headerTableSize, maxFrameSize: maxFrameSize)
            return nil
        }
    }

    private mutating func finish(at now: Duration) -> [Transaction] {
        let remaining = streams.values.sorted { $0.start < $1.start }
        streams.removeAll()
        return remaining.compactMap { state in
            if state.statusCode != nil {
                return finalizeTransaction(state, statusOverride: nil, at: now)
            }
            if state.method != nil {
                return finalizeTransaction(state, statusOverride: .unanswered, at: now)
            }
            return nil
        }
    }

    private func finalizeTransaction(
        _ state: StreamState,
        statusOverride: Transaction.Status?,
        at now: Duration
    ) -> Transaction {
        var buffers: [TransactionField: [UInt8]] = [:]
        if let method = state.method { buffers[.httpMethod] = Array(method.utf8) }
        if let path = state.path { buffers[.httpUri] = Array(path.utf8) }
        if let host = state.authority { buffers[.httpHost] = Array(host.utf8) }
        if let ua = state.userAgent { buffers[.httpUserAgent] = Array(ua.utf8) }
        if !state.cookies.isEmpty {
            buffers[.httpCookie] = Array(state.cookies.joined(separator: "; ").utf8)
        }
        if !state.requestHeaderBlock.isEmpty { buffers[.httpHeader] = state.requestHeaderBlock }
        if !state.requestBody.isEmpty { buffers[.httpRequestBody] = state.requestBody }
        if !state.responseBody.isEmpty { buffers[.httpResponseBody] = state.responseBody }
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

        var files: [FileObject] = []
        if let reqFile = state.requestHasher.finalize(
            source: "HTTP2", fromClient: true)
        {
            files.append(reqFile)
        }
        if let respFile = state.responseHasher.finalize(
            source: "HTTP2", fromClient: false)
        {
            files.append(respFile)
        }
        tx.files = files
        return tx
    }
}
