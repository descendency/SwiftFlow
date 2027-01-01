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

    private var clientParser = HTTP2DirectionParser(isClient: true)
    private var serverParser = HTTP2DirectionParser(isClient: false)
    private var exchanges: WebExchanges

    public init(connection: TCPConnectionID) {
        self.init(connection: connection, computesMD5: true)
    }

    /// Creates an analyzer that computes files' MD5 only if `computesMD5`; see
    /// ``AnalyzerRegistry/computesMD5``.
    public init(connection: TCPConnectionID, computesMD5: Bool) {
        exchanges = WebExchanges(
            type: "http2", transport: .tcp, client: connection.client, server: connection.server,
            computesMD5: computesMD5)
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
            return exchanges.finish(at: now)
        }
    }

    private mutating func applyClient(
        _ event: HTTP2DirectionParser.Event, at now: Duration,
        into transactions: inout [Transaction]
    ) {
        switch event {
        case let .headers(streamID, headers, endStream, wireBytes):
            transactions += exchanges.request(
                headers, on: UInt64(streamID), ends: endStream, bytes: wireBytes, at: now)
        case let .data(streamID, payload, endStream, wireBytes):
            transactions += exchanges.data(
                payload, on: UInt64(streamID), fromServer: false, ends: endStream, bytes: wireBytes,
                at: now)
        case let .rstStream(streamID, _):
            transactions += exchanges.reset(UInt64(streamID), at: now)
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
            transactions += exchanges.response(
                headers, on: UInt64(streamID), ends: endStream, bytes: wireBytes, at: now)
        case let .data(streamID, payload, endStream, wireBytes):
            transactions += exchanges.data(
                payload, on: UInt64(streamID), fromServer: true, ends: endStream, bytes: wireBytes,
                at: now)
        case let .rstStream(streamID, _):
            transactions += exchanges.reset(UInt64(streamID), at: now)
        case let .pushPromise(streamID, headers):
            guard streamID % 2 == 0 else { return }
            transactions += exchanges.promise(headers, on: UInt64(streamID), at: now)
        case let .settings(headerTableSize, maxFrameSize):
            clientParser.applyPeerSettings(
                headerTableSize: headerTableSize, maxFrameSize: maxFrameSize)
        }
    }
}
