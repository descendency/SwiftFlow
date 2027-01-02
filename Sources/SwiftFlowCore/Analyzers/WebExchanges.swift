import Foundation
import SwiftPacketCore

/// The requests and answers on the streams of one HTTP/2 or HTTP/3 connection.
///
/// Streams have numbers that the client counts up, and even ones in HTTP/2, or
/// odd ones here in HTTP/3, for what the server pushes.
struct WebExchanges: Sendable {
    private struct Exchange: Sendable {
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
        var details = ProtocolDetails()
        var isPushed = false
        /// The messages inside the two bodies.
        var calls: [GRPCSide]?
        var socket: WebSocketRecord?

        /// Applies the header fields of a request, from the client or promised
        /// by the server. A block can name one large table entry hundreds of
        /// times, so what is kept of it has a limit.
        mutating func apply(requestHeaders headers: [HTTPHeader]) {
            let keepsBlock = requestHeaderBlock.isEmpty
            details.add(requestHeaders: headers)
            for header in headers {
                // HTTP/2 field names are lowercase (RFC 9113 §8.2.1).
                switch header.name {
                case ":method": method = header.value
                case ":protocol": details.add("upgrade", header.value)
                case "content-type" where header.value.hasPrefix("application/grpc"):
                    calls = calls ?? [GRPCSide(), GRPCSide()]
                case ":path": path = header.value
                case ":authority": authority = header.value
                case "host": if authority == nil { authority = header.value }
                case "user-agent": userAgent = header.value
                case "cookie":
                    let length = cookie?.utf8.count ?? 0
                    if length + header.value.utf8.count <= WebExchanges.maxHeaderBytes {
                        cookie = cookie.map { "\($0); \(header.value)" } ?? header.value
                    }
                default: break
                }
                if keepsBlock, !header.name.hasPrefix(":"),
                    requestHeaderBlock.count + header.name.utf8.count + header.value.utf8.count
                        <= WebExchanges.maxHeaderBytes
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

        mutating func append(_ payload: Data, fileOptions: FileOptions) {
            guard !payload.isEmpty else { return }
            if inspected.count < WebExchanges.bodyInspectLimit {
                inspected.append(
                    contentsOf: payload.prefix(
                        WebExchanges.bodyInspectLimit - inspected.count))
            }
            if hasher == nil { hasher = FileHasher(fileOptions: fileOptions) }
            hasher?.update(payload)
        }

        func file(from source: String, fromClient: Bool, isWhole: Bool) -> FileObject? {
            guard !isWhole else { return hasher?.finalize(source: source, fromClient: fromClient) }
            var hasher = hasher
            hasher?.lose(0)
            return hasher?.finalize(source: source, fromClient: fromClient)
        }
    }

    /// Cap on the header text, and on the cookies, kept per request.
    private static let maxHeaderBytes = 65_536
    private static let bodyInspectLimit = 4096

    private let type: String
    private let transport: TransportProtocol
    private let client: FlowEndpoint
    private let server: FlowEndpoint
    private let fileOptions: FileOptions
    private let maxConcurrentStreams = 1024
    private var streams: [UInt64: Exchange] = [:]
    /// The highest stream each side has opened, for HTTP/2. Its IDs only grow,
    /// so a lower one that is not in `streams` has ended, and what still arrives
    /// on it was in flight when it did.
    private var lastClientStream: UInt64 = 0
    private var lastServerStream: UInt64 = 0
    /// Datagrams change places, so for HTTP/3 the latest finished streams are
    /// kept instead.
    private var finished = Set<UInt64>()
    private let isOrdered: Bool

    init(
        type: String, transport: TransportProtocol, client: FlowEndpoint, server: FlowEndpoint,
        fileOptions: FileOptions
    ) {
        self.type = type
        self.transport = transport
        self.client = client
        self.server = server
        self.fileOptions = fileOptions
        isOrdered = transport == .tcp
    }

    /// Takes a stream's state out for mutation (so its buffers are not
    /// copied), creating it if new; `nil` if the stream has already ended. The
    /// oldest stream is reported as it stands to stay within
    /// `maxConcurrentStreams`.
    private mutating func takeOrOpen(
        _ stream: UInt64, at now: Duration, into transactions: inout [Transaction]
    ) -> Exchange? {
        if let state = streams.removeValue(forKey: stream) { return state }
        if !isOrdered {
            guard !finished.contains(stream) else { return nil }
        } else if stream % 2 == 1 {
            guard stream > lastClientStream else { return nil }
            lastClientStream = stream
        } else {
            guard stream > lastServerStream else { return nil }
            lastServerStream = stream
        }
        if streams.count >= maxConcurrentStreams,
            let oldest = streams.min(by: { $0.value.start < $1.value.start })
        {
            streams.removeValue(forKey: oldest.key)
            transactions += cutShort(oldest.value, at: now)
        }
        return Exchange(start: now)
    }

    private mutating func noteFinished(_ stream: UInt64) {
        guard !isOrdered else { return }
        finished.insert(stream)
        if finished.count > 4096 {
            finished = Set(finished.sorted().suffix(2048))
        }
    }

    /// Reports `state` if the server is done with it, or else keeps it.
    private mutating func putBack(
        _ state: Exchange, for stream: UInt64, at now: Duration,
        into transactions: inout [Transaction]
    ) {
        if state.serverEnded {
            noteFinished(stream)
            transactions += report(state, statusOverride: nil, at: now)
        } else {
            streams[stream] = state
        }
    }

    /// The header fields of a request, or its trailers.
    mutating func request(
        _ headers: [HTTPHeader], on stream: UInt64, ends: Bool, bytes: Int, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        guard var state = takeOrOpen(stream, at: now, into: &out) else { return out }
        state.bytesOut += bytes
        state.apply(requestHeaders: headers)
        if ends { state.clientEnded = true }
        putBack(state, for: stream, at: now, into: &out)
        return out
    }

    /// The header fields of an answer, interim ones included, or its trailers.
    mutating func response(
        _ headers: [HTTPHeader], on stream: UInt64, ends: Bool, bytes: Int, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        guard var state = takeOrOpen(stream, at: now, into: &out) else { return out }
        state.bytesIn += bytes
        if let text = headers.first(where: { $0.name == ":status" })?.value, let code = Int(text) {
            if (100..<200).contains(code) {
                state.details.add("interim", text)
            } else {
                state.statusCode = code
                state.details.add(responseHeaders: headers)
                if code == 200, state.details.has("upgrade", "websocket") {
                    state.socket = WebSocketRecord(
                        opening: makeTransaction(state, statusOverride: nil, at: now), answer: headers, at: now)
                }
            }
        } else {
            state.details.add("trailer", headers.lazy.map(\.name))
        }
        if state.calls != nil, let text = headers.first(where: { $0.name == "grpc-status" })?.value {
            state.details.add("grpcStatus", Int(text).flatMap(GRPCMessage.statusName) ?? text)
        }
        if ends { state.serverEnded = true }
        putBack(state, for: stream, at: now, into: &out)
        return out
    }

    /// Part of a body, or just the end of one side.
    mutating func data(
        _ payload: Data, on stream: UInt64, fromServer: Bool, ends: Bool, bytes: Int,
        at now: Duration
    ) -> [Transaction] {
        guard var state = streams.removeValue(forKey: stream) else { return [] }
        if fromServer {
            state.bytesIn += bytes
            state.calls?[1].receive(payload)
            state.socket?.receive(payload, fromServer: true)
            state.response.append(payload, fileOptions: fileOptions)
            if ends { state.serverEnded = true }
        } else {
            state.bytesOut += bytes
            state.calls?[0].receive(payload)
            state.socket?.receive(payload, fromServer: false)
            state.request.append(payload, fileOptions: fileOptions)
            if ends { state.clientEnded = true }
        }
        var out: [Transaction] = []
        putBack(state, for: stream, at: now, into: &out)
        return out
    }

    /// A request that the server makes on the client's behalf.
    mutating func promise(
        _ headers: [HTTPHeader], on stream: UInt64, at now: Duration
    ) -> [Transaction] {
        var out: [Transaction] = []
        guard var state = takeOrOpen(stream, at: now, into: &out) else { return out }
        state.apply(requestHeaders: headers)
        state.clientEnded = true
        state.isPushed = true
        state.details.add("stream", "push")
        streams[stream] = state
        return out
    }

    /// One side gave up the stream.
    mutating func reset(
        _ stream: UInt64, _ error: String, fromServer: Bool, at now: Duration
    ) -> [Transaction] {
        guard var state = streams.removeValue(forKey: stream) else { return [] }
        noteFinished(stream)
        state.details.add("error", error)
        if state.isPushed {
            state.details.add("stream", "push-refused")
        } else if fromServer, error == "REFUSED_STREAM" || error == "H3_REQUEST_REJECTED" {
            state.details.add("stream", "refused")
        } else if !fromServer, error == "CANCEL" || error == "H3_REQUEST_CANCELLED" {
            state.details.add("stream", "cancelled")
        }
        return report(state, statusOverride: .error, at: now)
    }

    /// The transactions of a stream that will not be followed to its end.
    private func cutShort(_ state: Exchange, at now: Duration) -> [Transaction] {
        if state.statusCode != nil { return report(state, statusOverride: nil, at: now) }
        return state.method == nil ? [] : report(state, statusOverride: .unanswered, at: now)
    }

    mutating func finish(at now: Duration) -> [Transaction] {
        let remaining = streams.sorted { ($0.value.start, $0.key) < ($1.value.start, $1.key) }.map(\.value)
        streams.removeAll()
        return remaining.flatMap { cutShort($0, at: now) }
    }

    /// The transaction of a stream, and that of a WebSocket on it.
    private func report(
        _ state: Exchange, statusOverride: Transaction.Status?, at now: Duration
    ) -> [Transaction] {
        let transaction = makeTransaction(state, statusOverride: statusOverride, at: now)
        return [transaction] + (state.socket.map { [$0.transaction(at: now)] } ?? [])
    }

    private func makeTransaction(
        _ state: Exchange,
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

        var details = state.details
        if let calls = state.calls {
            details.add("grpc", calls.allSatisfy { $0.messages < 2 } ? "unary" : "stream")
            details.add("grpcMessages", "\(calls[0].messages) sent, \(calls[1].messages) received")
        }
        if state.serverEnded, !state.clientEnded, state.socket == nil {
            details.add("stream", "early-answer")
        }

        var tx = Transaction(
            type: type,
            transport: transport,
            client: client,
            server: server,
            start: state.start,
            latency: latency,
            status: status,
            query: query,
            response: response,
            bytesOut: state.bytesOut,
            bytesIn: state.bytesIn,
            buffers: buffers,
            details: details)

        // A body that did not reach its end has no meaningful hash.
        tx.files = [
            state.request.file(from: type.uppercased(), fromClient: true, isWhole: state.clientEnded),
            state.response.file(from: type.uppercased(), fromClient: false, isWhole: state.serverEnded),
        ].compactMap { $0 }
        tx.noteOCSP(method: state.method, path: state.path)
        return tx
    }
}
