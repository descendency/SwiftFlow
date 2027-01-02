import Foundation
import SwiftPacketCore

// MARK: - Kerberos v5 (TCP/88 & UDP/88)

/// Per-connection Kerberos v5 over TCP analyzer (RFC 4120 §7.2.2, 4-byte
/// big-endian record-mark framing).
public struct KerberosConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [88]

    private struct PendingReq: Sendable {
        let message: KerberosMessage
        let start: Duration
        let bytesOut: Int
    }

    private let id: TCPConnectionID
    private var clientBuffer = ByteQueue()
    private var serverBuffer = ByteQueue()
    private var pending = ReplyQueue<PendingReq>(capacity: 128)
    private let maxBufferBytes = 1_048_576

    public init(connection: TCPConnectionID) {
        self.id = connection
    }

    public mutating func handle(
        _ event: ConnectionStreamEvent,
        at now: Duration
    ) -> [Transaction] {
        switch event {
        case .data(.clientToServer, let data):
            clientBuffer.append(data)
            if clientBuffer.count > maxBufferBytes {
                clientBuffer.removeAll()
                return []
            }
            while let (frame, consumed) = Self.popTCPFrame(&clientBuffer) {
                if let msg = KerberosMessage.parseChecked(frame) {
                    pending.append(PendingReq(message: msg, start: now, bytesOut: consumed))
                }
            }
            return []

        case .data(.serverToClient, let data):
            serverBuffer.append(data)
            if serverBuffer.count > maxBufferBytes {
                serverBuffer.removeAll()
                return []
            }
            var out: [Transaction] = []
            while let (frame, consumed) = Self.popTCPFrame(&serverBuffer) {
                guard let msg = KerberosMessage.parseChecked(frame) else { continue }
                let req = pending.removeFirst()
                out.append(
                    Self.buildTransaction(
                        transport: .tcp, client: id.client, server: id.server,
                        request: req?.message, response: msg,
                        start: req?.start ?? now, now: now,
                        bytesOut: req?.bytesOut ?? 0, bytesIn: consumed))
            }
            return out

        case .gap(.clientToServer, _):
            clientBuffer.removeAll()
            return []
        case .gap(.serverToClient, _):
            serverBuffer.removeAll()
            return unanswered(at: now)
        case .closed:
            return unanswered(at: now)
        }
    }

    private mutating func unanswered(at now: Duration) -> [Transaction] {
        pending.removeAll().map { req in
            Self.buildTransaction(
                transport: .tcp, client: id.client, server: id.server,
                request: req.message, response: nil,
                start: req.start, now: now,
                bytesOut: req.bytesOut, bytesIn: 0)
        }
    }

    private static func popTCPFrame(_ buffer: inout ByteQueue) -> (Data, Int)? {
        let bytes = buffer.unread
        guard bytes.count >= 4 else { return nil }
        let b = bytes.startIndex
        let len =
            Int(bytes[b]) << 24 | Int(bytes[b + 1]) << 16
            | Int(bytes[b + 2]) << 8 | Int(bytes[b + 3])
        guard len >= 4, len <= 1_048_576 else {
            buffer.removeAll()
            return nil
        }
        guard bytes.count >= 4 + len else { return nil }
        let frame = Data(bytes[b..<(b + 4 + len)])
        buffer.removeFirst(4 + len)
        return (frame, 4 + len)
    }

    fileprivate static func buildTransaction(
        transport: TransportProtocol,
        client: FlowEndpoint,
        server: FlowEndpoint,
        request: KerberosMessage?,
        response: KerberosMessage?,
        start: Duration,
        now: Duration,
        bytesOut: Int,
        bytesIn: Int,
        uid: String? = nil
    ) -> Transaction {
        let realm = response?.realm ?? request?.realm
        let cname = response?.clientName ?? request?.clientName
        let sname = response?.serviceName ?? request?.serviceName
        let etype = response?.encryptionTypes.first ?? request?.encryptionTypes.first

        var buffers: [TransactionField: [UInt8]] = [:]
        if let realm { buffers[.krbRealm] = Array(realm.utf8) }
        if let cname { buffers[.krbClient] = Array(cname.utf8) }
        if let sname { buffers[.krbService] = Array(sname.utf8) }
        if let etype { buffers[.krbCipher] = Array("\(etype)".utf8) }
        if let err = response?.errorCode { buffers[.krbErrorCode] = Array("\(err)".utf8) }

        let reqLabel = request.map { typeLabel($0.messageType) }
        let respLabel = response.map { msg -> String in
            if let err = msg.errorCode {
                return msg.errorText.map { "KRB-ERROR(\(err): \($0))" } ?? "KRB-ERROR(\(err))"
            }
            return typeLabel(msg.messageType)
        }

        let query: String? = reqLabel.map { label in
            let principal = [cname, realm].compactMap { $0 }.joined(separator: "@")
            return principal.isEmpty ? label : "\(label) \(principal)"
        }

        let status: Transaction.Status
        if let response {
            if request == nil {
                status = .unmatched
            } else if response.messageType == .krbError {
                status = .error
            } else {
                status = .ok
            }
        } else {
            status = .unanswered
        }

        return Transaction(
            type: "krb5",
            transport: transport,
            client: client,
            server: server,
            start: start,
            latency: (request != nil && response != nil) ? (now >= start ? now - start : .zero) : nil,
            status: status,
            query: query,
            response: respLabel,
            bytesOut: bytesOut,
            bytesIn: bytesIn,
            uid: uid,
            buffers: buffers,
            details: ProtocolDetails(request, response),
            facts: [ProtocolFacts(request, response)])
    }

    private static func typeLabel(_ type: KerberosMessageType) -> String {
        switch type {
        case .asReq: return "AS-REQ"
        case .asRep: return "AS-REP"
        case .tgsReq: return "TGS-REQ"
        case .tgsRep: return "TGS-REP"
        case .apReq: return "AP-REQ"
        case .apRep: return "AP-REP"
        case .krbSafe: return "KRB-SAFE"
        case .krbPriv: return "KRB-PRIV"
        case .krbCred: return "KRB-CRED"
        case .krbError: return "KRB-ERROR"
        }
    }
}

/// One UDP Kerberos v5 packet observation (port 88).
public struct KerberosUDPSample: Sendable {
    public let flowKey: FlowKey
    public let sourceEndpoint: FlowEndpoint
    public let destinationEndpoint: FlowEndpoint
    public let message: KerberosMessage
    public let bytes: Int
    /// The UID of the flow that carried the message, set by ``FlowEngine``.
    public var uid: String?
}

extension DecodedSession {
    /// Extracts a UDP Kerberos v5 sample when a UDP/88 datagram parses as a
    /// `KerberosMessage`.
    public var kerberosUDPSample: KerberosUDPSample? {
        guard let udp,
            udp.sourcePort == 88 || udp.destinationPort == 88,
            let key = flowKey,
            let src = sourceEndpoint,
            let dst = destinationEndpoint,
            let msg = KerberosMessage.parseChecked(udp.payload)
        else { return nil }
        return KerberosUDPSample(
            flowKey: key,
            sourceEndpoint: src,
            destinationEndpoint: dst,
            message: msg,
            bytes: byteCount)
    }
}

/// Correlates UDP Kerberos v5 requests (`AS-REQ`/`TGS-REQ`) with KDC replies
/// (`AS-REP`/`TGS-REP`/`KRB-ERROR`) per UDP 5-tuple.
public struct KerberosUDPTracker: Sendable {
    public struct Configuration: Sendable {
        public var timeout: Duration
        public var maxPending: Int

        public init(timeout: Duration = .seconds(10), maxPending: Int = 10_000) {
            self.timeout = timeout
            self.maxPending = max(1, maxPending)
        }
    }

    private struct Pending: Sendable {
        let client: FlowEndpoint
        let server: FlowEndpoint
        let request: KerberosMessage
        var start: Duration
        let bytesOut: Int
        let uid: String?
        /// Copies of the request beyond the first. The KDC may answer each.
        var retransmissions = 0
        var isAnswered = false
    }

    private let configuration: Configuration
    private var pending = LRUMap<FlowKey, Pending>()
    private var sweepClock = SweepClock()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public mutating func observe(_ sample: KerberosUDPSample, at now: Duration) -> [Transaction] {
        var out = expire(at: now)

        let isRequest = sample.message.messageType == .asReq || sample.message.messageType == .tgsReq
        if isRequest {
            let earlier = pending.remove(sample.flowKey)
            if var earlier, !earlier.isAnswered {
                if earlier.request == sample.message {
                    earlier.retransmissions += 1
                    pending.upsert(sample.flowKey, value: earlier)
                    return out
                }
                out.append(unanswered(earlier, at: now))
            }
            if pending.count >= configuration.maxPending, let evicted = pending.popLRU(),
                !evicted.value.isAnswered
            {
                out.append(unanswered(evicted.value, at: now))
            }
            pending.upsert(
                sample.flowKey,
                value: Pending(
                    client: sample.sourceEndpoint,
                    server: sample.destinationEndpoint,
                    request: sample.message,
                    start: now,
                    bytesOut: sample.bytes,
                    uid: sample.uid))
            return out
        }

        if var req = pending.remove(sample.flowKey) {
            let isRepeat = req.isAnswered
            if req.retransmissions > 0 {
                req.retransmissions -= isRepeat ? 1 : 0
                req.isAnswered = true
                if req.retransmissions > 0 { pending.upsert(sample.flowKey, value: req) }
            }
            if isRepeat { return out }
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: req.client, server: req.server,
                    request: req.request, response: sample.message,
                    start: req.start, now: now, bytesOut: req.bytesOut, bytesIn: sample.bytes,
                    uid: req.uid))
        } else {
            out.append(
                KerberosConnectionAnalyzer.buildTransaction(
                    transport: .udp, client: sample.destinationEndpoint, server: sample.sourceEndpoint,
                    request: nil, response: sample.message,
                    start: now, now: now, bytesOut: 0, bytesIn: sample.bytes, uid: sample.uid))
        }
        return out
    }

    /// Reports requests that timed out, scanning at most once a second.
    private mutating func expire(at now: Duration) -> [Transaction] {
        let timeout = configuration.timeout
        switch sweepClock.tick(
            at: now.secondsDouble, interval: min(1, timeout.secondsDouble),
            timeout: timeout.secondsDouble)
        {
        case .notDue: return []
        case .due: break
        case .rewound: pending.updateAll { $0.start = min($0.start, now) }
        }
        let disorder = sweepClock.disorder(
            sweepingAt: now.secondsDouble, horizon: timeout.secondsDouble)
        return pending.removeIdle(longerThan: timeout.secondsDouble, disorder: disorder) {
            (now - $0.start).secondsDouble
        }.filter { !$0.isAnswered }.map { unanswered($0, at: now) }
    }

    private func unanswered(_ request: Pending, at now: Duration) -> Transaction {
        KerberosConnectionAnalyzer.buildTransaction(
            transport: .udp, client: request.client, server: request.server,
            request: request.request, response: nil,
            start: request.start, now: now, bytesOut: request.bytesOut, bytesIn: 0, uid: request.uid)
    }

    public mutating func flush(at now: Duration) -> [Transaction] {
        let all = pending.values.filter { !$0.isAnswered }.sorted { $0.start < $1.start }
        pending.removeAll()
        return all.map { unanswered($0, at: now) }
    }
}

extension ProtocolFacts {
    fileprivate init(_ request: KerberosMessage?, _ response: KerberosMessage?) {
        self.init()
        switch request?.messageType ?? response?.messageType {
        case .asReq?, .asRep?: add("type", "AS")
        case .tgsReq?, .tgsRep?: add("type", "TGS")
        case .apReq?, .apRep?: add("type", "AP")
        default: break
        }
        switch request?.contents {
        case .request(let request):
            add("client", request.client?.description)
            add("realm", request.realm)
            add("service", request.service?.description)
            add("until", request.until)
            add("isForwardable", flag: request.options.contains(.forwardable))
            add("isRenewable", flag: request.options.contains(.renewable))
        case .application(let request):
            add("realm", request.ticket.realm)
            add("service", request.ticket.service.description)
            add("cipher", number: request.ticket.encrypted.encryptionType)
        default: break
        }
        switch response?.contents {
        case .reply(let reply):
            add("answeredClient", reply.client.description)
            add("answeredRealm", reply.realm)
            add("answeredService", reply.ticket.service.description)
            add("cipher", number: reply.ticket.encrypted.encryptionType)
        case .failure(let failure):
            add("answeredClient", failure.client?.description)
            add("answeredRealm", failure.realm)
            add("answeredService", failure.service.description)
            add("error", number: failure.code)
            add("errorText", failure.text)
        default: break
        }
    }
}

extension ProtocolDetails {
    fileprivate init(_ request: KerberosMessage?, _ response: KerberosMessage?) {
        self.init()
        var asked: KerberosName?
        if case .request(let request)? = request?.contents {
            add("name", Self.kind(request.client))
            add("name", Self.kind(request.service))
            add("padata", request.preauthentication.lazy.map(Self.name))
            add("option", request.options.names)
            add("address", request.addresses.lazy.compactMap(\.description))
            add("offeredEtype", request.encryptionTypes.lazy.map { String($0) })
            asked = request.service
        }
        switch response?.contents {
        case .reply(let reply):
            add("name", Self.kind(reply.ticket.service))
            add("padata", reply.preauthentication.lazy.map(Self.name))
            // The key of the service and that of the client may have other types.
            add("etype", String(reply.ticket.encrypted.encryptionType))
            add("etype", String(reply.encrypted.encryptionType))
            // The service is in another realm, whose KDC the client has to ask.
            if let first = asked?.parts.first, first != "krbtgt", reply.ticket.service.parts.first == "krbtgt" {
                add("ticket", "referral")
            }
        case .failure(let failure): add("padata", failure.preauthentication.lazy.map(Self.name))
        default: break
        }
    }
    private static func name(_ item: KerberosPreauthentication) -> String { item.name ?? String(item.type) }
    private static func kind(_ name: KerberosName?) -> String? {
        guard let name else { return nil }
        let kinds: [Int: String] = [1: "principal", 2: "service-instance", 3: "service-host", 10: "enterprise"]
        return kinds[Int(name.type)] ?? "type-\(name.type)"
    }
}
