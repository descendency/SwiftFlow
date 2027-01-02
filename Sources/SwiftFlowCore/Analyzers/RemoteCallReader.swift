import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// DCE-RPC (C706, MS-RPCE): one connection of TCP or one named pipe of SMB.
// ─────────────────────────────────────────────────────────────────────

/// Follows one conversation of DCE-RPC: the interfaces that the client binds, its calls with their
/// answers, and a login with NTLM. The carrier hands over the bytes of both directions.
struct RemoteCallReader: Sendable {
    /// One direction. Of a call only the start is read, whatever its size.
    private struct Stream: Sendable {
        var buffer = ByteQueue()
        var bytesToSkip = 0
        /// The start of a message is not known.
        var isLost = false

        mutating func append(_ data: Data) {
            let skipped = min(bytesToSkip, data.count)
            bytesToSkip -= skipped
            guard skipped < data.count else { return }
            let rest = skipped == 0 ? data : data.dropFirst(skipped)
            if isLost {
                // A message mostly starts with a segment.
                guard DCERPCMessage.length(of: rest) != nil else { return }
                isLost = false
            }
            buffer.append(rest)
        }

        mutating func lose(_ count: Int) {
            buffer.removeAll()
            isLost = bytesToSkip < count
            bytesToSkip = max(0, bytesToSkip - count)
        }
    }

    /// The contexts that wait for the answer of the server.
    private struct Offer: Sendable {
        let isChange: Bool
        let contexts: [DCERPCMessage.Context]
        let start: Duration
        let bytes: Int
        let details: ProtocolDetails
    }

    private struct Call: Sendable {
        let interface: DCERPCMessage.Interface?
        let operation: UInt16
        let object: UUID?
        let start: Duration
        /// When its last fragment came.
        var sent: Duration
        var bytesOut = 0, bytesIn = 0
        /// How many fragments each side sent.
        var requestParts = 0, answerParts = 0
    }

    private let carrier: String
    private let client, server: FlowEndpoint
    /// The name that the client opened, such as `srvsvc`. `nil` over TCP.
    private let pipe: String?
    private var fromClient = Stream(), fromServer = Stream()
    private var contexts: [UInt16: DCERPCMessage.Interface] = [:]
    private var offers: [UInt32: Offer] = [:]
    private var calls: [UInt32: Call] = [:]
    /// Where the server says that it is: a pipe, or the number of a port.
    private var address: String?
    private var logins: NTLMLogins
    /// The login of the connection and what it protects.
    private var protection = ProtocolDetails()

    private static let (maxContexts, maxOffers, maxCalls) = (256, 16, 256)

    init(carrier: String, pipe: String? = nil, client: FlowEndpoint, server: FlowEndpoint) {
        (self.carrier, self.pipe, self.client, self.server) = (carrier, pipe, client, server)
        logins = NTLMLogins(carrier: "dcerpc", client: client, server: server)
    }

    /// Takes the next bytes of one direction.
    mutating func read(_ data: Data, from side: StreamDirection, at now: Duration, into out: inout [Transaction]) {
        let isClient = side == .clientToServer
        // Taken out, so that its bytes have one owner.
        var stream = Stream()
        if isClient { swap(&stream, &fromClient) } else { swap(&stream, &fromServer) }
        stream.append(data)
        while !stream.buffer.isEmpty {
            let bytes = stream.buffer.unread
            guard let length = DCERPCMessage.length(of: bytes) else {
                // Fewer than ten bytes can still become a message.
                if bytes.count >= 10 || bytes.first != 5 { (stream.buffer, stream.isLost) = (ByteQueue(), true) }
                break
            }
            let type = bytes[bytes.startIndex + 2]
            // The data of a call can be long, and nothing is read from it.
            let wanted = type == 0 ? min(length, 40) : type == 2 ? min(length, 24) : length
            guard bytes.count >= wanted else { break }
            let message = bytes.prefix(wanted)
            switch (type, isClient) {
            case (0, true): request(message, length, at: now, into: &out)
            case (2, false): response(message, length, at: now, into: &out)
            default: if let message = DCERPCMessage.parse(message) { other(message, isClient, at: now, into: &out) }
            }
            stream.bytesToSkip = max(0, length - bytes.count)
            stream.buffer.removeFirst(length)
        }
        if isClient { swap(&stream, &fromClient) } else { swap(&stream, &fromServer) }
    }

    mutating func lose(_ count: Int, from side: StreamDirection) {
        if side == .clientToServer { fromClient.lose(count) } else { fromServer.lose(count) }
    }

    /// What got no answer any more.
    mutating func finish() -> [Transaction] {
        let binds = offers.sorted { ($0.value.start, $0.key) < ($1.value.start, $1.key) }.map { bind($0.value, nil, at: nil) }
        let rest = calls.sorted { ($0.value.start, $0.key) < ($1.value.start, $1.key) }
            .map { transaction($0.value, nil, .unanswered, at: nil) }
        (offers, calls) = ([:], [:])
        return binds + rest + [logins.finish()].compactMap { $0 }
    }

    // MARK: Messages

    private static func number(_ data: Data, _ place: Int, _ count: Int) -> UInt32 {
        data.dropFirst(place).prefix(count).reversed().reduce(0) { $0 << 8 | UInt32($1) }
    }

    /// `message` has the header, the context, the operation and the object.
    private mutating func request(_ message: Data, _ length: Int, at now: Duration, into out: inout [Transaction]) {
        guard message.count >= 24 else { return }
        let (flags, id) = (message[message.startIndex + 3], Self.number(message, 12, 4))
        if flags & 1 == 0, calls[id] != nil {
            calls[id]!.bytesOut += length
            calls[id]!.requestParts += 1
            calls[id]!.sent = now
            return
        }
        if calls.count >= Self.maxCalls, calls[id] == nil, let oldest = calls.min(by: { $0.value.start < $1.value.start }) {
            out.append(transaction(oldest.value, nil, .unanswered, at: nil))
            calls[oldest.key] = nil
        }
        let context = UInt16(Self.number(message, 20, 2))
        var object: UUID?
        if flags & 0x80 != 0, message.count >= 40 { object = Self.uuid(message.dropFirst(24)) }
        let call = Call(
            interface: contexts[context], operation: UInt16(Self.number(message, 22, 2)), object: object, start: now, sent: now,
            bytesOut: length, requestParts: 1)
        if let earlier = calls.updateValue(call, forKey: id) { out.append(transaction(earlier, nil, .unanswered, at: nil)) }
    }

    private static func uuid(_ data: Data) -> UUID {
        let b = Array(data.prefix(16))
        return UUID(uuid: (b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]))
    }

    private mutating func response(_ message: Data, _ length: Int, at now: Duration, into out: inout [Transaction]) {
        guard message.count >= 16 else { return }
        let (isLast, id) = (message[message.startIndex + 3] & 2 != 0, Self.number(message, 12, 4))
        guard calls[id] != nil else {
            // The call itself was lost, or came before the capture.
            if isLast { endLogin(isOK: true, code: nil, at: now, into: &out) }
            return
        }
        calls[id]!.bytesIn += length
        calls[id]!.answerParts += 1
        guard isLast, let call = calls.removeValue(forKey: id) else { return }
        out.append(transaction(call, "OK", .ok, at: now))
        endLogin(isOK: true, code: nil, at: now, into: &out)
    }

    /// The third message of a login has no answer of its own, but the next call shows how it went.
    private mutating func endLogin(isOK: Bool, code: String?, at now: Duration, into out: inout [Transaction]) {
        guard logins.hasProof, let login = logins.answer(nil, goesOn: false, isOK: isOK, code: code, at: now) else { return }
        out.append(login)
    }

    private mutating func other(_ message: DCERPCMessage, _ isClient: Bool, at now: Duration, into out: inout [Transaction]) {
        switch message.body {
        case .bind(let list) where isClient:
            note(message)
            if let unfinished = ask(message, at: now) { out.append(unfinished) }
            if offers.count >= Self.maxOffers, let oldest = offers.min(by: { $0.value.start < $1.value.start }) {
                out.append(bind(oldest.value, nil, at: nil))
                offers[oldest.key] = nil
            }
            let offer = Offer(
                isChange: message.type == 14, contexts: list, start: now, bytes: message.fragmentLength, details: protection)
            if let earlier = offers.updateValue(offer, forKey: message.callID) { out.append(bind(earlier, nil, at: nil)) }
        case .bindAnswer(let address, let answers) where !isClient:
            if !address.isEmpty { self.address = address }
            let offer = offers.removeValue(forKey: message.callID)
            for (context, answer) in zip(offer?.contexts ?? [], answers) where answer.isAccepted {
                if contexts.count < Self.maxContexts || contexts[context.id] != nil { contexts[context.id] = context.interface }
            }
            if let offer { out.append(bind(offer, message, at: now)) }
            let token = message.authentication.isEmpty ? nil : message.authentication
            let isChallenge = token.flatMap(NTLMLogin.message) != nil
            if let login = logins.answer(token, goesOn: isChallenge || !logins.hasProof, isOK: true, code: nil, at: now) {
                out.append(login)
            }
        case .fault(let status) where !isClient:
            let name = DCERPCMessage.faultName(status) ?? String(format: "0x%08x", status)
            if var call = calls.removeValue(forKey: message.callID) {
                call.bytesIn += message.fragmentLength
                call.answerParts += 1
                out.append(transaction(call, "fault \(name)", .error, fault: name, at: now))
            }
            // Access denied, or a failure of the login. Other faults are about the call.
            endLogin(isOK: status != 5 && status != 0x721, code: name, at: now, into: &out)
        default:
            if message.type == 13, !isClient {
                let offer = offers.removeValue(forKey: message.callID)
                if let offer { out.append(bind(offer, message, at: now)) }
                if let login = logins.answer(nil, goesOn: false, isOK: false, code: message.bindRefusal, at: now) { out.append(login) }
            } else if message.type == 16, isClient {
                // The proof, in the third message of the login.
                if let unfinished = ask(message, at: now) { out.append(unfinished) }
            }
        }
    }

    private mutating func ask(_ message: DCERPCMessage, at now: Duration) -> Transaction? {
        message.authentication.isEmpty ? nil : logins.ask(message.authentication, at: now)
    }

    /// Notes who protects the calls from now on, and how.
    private mutating func note(_ message: DCERPCMessage) {
        guard let type = message.authenticationType else { return }
        var details = ProtocolDetails()
        switch type {
        case 9: details.add("auth", ServiceLogin.mechanism(message.authentication)?.lowercased() ?? "negotiate")
        case 10: details.add("auth", "ntlm")
        case 14: details.add("auth", "schannel")
        case 16: details.add("auth", "kerberos")
        case 68: details.add("auth", "netlogon")
        default: details.add("auth", "type \(type)")
        }
        switch message.authenticationLevel {
        case 5: details.add("protection", "signed")
        case 6: details.add("protection", "sealed")
        default: break
        }
        protection = details
    }

    // MARK: Transactions

    private func fill(_ buffers: inout [TransactionField: [UInt8]], _ facts: inout ProtocolFacts, _ details: inout ProtocolDetails) {
        let place = address ?? pipe.map { "\\PIPE\\" + $0 }
        if let place { buffers[.dcerpcPipe] = Array(place.utf8) }
        facts.add("namedPipe", place)
        details.add("carrier", carrier)
        details.add("pipe", pipe)
    }

    private static func name(_ interface: DCERPCMessage.Interface) -> String {
        interface.name ?? interface.uuid.uuidString.lowercased()
    }

    private func transaction(
        _ call: Call, _ response: String?, _ status: Transaction.Status, fault: String? = nil, at now: Duration?
    ) -> Transaction {
        let definition = call.interface?.definition
        let interface = call.interface.map(Self.name) ?? "unknown"
        let operation = definition?.operation(call.operation) ?? String(call.operation)
        var buffers: [TransactionField: [UInt8]] = [
            .dcerpcInterface: Array(interface.utf8), .dcerpcOperation: Array(operation.utf8),
        ]
        var (facts, details) = (ProtocolFacts(), ProtocolDetails())
        facts.add("kind", "request")
        facts.time = call.sent
        facts.add("endpoint", definition?.name ?? call.interface.map { "unknown-\(Self.name($0))" } ?? "unknown")
        facts.add("operation", definition?.operation(call.operation) ?? "unknown-\(call.operation)")
        fill(&buffers, &facts, &details)
        details.add("number", String(call.operation))
        details.add("object", call.object?.uuidString.lowercased())
        details.add("fault", fault)
        if call.requestParts > 1 { details.add("requestParts", String(call.requestParts)) }
        if call.answerParts > 1 { details.add("answerParts", String(call.answerParts)) }
        details.add(protection)
        return Transaction(
            type: "dcerpc", transport: .tcp, client: client, server: server, start: call.start,
            latency: now.map { max(.zero, $0 - call.start) }, status: status, query: "\(interface) \(operation)", response: response,
            bytesOut: call.bytesOut, bytesIn: call.bytesIn, buffers: buffers, details: details, facts: [facts])
    }

    /// A bind, or a change of it, with the answer of the server if it gave one.
    private func bind(_ offer: Offer, _ message: DCERPCMessage?, at now: Duration?) -> Transaction {
        let verb = offer.isChange ? "ALTER_CONTEXT" : "BIND"
        // Windows offers the same interface once for each encoding.
        var names: [String] = []
        for context in offer.contexts {
            let name = Self.name(context.interface)
            if !names.contains(name) { names.append(name) }
        }
        var buffers: [TransactionField: [UInt8]] = [
            .dcerpcInterface: Array(names.joined(separator: ",").utf8), .dcerpcOperation: Array(verb.utf8),
        ]
        var (facts, details) = (ProtocolFacts(), ProtocolDetails())
        facts.add("kind", "bind")
        var (response, status) = (String?.none, Transaction.Status.unanswered)
        if let reason = message?.bindRefusal {
            (response, status) = ("refused: \(reason)", .error)
        } else if case .bindAnswer(_, let answers)? = message?.body {
            let accepted = zip(offer.contexts, answers).filter { $0.1.isAccepted }
            // 3 answers an offer of features, and not of an interface.
            let refused = zip(offer.contexts, answers).filter { $0.1.result == 1 || $0.1.result == 2 }
            for (context, answer) in accepted { details.add("encoding", answer.encoding.name ?? context.encodings.first?.name) }
            for (context, answer) in refused {
                details.add("refused", "\(Self.name(context.interface)) \(context.encodings.first?.name ?? "other"): \(answer.reasonName)")
            }
            if accepted.isEmpty {
                (response, status) = ("refused: \(refused.first?.1.reasonName ?? "no reason given")", .error)
            } else {
                (response, status) = ("accepted", .ok)
            }
        }
        fill(&buffers, &facts, &details)
        details.add(offer.details)
        return Transaction(
            type: "dcerpc", transport: .tcp, client: client, server: server, start: offer.start,
            latency: now.map { max(.zero, $0 - offer.start) }, status: status, query: "\(verb) \(names.joined(separator: ","))",
            response: response, bytesOut: offer.bytes, bytesIn: message?.fragmentLength ?? 0, buffers: buffers, details: details,
            facts: [facts])
    }
}

// MARK: - TCP

/// Reports the calls of DCE-RPC over TCP with their answers.
///
/// Port 135 tells clients where a service is, which can be any port. The first message of a
/// connection is recognized by its content, so nothing has to follow what port 135 says.
public struct DCERPCConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [135]

    private var reader: RemoteCallReader

    public init(connection: TCPConnectionID) {
        reader = RemoteCallReader(carrier: "tcp", client: connection.client, server: connection.server)
    }

    public static func matchesContent(_ data: Data) -> Bool { DCERPCMessage.looksLikeBind(data) }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            var out: [Transaction] = []
            reader.read(data, from: side, at: now, into: &out)
            return out
        case .gap(let side, let count):
            reader.lose(count, from: side)
            return []
        case .closed: return reader.finish()
        }
    }
}

// MARK: - Named pipes

/// The open pipes of an SMB connection, and the calls in them. SMB 1 and 2 share this, and
/// differ in the handles of their files.
struct RemoteCallPipes<Handle: Hashable & Sendable>: Sendable {
    private let client, server: FlowEndpoint
    private var readers: [Int: RemoteCallReader] = [:]
    private var handles: [Handle: Int] = [:]
    private var count = 0
    private static var maxPipes: Int { 1024 }

    init(client: FlowEndpoint, server: FlowEndpoint) { (self.client, self.server) = (client, server) }

    /// The number of a pipe that the client opens, or `nil` if there are too many.
    mutating func open(_ name: String) -> Int? {
        guard readers.count < Self.maxPipes else { return nil }
        count += 1
        // Some clients give the whole path.
        let path = name.uppercased()
        var short = Substring(name)
        for start in ["\\PIPE\\", "PIPE\\", "\\"] where path.hasPrefix(start) {
            short = name.dropFirst(start.count)
            break
        }
        readers[count] = RemoteCallReader(carrier: "smb", pipe: String(short), client: client, server: server)
        return count
    }

    /// The server opened the pipe under this handle.
    mutating func confirm(_ pipe: Int, as handle: Handle) {
        if handles.count > 2 * Self.maxPipes { handles = handles.filter { readers[$0.value] != nil } }
        handles[handle] = pipe
    }

    func find(_ handle: Handle) -> Int? { handles.isEmpty ? nil : handles[handle] }

    /// The pipe of a handle from before the capture, if the client sends a call to it.
    mutating func find(_ handle: Handle, sending data: Data) -> Int? {
        if let pipe = find(handle) { return pipe }
        guard let length = DCERPCMessage.length(of: data), length == data.count || DCERPCMessage.looksLikeBind(data),
            readers.count < Self.maxPipes
        else { return nil }
        count += 1
        readers[count] = RemoteCallReader(carrier: "smb", client: client, server: server)
        confirm(count, as: handle)
        return count
    }

    mutating func read(_ data: Data, _ pipe: Int, from side: StreamDirection, at now: Duration, into out: inout [Transaction]) {
        guard !data.isEmpty else { return }
        readers[pipe]?.read(data, from: side, at: now, into: &out)
    }

    /// A message of SMB is missing, which can have a part of any call.
    mutating func lose(from side: StreamDirection) {
        for pipe in readers.keys { readers[pipe]?.lose(.max, from: side) }
    }

    mutating func close(_ pipe: Int) -> [Transaction] {
        guard var reader = readers.removeValue(forKey: pipe) else { return [] }
        return reader.finish()
    }

    mutating func finish() -> [Transaction] {
        let all = readers.keys.sorted()
        return all.flatMap { close($0) }
    }
}
