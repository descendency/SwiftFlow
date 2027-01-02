import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// NetBIOS: names on UDP 137, datagrams on UDP 138, sessions on TCP 139.
// ─────────────────────────────────────────────────────────────────────

// MARK: - Name service (UDP/137)

extension DNSMessageView {
    static let netBIOSPort: UInt16 = 137

    /// A message of the name service, which has the form of DNS. A name is written with its
    /// suffix, such as `FILES<20>`.
    init(netBIOS dns: DNS) {
        func name(_ text: String) -> String { NetBIOSName(encoded: text)?.description ?? text }
        // An answer does not repeat the question, but tells the name. One without a record has the type NULL.
        let asked = dns.questions.first.map { ($0.name, $0.type) } ?? dns.answers.first.map { ($0.name, $0.type == 10 ? 32 : $0.type) }
        let operation = NetBIOSRecord.operation(dns.opcode)
        var (answers, details) = ([DNSAnswer](), ProtocolDetails())
        if dns.opcode != 0 { details.add("opcode", operation) }
        for (isSet, flag) in [
            (dns.isResponse && dns.authoritativeAnswer, "AA"), (dns.truncated, "TC"), (dns.recursionDesired, "RD"),
            (dns.isResponse && dns.recursionAvailable, "RA"), (dns.isBroadcast, "B"),
        ] where isSet { details.add("flags", flag) }
        for record in (dns.answers + dns.additionals).prefix(64) {
            let type = Self.typeName(record.type)
            var values: [String] = []
            switch NetBIOSRecord(record) {
            case .addresses(let addresses)?:
                for address in addresses {
                    values.append(address.address.description)
                    details.add("nodeType", address.nodeType)
                    if address.isGroup { details.add("kind", "group") }
                }
            case .status(let names, let hardware)?:
                values = names.map { $0.name.description }
                details.add("hardware", hardware?.description)
            case nil: break
            }
            if dns.isResponse {
                answers += values.map { DNSAnswer(name: name(record.name), typeName: type, rdata: $0, ttl: record.ttl) }
            } else {
                details.add("address", values)
            }
        }
        self.init(
            transactionID: dns.id, isResponse: dns.isResponse,
            questionSummary: asked.map { "\(Self.typeName($0.1)) \(name($0.0))" }, queryName: asked.map { name($0.0) },
            responseSummary: dns.isResponse ? "\(DNSNames.responseCode(UInt16(dns.responseCode))), \(answers.count) answer(s)" : nil,
            isError: dns.isResponse && dns.responseCode != 0, answers: answers)
        self.details = details
        isBroadcast = dns.isBroadcast
        header = DNSHeader(
            id: dns.id, opcode: dns.opcode, queryType: asked?.1, queryClass: dns.questions.first?.recordClass,
            responseCode: dns.isResponse ? UInt16(dns.responseCode) : nil, isAuthoritative: dns.isResponse && dns.authoritativeAnswer,
            isTruncated: dns.truncated, isRecursionDesired: dns.recursionDesired,
            isRecursionAvailable: dns.isResponse && dns.recursionAvailable, reserved: dns.isBroadcast ? 1 : 0,
            recordCount: dns.answers.count + dns.authorities.count + dns.additionals.count)
    }

    private static func typeName(_ type: UInt16) -> String {
        switch type {
        case 32: "NB"
        case 33: "NBSTAT"
        default: DNSNames.type(type)
        }
    }
}

extension DNS {
    /// The name service has this bit where DNS has the one that turns off checks.
    fileprivate var isBroadcast: Bool { checkingDisabled }
}

// MARK: - Datagram service (UDP/138)

extension ProtocolMessage {
    /// What a datagram is about, such as `host-announcement FILES`.
    init(_ datagram: NetBIOSDatagram) {
        self.init(type: "netbios", role: .report, id: "")
        let kind: String
        switch datagram.kind {
        case .directUnique: kind = "DATAGRAM"
        case .directGroup: kind = "GROUP_DATAGRAM"
        case .broadcast: kind = "BROADCAST"
        case .error: kind = "ERROR"
        case .query: kind = "QUERY"
        case .positiveReply: kind = "POSITIVE_REPLY"
        case .negativeReply: kind = "NEGATIVE_REPLY"
        }
        text = kind + (datagram.destination.map { " \($0)" } ?? "")
        set(.netbiosSource, datagram.source?.description)
        set(.netbiosDestination, datagram.destination?.description)
        if let code = datagram.errorCode {
            isError = true
            details.add("error", code == 0x82 ? "destination name not present" : code == 0x83 ? "invalid source name" : "invalid destination name")
        }
        guard let message = MailslotMessage.parse(datagram.content) else { return }
        details.add("mailslot", message.name)
        guard message.name.uppercased() == "\\MAILSLOT\\BROWSE", let browser = BrowserMessage(message.data) else { return }
        details.add("browser", browser.kind)
        switch browser {
        case .host(let host), .localMaster(let host), .domain(let host):
            details.add("name", host.name)
            details.add("version", host.version)
            details.add("comment", host.comment)
        case .announcementRequest(let name), .election(let name, _), .becomeBackup(let name), .masterAnnouncement(let name):
            details.add("name", name)
        case .backupList(let names): details.add("name", names)
        case .backupListRequest, .other: break
        }
    }
}

// MARK: - Session service (TCP/139)

/// Reports the setup of a NetBIOS session, and what SMB does in it.
public struct NetBIOSSessionAnalyzer: ProtocolAnalyzer, FileCarvingAnalyzer {
    public static let defaultPorts: [UInt16] = [139]

    private struct Request: Sendable {
        let called, calling: NetBIOSName
        let start: Duration
        let bytes: Int
    }

    private let id: TCPConnectionID
    private var client: ByteQueue? = ByteQueue()
    private var server: ByteQueue? = ByteQueue()
    private var request: Request?
    /// It passes over the messages that are read here.
    private var contents: SMB2ConnectionAnalyzer

    public init(connection: TCPConnectionID) { self.init(connection: connection, fileOptions: true) }

    init(connection: TCPConnectionID, fileOptions: FileOptions) {
        self.init(connection: connection, sessionKeys: [:], fileOptions: fileOptions)
    }

    init(connection: TCPConnectionID, sessionKeys: [UInt64: Data], fileOptions: FileOptions) {
        id = connection
        contents = SMB2ConnectionAnalyzer(connection: connection, sessionKeys: sessionKeys, fileOptions: fileOptions)
    }

    public static func matchesContent(_ data: Data) -> Bool {
        if case .message(.request, _) = NetBIOSSessionMessage.parse(data) { true } else { false }
    }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public var connectionDetails: ProtocolDetails { mutating get { contents.connectionDetails } }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        var out: [Transaction] = []
        switch event {
        case .data(.clientToServer, let data):
            client?.append(data)
            readClient(at: now)
        case .data(.serverToClient, let data):
            server?.append(data)
            out = readServer(at: now)
        case .gap: (client, server) = (nil, nil)
        case .closed: if let request { out = [transaction(request, nil, .unanswered, at: now)] }
        }
        return out + contents.handle(event, at: now)
    }

    private mutating func readClient(at now: Duration) {
        guard let bytes = client?.unread else { return }
        switch NetBIOSSessionMessage.parse(bytes) {
        case .incomplete: return
        case .message(.request(let called, let calling), let count):
            request = Request(called: called, calling: calling, start: now, bytes: count)
        default: break
        }
        // A client asks once, and what follows is for SMB.
        client = nil
    }

    private mutating func readServer(at now: Duration) -> [Transaction] {
        guard let bytes = server?.unread else { return [] }
        let parsed = NetBIOSSessionMessage.parse(bytes)
        if case .incomplete = parsed { return [] }
        server = nil
        guard let request, case .message(let message, let count) = parsed else { return [] }
        self.request = nil
        switch message {
        case .accepted: return [transaction(request, "accepted", .ok, count, at: now)]
        case .refused(let code):
            return [transaction(request, "refused: \(NetBIOSSessionMessage.reason(code))", .error, count, at: now)]
        case .redirected(let address, let port): return [transaction(request, "redirected to \(address):\(port)", .ok, count, at: now)]
        default: return [transaction(request, nil, .unanswered, at: now)]
        }
    }

    private func transaction(
        _ request: Request, _ response: String?, _ status: Transaction.Status, _ bytes: Int = 0, at now: Duration
    ) -> Transaction {
        let start = min(request.start, now)
        return Transaction(
            type: "netbios", transport: .tcp, client: id.client, server: id.server, start: start,
            latency: status == .unanswered ? nil : now - start, status: status, query: "SESSION \(request.called)", response: response,
            bytesOut: request.bytes, bytesIn: bytes,
            buffers: [
                .netbiosSource: Array(request.calling.description.utf8), .netbiosDestination: Array(request.called.description.utf8),
            ], details: ProtocolDetails())
    }
}
