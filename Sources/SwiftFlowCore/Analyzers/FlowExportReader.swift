import Foundation
import SwiftPacketCore

/// Reads the flow records that exporters send with NetFlow 5, NetFlow 9 and
/// IPFIX, and the sampled packets and counters of sFlow 5.
///
/// A record of NetFlow 9 or IPFIX makes sense only with its template, which an
/// exporter repeats over UDP. Records before the first template are counted as
/// unread.
public struct FlowExportReader: Sendable {
    public struct Configuration: Sendable {
        /// Ports of collectors.
        public var ports: [UInt16]
        /// How many exporters are remembered.
        public var maxExporters: Int
        /// An exporter with more templates starts over.
        public var maxTemplates: Int

        public init(ports: [UInt16] = [2055, 4739, 6343, 9995, 9996], maxExporters: Int = 4096, maxTemplates: Int = 1024) {
            self.ports = ports
            self.maxExporters = max(1, maxExporters)
            self.maxTemplates = max(1, maxTemplates)
        }
    }

    /// What one message says.
    public struct Message: Sendable {
        /// `netflow`, `ipfix` or `sflow`.
        public var format: String
        public var flows: [ExportedFlow] = []
        /// Counters of sFlow.
        public var counters: [ExportedCounters] = []
        /// Packets that sFlow sampled, but that are not of IP.
        public var otherPackets = 0
        /// What was lost before this message: flows of NetFlow 5, records of
        /// IPFIX and messages of NetFlow 9 and sFlow.
        public var missed = 0
        /// Sets of records without a template.
        public var unreadSets = 0
        /// The message breaks the rules of its format.
        public var isMalformed = false

        init(format: String) { self.format = format }
    }

    /// The collector can reach an exporter at several ports, and two exporters
    /// can share an address, so both ends with their ports name a session.
    struct Session: Hashable {
        let exporter: FlowEndpoint
        let collector: FlowEndpoint
    }

    private struct Exporter: Sendable {
        var session = NetFlowSession()
        var samples = SFlowReader()
        /// What options records said, by domain.
        var facts: [UInt32: Facts] = [:]
    }

    fileprivate struct Facts: Sendable {
        var sampling: UInt32?
        var interfaces: [UInt32: String] = [:]
        var applications: [Data: String] = [:]
    }

    private let configuration: Configuration
    private var exporters = LRUMap<Session, Exporter>()

    public init(configuration: Configuration = Configuration()) { self.configuration = configuration }

    func expects(port: UInt16) -> Bool { configuration.ports.contains(port) }

    /// Reads one message, which fills a datagram of UDP.
    public mutating func read(_ datagram: Data, from exporter: FlowEndpoint, to collector: FlowEndpoint) -> Message? {
        if SFlowReader.accepts(datagram) {
            return update(Session(exporter: exporter, collector: collector)) { state in
                state.samples.read(datagram, from: exporter, to: collector)
            }
        }
        guard let message = try? NetFlowDecoder().decode(datagram).layer as? NetFlow else { return nil }
        return read(message, from: exporter, to: collector)
    }

    /// Reads the messages of an IPFIX file (RFC 5655). The names of both ends
    /// are yours to choose, since the file has none.
    public mutating func read(file: Data, from exporter: FlowEndpoint, to collector: FlowEndpoint) -> [Message] {
        var stream = FlowExportStream()
        var messages: [Message] = []
        for message in stream.add(file) { messages.append(read(message, from: exporter, to: collector)) }
        if stream.isLost || stream.hasRest {
            var damaged = Message(format: "ipfix")
            damaged.isMalformed = true
            messages.append(damaged)
        }
        return messages
    }

    mutating func read(_ message: NetFlow, from exporter: FlowEndpoint, to collector: FlowEndpoint) -> Message {
        let key = Session(exporter: exporter, collector: collector)
        let limit = configuration.maxTemplates
        let result = update(key) { state in
            if state.session.templateCount > limit || state.facts.count > limit { state = Exporter() }
            return Self.read(message, key, &state)
        }
        return result ?? Message(format: "netflow")
    }

    private mutating func update(_ key: Session, _ read: (inout Exporter) -> Message) -> Message? {
        if !exporters.contains(key) {
            if exporters.count >= configuration.maxExporters { _ = exporters.popLRU() }
            exporters.upsert(key, value: Exporter())
        }
        return exporters.update(key, read)
    }

    /// A connection of TCP is a session of its own.
    mutating func forget(from exporter: FlowEndpoint, to collector: FlowEndpoint) {
        _ = exporters.remove(Session(exporter: exporter, collector: collector))
    }

    private static func read(_ message: NetFlow, _ key: Session, _ state: inout Exporter) -> Message {
        let format = message.version == 10 ? "ipfix" : "netflow"
        var result = Message(format: format)
        let domain = message.observationDomainID ?? UInt32(message.engine ?? 0)
        let contents: NetFlowContents
        do {
            contents = try state.session.receive(message)
        } catch {
            result.isMalformed = true
            return result
        }
        // An old message, or one of a restarted exporter, is no loss.
        if let missed = contents.missedCount, missed < 1 << 31 { result.missed = Int(missed) }
        result.unreadSets = contents.unknownSets.count
        func blank() -> ExportedFlow {
            let none = FlowEndpoint(address: key.exporter.address.isIPv6 ? .v6([UInt8](repeating: 0, count: 16)) : .v4([0, 0, 0, 0]))
            return ExportedFlow(
                format: format, version: message.version,
                exporter: key.exporter, collector: key.collector, domain: domain,
                source: none, destination: none, transport: TransportProtocol(rawValue: 0))
        }
        for record in message.records {
            var flow = blank()
            flow.read(record, of: message)
            result.flows.append(flow)
        }
        for record in contents.records {
            if record.isOptions {
                state.facts[domain, default: Facts()].note(record)
                continue
            }
            var flow = blank()
            // Some exporters send events and counters in the same way.
            guard flow.read(record, of: message) else { continue }
            if let facts = state.facts[domain] { facts.complete(&flow, record) }
            result.flows.append(flow)
        }
        return result
    }
}

// MARK: - What options records say

extension FlowExportReader.Facts {
    private static let limit = 4096

    mutating func note(_ record: NetFlowRecord) {
        if let interval = record.number("samplingInterval") ?? record.number("samplerRandomInterval") {
            sampling = UInt32(clamping: interval)
        } else if let interval = record.number("samplingPacketInterval"), let space = record.number("samplingPacketSpace"), interval > 0 {
            // So many packets are taken, and then so many are left out.
            sampling = UInt32(clamping: (interval &+ space) / interval)
        }
        let number = record.number("interface") ?? record.number("ingressInterface")
        if let number, let name = record.text("interfaceName"), interfaces.count < Self.limit {
            interfaces[UInt32(truncatingIfNeeded: number)] = name
        }
        if case .bytes(let id)? = record["applicationId"], let name = record.text("applicationName"),
            applications.count < Self.limit
        {
            applications[Data(id)] = name
        }
    }

    func complete(_ flow: inout ExportedFlow, _ record: NetFlowRecord) {
        if flow.samplingInterval == nil { flow.samplingInterval = sampling }
        if flow.inputName == nil { flow.inputName = flow.input.flatMap { interfaces[$0] } }
        if flow.outputName == nil { flow.outputName = flow.output.flatMap { interfaces[$0] } }
        if flow.application == nil, case .bytes(let id)? = record["applicationId"] {
            flow.application = applications[Data(id)]
        }
    }
}

// MARK: - Records

extension NetFlowRecord {
    fileprivate func number(_ name: String) -> UInt64? { self[name]?.number }
    fileprivate func text(_ name: String) -> String? {
        guard case .text(let text)? = self[name], !text.isEmpty else { return nil }
        return text
    }
    /// The first of several elements that say the same.
    fileprivate func first(_ names: String...) -> UInt64? {
        for name in names { if let value = number(name) { return value } }
        return nil
    }
}

extension NetFlowValue {
    fileprivate var number: UInt64? {
        if case .unsigned(let value) = self { return value }
        return nil
    }
    /// Short text for the details of a record.
    fileprivate var summary: String? {
        switch self {
        case .unsigned(let value): return String(value)
        case .signed(let value): return String(value)
        case .float(let value): return String(value)
        case .boolean(let value): return String(value)
        case .text(let text): return text
        case .ipv4(let address): return IPAddress(address).description
        case .ipv6(let address): return IPAddress(address).description
        case .mac(let address): return address.description
        case .time(let time): return String(Double(time) / 1e9)
        case .list(let values): return values.prefix(32).compactMap(\.summary).joined(separator: ",")
        case .records: return nil
        case .bytes(let bytes): return bytes.prefix(64).map { String(format: "%02x", $0) }.joined()
        }
    }
}

extension ExportedFlow {
    fileprivate mutating func read(_ record: NetFlowV5Record, of message: NetFlow) {
        transport = TransportProtocol(rawValue: record.proto.rawValue)
        source = FlowEndpoint(address: IPAddress(record.sourceAddress), port: record.sourcePort)
        destination = FlowEndpoint(address: IPAddress(record.destinationAddress), port: record.destinationPort)
        typeOfService = record.typeOfService
        if transport == .tcp { tcpFlags = TCPFlagSet(rawValue: UInt16(record.tcpFlags)) }
        packets = UInt64(record.packetCount)
        bytes = UInt64(record.octetCount)
        start = Self.date(uptime: record.firstUptimeMilliseconds, of: message)
        end = Self.date(uptime: record.lastUptimeMilliseconds, of: message)
        input = UInt32(record.inputInterface)
        output = UInt32(record.outputInterface)
        if let sampling = message.sampling, sampling & 0x3FFF > 1 { samplingInterval = UInt32(sampling & 0x3FFF) }
        var details = ProtocolDetails()
        details.add("ipNextHopIPv4Address", IPAddress(record.nextHop).description)
        details.add("bgpSourceAsNumber", String(record.sourceAS))
        details.add("bgpDestinationAsNumber", String(record.destinationAS))
        details.add("sourceIPv4PrefixLength", String(record.sourcePrefixLength))
        details.add("destinationIPv4PrefixLength", String(record.destinationPrefixLength))
        self.details = details
    }

    /// The exporter counts milliseconds since its start, and starts over after 49 days.
    private static func date(uptime: UInt32, of message: NetFlow) -> Date {
        let age = Int32(bitPattern: message.sysUptimeMilliseconds &- uptime)
        let seconds = Double(message.unixSeconds) + Double(message.unixNanoseconds) / 1e9
        return Date(timeIntervalSince1970: seconds - Double(age) / 1000)
    }

    /// Returns whether the record describes a flow.
    fileprivate mutating func read(_ record: NetFlowRecord, of message: NetFlow) -> Bool {
        var (from, to): (IPAddress?, IPAddress?)
        var (fromPort, toPort): (UInt16, UInt16) = (0, 0)
        var rest = ProtocolDetails()
        for field in record.fields {
            guard let name = field.name else {
                let company = field.enterprise.map { "\($0)." } ?? ""
                rest.add("\(company)\(field.element)", field.value.summary)
                continue
            }
            if field.isReverse {
                let number = field.value.number
                switch name {
                case "packetDeltaCount", "packetTotalCount": reversePackets = number
                case "octetDeltaCount", "octetTotalCount": reverseBytes = number
                case "tcpControlBits": reverseTCPFlags = number.map { TCPFlagSet(rawValue: UInt16(truncatingIfNeeded: $0)) }
                default: rest.add("reverse." + name, field.value.summary)
                }
                continue
            }
            switch (name, field.value) {
            case ("sourceIPv4Address", .ipv4(let address)): from = IPAddress(address)
            case ("sourceIPv6Address", .ipv6(let address)):
                // A template for both families leaves one of them empty.
                if from == nil || !address.isUnspecified { from = IPAddress(address) }
            case ("destinationIPv4Address", .ipv4(let address)): to = IPAddress(address)
            case ("destinationIPv6Address", .ipv6(let address)):
                if to == nil || !address.isUnspecified { to = IPAddress(address) }
            case ("sourceTransportPort", .unsigned(let port)): fromPort = UInt16(truncatingIfNeeded: port)
            case ("destinationTransportPort", .unsigned(let port)): toPort = UInt16(truncatingIfNeeded: port)
            case ("protocolIdentifier", .unsigned(let number)):
                transport = TransportProtocol(rawValue: UInt8(truncatingIfNeeded: number))
            case ("ipClassOfService", .unsigned(let value)): typeOfService = UInt8(truncatingIfNeeded: value)
            case ("tcpControlBits", .unsigned(let bits)): tcpFlags = TCPFlagSet(rawValue: UInt16(truncatingIfNeeded: bits))
            case ("ingressInterface", .unsigned(let number)): input = UInt32(truncatingIfNeeded: number)
            case ("egressInterface", .unsigned(let number)): output = UInt32(truncatingIfNeeded: number)
            case ("interfaceName", .text(let name)) where !name.isEmpty: inputName = name
            case ("applicationName", .text(let name)) where !name.isEmpty: application = name
            case ("samplingInterval", .unsigned(let interval)): samplingInterval = UInt32(truncatingIfNeeded: interval)
            case ("flowEndReason", .unsigned(let reason)):
                let names = ["idle", "active", "end", "forced", "resources"]
                endReason = (1...5).contains(reason) ? names[Int(reason) - 1] : String(reason)
            case ("octetDeltaCount", _), ("packetDeltaCount", _), ("octetTotalCount", _), ("packetTotalCount", _),
                ("initiatorOctets", _), ("initiatorPackets", _), ("responderOctets", _), ("responderPackets", _):
                break
            default:
                if !Self.isTime(name) { rest.add(name, field.value.summary) }
            }
        }
        guard let from, let to else { return false }
        source = FlowEndpoint(address: from, port: fromPort)
        destination = FlowEndpoint(address: to, port: toPort)
        if transport != .tcp { (tcpFlags, reverseTCPFlags) = (nil, nil) }
        packets = record.first("packetDeltaCount", "packetTotalCount", "initiatorPackets")
        bytes = record.first("octetDeltaCount", "octetTotalCount", "initiatorOctets")
        reversePackets = reversePackets ?? record.number("responderPackets")
        reverseBytes = reverseBytes ?? record.number("responderOctets")
        start = Self.time("flowStart", record, message)
        end = Self.time("flowEnd", record, message)
        if let start, end == nil, let length = record.number("flowDurationMilliseconds") {
            end = start.addingTimeInterval(Double(length) / 1000)
        }
        details = rest.isEmpty ? nil : rest
        return true
    }

    private static func isTime(_ name: String) -> Bool {
        name.hasPrefix("flowStart") || name.hasPrefix("flowEnd") || name.hasPrefix("flowDuration")
            || name == "systemInitTimeMilliseconds"
    }

    private static func time(_ name: String, _ record: NetFlowRecord, _ message: NetFlow) -> Date? {
        for unit in ["Milliseconds", "Nanoseconds", "Microseconds", "Seconds"] {
            if case .time(let time)? = record[name + unit] { return Date(timeIntervalSince1970: Double(time) / 1e9) }
        }
        if let ago = record.number(name + "DeltaMicroseconds") {
            return Date(timeIntervalSince1970: Double(message.unixSeconds) - Double(ago) / 1e6)
        }
        guard let uptime = record.number(name + "SysUpTime") else { return nil }
        if message.version == 9 { return date(uptime: UInt32(truncatingIfNeeded: uptime), of: message) }
        guard case .time(let start)? = record["systemInitTimeMilliseconds"] else { return nil }
        return Date(timeIntervalSince1970: Double(start) / 1e9 + Double(uptime) / 1000)
    }
}

// MARK: - Connections

/// Cuts the messages of IPFIX out of a TCP connection.
struct FlowExportStream: Sendable {
    private var buffer = ByteQueue()
    /// After a loss nothing says where the next message starts.
    private(set) var isLost = false

    /// A message is not complete yet.
    var hasRest: Bool { !buffer.isEmpty }

    mutating func lose() {
        buffer.removeAll()
        isLost = true
    }

    mutating func add(_ data: Data) -> [NetFlow] {
        guard !isLost else { return [] }
        buffer.append(data)
        var messages: [NetFlow] = []
        do {
            while let (message, count) = try NetFlow.parse(stream: buffer.unread) {
                messages.append(message)
                buffer.removeFirst(count)
            }
        } catch {
            lose()
        }
        return messages
    }
}
