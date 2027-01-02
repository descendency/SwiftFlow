import Foundation
import SwiftPacketCore

/// Reads the packets and counters that switches send with sFlow version 5.
struct SFlowReader: Sendable {
    /// A device can have several parts that count their messages on their own,
    /// and one address can send for several devices.
    private struct Agent: Hashable {
        let address: String
        let part: UInt32
    }
    private struct State: Sendable {
        var sequence: UInt32
        var names: [UInt32: String] = [:]
    }

    private static let registry = DecoderRegistry.standard
    private static let maxAgents = 1024
    private static let maxNames = 4096
    private var agents: [Agent: State] = [:]

    /// NetFlow starts with a version of two bytes, which are never 0.
    static func accepts(_ datagram: Data) -> Bool { datagram.starts(with: [0, 0, 0, 5]) }

    mutating func read(_ datagram: Data, from exporter: FlowEndpoint, to collector: FlowEndpoint) -> FlowExportReader.Message {
        var result = FlowExportReader.Message(format: "sflow")
        guard let message = try? SFlowDecoder().decode(datagram).layer as? SFlow, let samples = try? message.samples()
        else {
            result.isMalformed = true
            return result
        }
        let address = message.agentIPv4?.description ?? message.agentIPv6?.description ?? ""
        let key = Agent(address: address, part: message.subAgentID)
        if agents[key] == nil, agents.count >= Self.maxAgents { agents.removeAll() }
        var state = agents.removeValue(forKey: key) ?? State(sequence: message.sequenceNumber &- 1)
        // An old message, or one of a restarted agent, is no loss.
        let step = message.sequenceNumber &- state.sequence
        if step > 1, step < 1 << 31 { result.missed = Int(step - 1) }
        if step < 1 << 31 || step < UInt32.max - 1000 { state.sequence = message.sequenceNumber }
        defer { agents[key] = state }

        for sample in samples {
            switch sample.kind {
            case .counters:
                var counters = ExportedCounters(
                    exporter: exporter, collector: collector, agent: address, subAgent: message.subAgentID,
                    sourceType: Self.sourceTypes[sample.source.type] ?? String(sample.source.type),
                    sourceIndex: sample.source.index, uptimeSeconds: Double(message.uptimeMilliseconds) / 1000)
                counters.read(sample.counterRecords)
                if let interface = counters.interface, let name = interface.name {
                    if state.names.count >= Self.maxNames { state.names.removeAll() }
                    state.names[interface.index] = name
                }
                result.counters.append(counters)
            case .flow, .discarded:
                let none = FlowEndpoint(address: .v4([0, 0, 0, 0]))
                var flow = ExportedFlow(
                    format: "sflow", version: 5, exporter: exporter, collector: collector, domain: message.subAgentID,
                    source: none, destination: none, transport: TransportProtocol(rawValue: 0))
                guard flow.read(sample, agent: address) else {
                    result.otherPackets += 1
                    continue
                }
                flow.inputName = flow.input.flatMap { state.names[$0] }
                flow.outputName = flow.output.flatMap { state.names[$0] }
                result.flows.append(flow)
            }
        }
        return result
    }

    private static let sourceTypes: [UInt32: String] = [0: "interface", 1: "vlan", 2: "entity"]

    fileprivate static func packet(_ header: SFlowFlowRecord.Header) -> Packet? {
        switch header.proto {
        case 1: return Packet.decode(header.bytes, startingAt: .ethernet, using: registry)
        case 11: return Packet.decode(header.bytes, startingAt: .ipv4, using: registry)
        case 12: return Packet.decode(header.bytes, startingAt: .ipv6, using: registry)
        default: return nil
        }
    }
}

// MARK: - Packets

extension ExportedFlow {
    /// Describes one sampled packet. Returns false if it is not one of IP.
    fileprivate mutating func read(_ sample: SFlowSample, agent: String) -> Bool {
        var details = ProtocolDetails()
        details.add("agent", agent)
        var hasAddresses = false
        // The agent can send the start of the packet, or the fields that it
        // read, or both.
        for case .header(let header) in sample.flowRecords {
            details.add("frameLength", String(header.frameLength))
            guard let packet = SFlowReader.packet(header) else { continue }
            if let frame = packet.layer(Ethernet.self) {
                details.add("sourceMacAddress", frame.source.description)
                details.add("destinationMacAddress", frame.destination.description)
            }
            hasAddresses = read(packet)
            break
        }
        for record in sample.flowRecords {
            switch record {
            case .ethernet(let frame) where details["frameLength"].isEmpty:
                details.add("frameLength", String(frame.length))
                details.add("sourceMacAddress", frame.source.description)
                details.add("destinationMacAddress", frame.destination.description)
            case .ip(let fields) where !hasAddresses:
                hasAddresses = read(fields)
            default: details.add(record)
            }
        }
        guard hasAddresses else { return false }
        packets = 1
        samplingInterval = sample.samplingRate
        details.add("samplePool", sample.samplePool.map(String.init))
        if let drops = sample.drops, drops > 0 { details.add("drops", String(drops)) }
        if case .index(let number)? = sample.input, number > 0 { input = number }
        switch sample.output {
        case .index(let number)? where number > 0: output = number
        case .discarded(let reason)?: details.add("discardReason", String(reason))
        case .multiple(let count)?: details.add("outputCount", String(count))
        default: break
        }
        self.details = details
        return true
    }

    private mutating func read(_ fields: SFlowPacketFields) -> Bool {
        switch (fields.source, fields.destination) {
        case (.ipv4(let from), .ipv4(let to)):
            source = FlowEndpoint(address: IPAddress(from), port: fields.sourcePort)
            destination = FlowEndpoint(address: IPAddress(to), port: fields.destinationPort)
        case (.ipv6(let from), .ipv6(let to)):
            source = FlowEndpoint(address: IPAddress(from), port: fields.sourcePort)
            destination = FlowEndpoint(address: IPAddress(to), port: fields.destinationPort)
        default: return false
        }
        transport = TransportProtocol(rawValue: fields.proto.rawValue)
        typeOfService = fields.typeOfService
        bytes = UInt64(fields.length)
        if transport == .tcp { tcpFlags = TCPFlagSet(rawValue: UInt16(fields.tcpFlags)) }
        return true
    }

    /// Reads the outer IP header of a packet, whose end is often cut off.
    private mutating func read(_ packet: Packet) -> Bool {
        var hasAddresses = false
        for layer in packet.layers {
            if hasAddresses, layer is IPv4 || layer is IPv6 { break }
            if let header = layer as? IPv4 {
                source = FlowEndpoint(address: IPAddress(header.sourceAddress))
                destination = FlowEndpoint(address: IPAddress(header.destinationAddress))
                transport = TransportProtocol(rawValue: header.proto.rawValue)
                typeOfService = header.dscp << 2 | header.ecn
                bytes = UInt64(header.totalLength)
                hasAddresses = true
            } else if let header = layer as? IPv6 {
                source = FlowEndpoint(address: IPAddress(header.sourceAddress))
                destination = FlowEndpoint(address: IPAddress(header.destinationAddress))
                transport = TransportProtocol(rawValue: header.nextHeader.rawValue)
                typeOfService = header.trafficClass
                bytes = UInt64(header.payloadLength + 40)
                hasAddresses = true
            } else if hasAddresses, let segment = layer as? TCP {
                // Options of IPv6 may stand between the headers.
                transport = .tcp
                source = FlowEndpoint(address: source.address, port: segment.sourcePort)
                destination = FlowEndpoint(address: destination.address, port: segment.destinationPort)
                tcpFlags = TCPFlagSet(rawValue: segment.flags.rawValue)
                break
            } else if hasAddresses, let datagram = layer as? UDP {
                transport = .udp
                source = FlowEndpoint(address: source.address, port: datagram.sourcePort)
                destination = FlowEndpoint(address: destination.address, port: datagram.destinationPort)
                break
            }
        }
        if transport == .tcp, tcpFlags == nil { tcpFlags = TCPFlagSet(rawValue: 0) }
        return hasAddresses
    }
}

extension ProtocolDetails {
    /// Adds what an agent knows about the path of a packet, with the names of
    /// IPFIX where it has one.
    fileprivate mutating func add(_ record: SFlowFlowRecord) {
        func family(_ address: SFlowAddress) -> String? {
            switch address {
            case .unknown: return nil
            case .ipv4: return "IPv4"
            case .ipv6: return "IPv6"
            }
        }
        switch record {
        case .switch(let path):
            add("vlanId", String(path.sourceVLAN))
            add("postVlanId", String(path.destinationVLAN))
        case .router(let path):
            guard let family = family(path.nextHop) else { return }
            add("ipNextHop\(family)Address", path.nextHop.description)
            add("source\(family)PrefixLength", String(path.sourcePrefixLength))
            add("destination\(family)PrefixLength", String(path.destinationPrefixLength))
        case .gateway(let path):
            if let family = family(path.nextHop) { add("bgpNextHop\(family)Address", path.nextHop.description) }
            add("bgpSourceAsNumber", String(path.sourceAS))
            add("bgpDestinationAsNumber", path.path.last?.numbers.last.map(String.init))
        case .user(let user):
            add("sourceUser", user.source)
            add("destinationUser", user.destination)
        case .url(let request):
            add("url", request.url)
            add("host", request.host)
        case .mpls(let path):
            add("mplsLabels", path.incoming.prefix(16).map { String($0 >> 12) })
            add("postMplsLabels", path.outgoing.prefix(16).map { String($0 >> 12) })
        case .nat(let path):
            if let family = family(path.source) { add("postNATSource\(family)Address", path.source.description) }
            if let family = family(path.destination) { add("postNATDestination\(family)Address", path.destination.description) }
        case .header, .ethernet, .ip, .other: break
        }
    }
}

// MARK: - Counters

extension ExportedCounters {
    fileprivate mutating func read(_ records: [SFlowCounterRecord]) {
        var details = ProtocolDetails()
        var name: String?
        for record in records {
            switch record {
            case .interface(let counters):
                interface = Interface(
                    index: counters.index, type: counters.type, speed: counters.speed,
                    duplex: [1: "full", 2: "half", 3: "in", 4: "out"][counters.direction],
                    isEnabled: counters.isEnabled, isUp: counters.isUp, isPromiscuous: counters.isPromiscuous,
                    inBytes: counters.inOctets, inUnicast: counters.inUnicast, inMulticast: counters.inMulticast,
                    inBroadcast: counters.inBroadcast, inDiscards: counters.inDiscards, inErrors: counters.inErrors,
                    inUnknownProtocols: counters.inUnknownProtocols, outBytes: counters.outOctets,
                    outUnicast: counters.outUnicast, outMulticast: counters.outMulticast,
                    outBroadcast: counters.outBroadcast, outDiscards: counters.outDiscards,
                    outErrors: counters.outErrors)
            case .ethernet(let counters):
                for (name, count) in zip(SFlowCounterRecord.ethernetNames, counters) { details.add(name, String(count)) }
            case .vlan(let counters):
                details.add("vlan", String(counters.id))
                details.add("octets", String(counters.octets))
                details.add("unicast", String(counters.unicast))
                details.add("multicast", String(counters.multicast))
                details.add("broadcast", String(counters.broadcast))
                details.add("discards", String(counters.discards))
            case .processor(let state):
                // Percent.
                details.add("load5Seconds", state.load5Seconds.map { String(Double($0) / 100) })
                details.add("load1Minute", state.load1Minute.map { String(Double($0) / 100) })
                details.add("load5Minutes", state.load5Minutes.map { String(Double($0) / 100) })
                details.add("totalMemory", String(state.totalMemory))
                details.add("freeMemory", String(state.freeMemory))
            case .portName(let text): name = text
            case .other: break
            }
        }
        interface?.name = name
        self.details = details.isEmpty ? nil : details
    }
}
