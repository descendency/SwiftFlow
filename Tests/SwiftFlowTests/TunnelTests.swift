import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

@Suite("Tunnels around flows")
struct TunnelTests {
    private final class Found: @unchecked Sendable {
        var flows: [SwiftFlowCore.Flow] = []
        var tunnels: [TunnelEvent] = []
        var weirds: [Weird] = []
        var transactions: [Transaction] = []
        var summary = FlowEngine.Summary()

        func flow(to port: UInt16) -> SwiftFlowCore.Flow? { flows.first { $0.responder.port == port } }
        func actions(_ kind: TunnelEvent.Kind) -> [TunnelEvent.Action] {
            tunnels.filter { $0.kind == kind }.map(\.action)
        }
    }

    typealias Layers = [any SerializableLayer]

    private static func ip(_ proto: UInt8, _ from: UInt8, _ to: UInt8, net: UInt8 = 0) -> any SerializableLayer {
        IPv4(
            proto: IPProtocol(rawValue: proto), sourceAddress: IPv4Address(10, net, 0, from),
            destinationAddress: IPv4Address(10, net, 0, to))
    }
    private static func udp(_ from: UInt8, _ to: UInt8, _ ports: (UInt16, UInt16), net: UInt8 = 0) -> Layers {
        [ip(17, from, to, net: net), UDP(sourcePort: ports.0, destinationPort: ports.1)]
    }
    private static func frame(_ type: EtherType = .ipv4) -> any SerializableLayer {
        Ethernet(destination: MACAddress(2, 0, 0, 0, 0, 1), source: MACAddress(2, 0, 0, 0, 0, 2), etherType: type)
    }
    private static func vxlan(_ from: UInt8, _ to: UInt8, net: UInt8 = 0) -> Layers {
        udp(from, to, (50_000 + UInt16(from), 4789), net: net) + [VXLAN(vni: 5), frame()] as Layers
    }
    private static func geneve(_ from: UInt8, _ to: UInt8) -> Layers {
        udp(from, to, (40_000, 6081)) + [Geneve(protocolType: .transparentEthernetBridging, vni: 1), frame()] as Layers
    }
    private static func gre(_ from: UInt8, _ to: UInt8, net: UInt8 = 0) -> Layers {
        [ip(47, from, to, net: net), GRE(protocolType: .ipv4)]
    }
    private static let question = Data("question".utf8)
    private static func inner(_ isAnswer: Bool = false, port: UInt16 = 9999) -> Layers {
        let (from, to): (UInt8, UInt8) = isAnswer ? (2, 1) : (1, 2)
        return udp(from, to, isAnswer ? (port, 7777) : (7777, port), net: 9) + [Payload(question)] as Layers
    }

    private func run(
        _ packets: [(at: Double, layers: Layers)], workers: Int = 0, maxTunnels: Int = 50_000
    ) async throws -> Found {
        let wires = try packets.map { packet in
            (packet.at, try serializeLayers(packet.layers, options: .init(fixLengths: true, computeChecksums: true)))
        }
        let source = AsyncStream<CapturedPacket> { stream in
            for (at, data) in wires {
                let info = CaptureInfo(
                    timestamp: Date(timeIntervalSince1970: 1_700_000_000 + at), captureLength: data.count,
                    originalLength: data.count)
                stream.yield(CapturedPacket(data: data, info: info, linkType: .raw))
            }
            stream.finish()
        }
        let found = Found()
        var bus = FlowEventBus()
        bus.subscribe {
            switch $0 {
            case .flow(let flow): found.flows.append(flow)
            case .tunnel(let tunnel): found.tunnels.append(tunnel)
            case .weird(let weird): found.weirds.append(weird)
            case .transaction(let transaction, _): found.transactions.append(transaction)
            default: break
            }
        }
        let engine = FlowEngine(
            analyzers: AnalyzerRegistry(), configuration: .init(weirdDetection: true, maxTunnels: maxTunnels))
        found.summary = workers == 0
            ? try await engine.run(source, bus: bus)
            : try await engine.runParallel(source, bus: bus, workers: workers, batchSize: 2)
        return found
    }

    @Test("the connections that are the tunnel are flows, and the flow inside names both", arguments: [0, 1, 4])
    func vxlan(workers: Int) async throws {
        let found = try await run(
            [(0, Self.vxlan(1, 2) + Self.inner()), (1, Self.vxlan(2, 1) + Self.inner(true)),
             (2, Self.vxlan(1, 2) + Self.inner())], workers: workers)
        #expect(found.summary.flows == 3 && found.flows.count == 3 && found.summary.packets == 3)
        let outer = found.flows.filter { $0.responder.port == 4789 }
        #expect(outer.map(\.service) == ["vxlan", "vxlan"] && outer.allSatisfy { $0.tunnelParents == nil && $0.tunnel == nil })
        let there = try #require(outer.first { $0.originator.port == 50_001 })
        let back = try #require(outer.first { $0.originator.port == 50_002 })
        #expect(there.originatorPackets == 2 && back.originatorPackets == 1)
        // 36 bytes inside, 14 for Ethernet and 8 for VXLAN.
        #expect(there.originatorBytes == 116 && there.originatorDatagramBytes == 172)
        let inside = try #require(found.flow(to: 9999))
        #expect(inside.tunnelParents == [there.uid, back.uid])
        #expect(inside.originatorPackets == 2 && inside.responderPackets == 1 && inside.tunnel?.encapsulation == "VXLAN")
        #expect(found.tunnels.filter { $0.action == .discover }.map(\.uid) == [there.uid, back.uid])
        #expect(Set(found.tunnels.filter { $0.action == .close }.map(\.uid)) == [there.uid, back.uid])
        #expect(found.tunnels.first?.originator == there.originator && found.tunnels.first?.responder == there.responder)
        #expect(found.weirds.isEmpty)
    }

    @Test("two hosts are one tunnel in both directions, without a flow and without an end", arguments: [0, 3])
    func gre(workers: Int) async throws {
        let found = try await run(
            [(0, Self.gre(1, 2) + Self.inner()), (1, Self.gre(2, 1) + Self.inner(true)),
             (2, [Self.ip(4, 5, 6)] + Self.inner(port: 53))], workers: workers)
        #expect(found.flows.count == 2 && found.tunnels.map(\.action) == [.discover, .discover])
        #expect(found.tunnels.map(\.kind) == [.gre, .ip] && found.tunnels.map(\.transport.rawValue) == [47, 4])
        #expect(found.tunnels.allSatisfy { $0.originator.port == 0 && $0.responder.port == 0 })
        #expect(found.flow(to: 9999)?.tunnelParents == [found.tunnels[0].uid!])
        #expect(found.flow(to: 53)?.tunnelParents == [found.tunnels[1].uid!])
    }

    @Test("only the innermost tunnel is the parent", arguments: [0, 2])
    func nested(workers: Int) async throws {
        let found = try await run([(0, Self.geneve(1, 2) + Self.vxlan(3, 4) + Self.inner())], workers: workers)
        let (outer, middle) = (try #require(found.flow(to: 6081)), try #require(found.flow(to: 4789)))
        #expect(outer.tunnelParents == nil && middle.tunnelParents == [outer.uid])
        #expect(found.flow(to: 9999)?.tunnelParents == [middle.uid])
        #expect(middle.tunnel?.encapsulation == "Geneve" && outer.service == "geneve" && middle.service == "vxlan")
        #expect(found.tunnels.filter { $0.action == .discover }.map(\.parent) == [nil, outer.uid])
        #expect(found.actions(.geneve) == [.discover, .close])
    }

    @Test("GRE in UDP is a tunnel of two hosts, and the UDP connection has no service", arguments: [0, 2])
    func greInUDP(workers: Int) async throws {
        let outer = Self.udp(1, 2, (50_000, 4754)) + [GRE(protocolType: .ipv4)] as Layers
        let found = try await run([(0, outer + Self.inner())], workers: workers)
        #expect(found.flow(to: 4754)?.service == nil && found.flow(to: 4754) != nil)
        #expect(found.tunnels.map(\.kind) == [.gre] && found.tunnels.first?.transport == .udp)
        #expect(found.flow(to: 9999)?.tunnelParents == found.tunnels.map { $0.uid! })
    }

    @Test("Teredo on any port", arguments: [0, 2])
    func teredo(workers: Int) async throws {
        let client = IPv6Address(string: "2001:0:4136:e378:8000:63bf:3fff:fdd2")!
        let inside: Layers = [
            IPv6(nextHeader: .udp, sourceAddress: client, destinationAddress: IPv6Address(string: "2001:db8::1")!),
            UDP(sourcePort: 7777, destinationPort: 9999), Payload(Self.question),
        ]
        let bubble = IPv6(nextHeader: .noNextHeader, sourceAddress: client, destinationAddress: IPv6Address(string: "2001:db8::1")!)
        let found = try await run(
            [(0, Self.udp(1, 2, (5000, 5001)) + [bubble]), (1, Self.udp(1, 2, (5000, 5001)) + inside)], workers: workers)
        let outer = try #require(found.flow(to: 5001))
        #expect(outer.service == "teredo" && outer.originatorPackets == 2)
        #expect(found.flow(to: 9999)?.tunnelParents == [outer.uid] && found.actions(.teredo) == [.discover, .close])
        // The bubble is no flow of its own.
        #expect(found.flows.count == 2)
        // Without an answer to it, there is a connection and no tunnel.
        let alone = try await run([(0, Self.udp(1, 2, (5000, 3544)) + [bubble])], workers: workers)
        #expect(alone.flows.map(\.service) == ["teredo"] && alone.tunnels.isEmpty)
    }

    @Test("calls of ONC RPC in a tunnel are read", arguments: [0, 2])
    func datagramsInside(workers: Int) async throws {
        // NULL of NFS 3 without credentials, and its answer.
        let call = Data([0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1, 0x86, 0xA3, 0, 0, 0, 3] + [UInt8](repeating: 0, count: 20))
        let answer = Data([0, 0, 0, 7, 0, 0, 0, 1] + [UInt8](repeating: 0, count: 16))
        let found = try await run(
            [(0, Self.vxlan(1, 2) + Self.udp(1, 2, (700, 2049), net: 9) + [Payload(call)] as Layers),
             (1, Self.vxlan(2, 1) + Self.udp(2, 1, (2049, 700), net: 9) + [Payload(answer)] as Layers)], workers: workers)
        #expect(found.transactions.map(\.type) == ["nfs"] && found.transactions.first?.status == .ok)
    }

    @Test("a tunnel with nothing but ARP in it is a flow with its service, and no more", arguments: [0, 2])
    func withoutIP(workers: Int) async throws {
        let arp = Self.udp(1, 2, (50_001, 4789)) + [VXLAN(vni: 5), Self.frame(.arp), Payload(Data(count: 28))] as Layers
        let found = try await run([(0, arp)], workers: workers)
        #expect(found.flows.map(\.service) == ["vxlan"] && found.tunnels.isEmpty && found.summary.flows == 1)
        let both = try await run([(0, arp), (1, Self.vxlan(1, 2) + Self.inner()), (2, arp)], workers: workers)
        #expect(both.flows.count == 2 && both.flow(to: 4789)?.originatorPackets == 3)
        #expect(both.actions(.vxlan) == [.discover, .close])
    }

    @Test("a packet in too many tunnels belongs to the last one that was opened", arguments: [0, 2])
    func depth(workers: Int) async throws {
        var layers: Layers = []
        for host in UInt8(1)...5 { layers += Self.vxlan(host, host + 100, net: host) }
        let found = try await run([(0, layers + Self.inner())], workers: workers)
        #expect(found.flows.count == 5 && found.flow(to: 9999) == nil)
        #expect(found.weirds.map(\.name) == ["exceeded_tunnel_max_depth"])
        let last = try #require(found.flows.first { $0.originator.port == 50_005 })
        #expect(found.weirds.first?.uid == last.uid && last.service == "vxlan" && last.tunnelParents?.count == 1)
        #expect(found.actions(.vxlan).filter { $0 == .discover }.count == 4)
    }

    @Test("a tunnel of two hosts expires, and comes back as another", arguments: [0, 2])
    func expiry(workers: Int) async throws {
        let plain = Self.inner(port: 1234)
        let found = try await run(
            [(0, Self.gre(1, 2) + Self.inner()), (3000, Self.gre(1, 2) + Self.inner()), (6000, plain), (6700, plain),
             (6800, Self.gre(1, 2) + Self.inner())], workers: workers)
        #expect(found.tunnels.map(\.action) == [.discover, .expire, .discover])
        #expect(found.tunnels[1].uid == found.tunnels[0].uid && found.tunnels[2].uid != found.tunnels[0].uid)
        #expect(found.tunnels[1].time.wallClock.timeIntervalSince1970 == 1_700_006_700)
    }

    @Test("a tunnel over UDP closes with its flow, and a new flow is a new tunnel", arguments: [0, 2])
    func timeout(workers: Int) async throws {
        let found = try await run(
            [(0, Self.vxlan(1, 2) + Self.inner()), (100, Self.vxlan(1, 2) + Self.inner())], workers: workers)
        #expect(found.actions(.vxlan) == [.discover, .close, .discover, .close])
        #expect(Set(found.tunnels.map(\.uid)).count == 2 && found.summary.flows == 4)
    }

    @Test("the number of tunnels is limited")
    func limit() async throws {
        let packets = (UInt8(1)...9).map { (at: Double($0), layers: Self.gre($0, 200) + Self.inner()) }
        let found = try await run(packets, maxTunnels: 4)
        #expect(found.actions(.gre).filter { $0 == .expire }.count == 5)
        #expect(found.flows.first?.tunnelParents?.count == 9)
    }

    @Test("the clients of a proxy are one tunnel each, if they got that far")
    func proxies() async throws {
        func connection(_ client: UInt8, port: UInt16, server: UInt16, _ parts: [(Bool, [UInt8])]) -> [(at: Double, layers: Layers)] {
            var (next, other) = (UInt32(100), UInt32(500))
            func segment(_ up: Bool, syn: Bool = false, ack: Bool = true, _ data: [UInt8] = []) -> (at: Double, layers: Layers) {
                let address = up ? Self.ip(6, client, 200) : Self.ip(6, 200, client)
                let tcp = TCP(
                    sourcePort: up ? port : server, destinationPort: up ? server : port,
                    sequenceNumber: up ? next : other, acknowledgmentNumber: ack ? (up ? other : next) : 0,
                    flags: syn ? (ack ? [.syn, .ack] : .syn) : .ack)
                let size = UInt32(data.count) + (syn ? 1 : 0)
                if up { next += size } else { other += size }
                return (0, [address, tcp, Payload(Data(data))])
            }
            return [segment(true, syn: true, ack: false), segment(false, syn: true)] + parts.map { segment($0.0, $0.1) }
        }
        let request: [UInt8] = [5, 1, 0, 1, 192, 0, 2, 1, 0, 80]
        let socks: [(Bool, [UInt8])] = [(true, [5, 1, 0]), (false, [5, 0]), (true, request), (false, [5, 5, 0, 1, 0, 0, 0, 0, 0, 0])]
        let refused: [(Bool, [UInt8])] = [(true, [5, 1, 2]), (false, [5, 255])]
        func connect(_ answer: String) -> [(Bool, [UInt8])] {
            [(true, Array("CONNECT a.test:99 HTTP/1.1\r\n\r\n".utf8)), (false, Array("HTTP/1.1 \(answer)\r\nContent-Length: 0\r\n\r\n".utf8))]
        }
        var packets = connection(1, port: 4000, server: 1080, socks) + connection(1, port: 4001, server: 1080, socks)
        packets += connection(2, port: 4002, server: 1080, refused) + connection(3, port: 4003, server: 8080, connect("200 OK"))
        packets += connection(4, port: 4004, server: 8080, connect("403 Forbidden"))
        let wires = packets
        let source = AsyncStream<CapturedPacket> { stream in
            for (index, packet) in wires.enumerated() {
                guard let data = try? serializeLayers(packet.layers) else { continue }
                let info = CaptureInfo(
                    timestampNanoseconds: 1_700_000_000_000_000_000 + Int64(index) * 1_000_000,
                    captureLength: data.count, originalLength: data.count)
                stream.yield(CapturedPacket(data: data, info: info, linkType: .raw))
            }
            stream.finish()
        }
        let found = Found()
        var bus = FlowEventBus()
        bus.subscribe { if case .tunnel(let tunnel) = $0 { found.tunnels.append(tunnel) } }
        var registry = AnalyzerRegistry()
        registry.register(HTTPConnectionAnalyzer.self)
        registry.register(SOCKSConnectionAnalyzer.self)
        _ = try await FlowEngine(analyzers: registry).run(source, bus: bus)
        #expect(found.tunnels.map(\.kind) == [.socks, .http] && found.tunnels.allSatisfy { $0.action == .discover && $0.uid == nil })
        #expect(found.tunnels.map(\.originator.description) == ["10.0.0.1", "10.0.0.3"])
        #expect(found.tunnels.map(\.responder.description) == ["10.0.0.200:1080", "10.0.0.200:8080"])
    }

    @Test("a stored flow without tunnels is read as before")
    func storedFlows() throws {
        var table = FlowTable()
        let (a, b) = (FlowEndpoint(address: .v4([10, 0, 0, 1]), port: 1), FlowEndpoint(address: .v4([10, 0, 0, 2]), port: 2))
        _ = table.observe(
            FlowPacket(
                key: FlowKey(transport: .udp, between: a, and: b), source: a, destination: b, transport: .udp, ipBytes: 60,
                payloadBytes: 10, timestamp: Date(timeIntervalSince1970: 1)))
        let flow = try #require(table.flush().first)
        let text = String(decoding: try JSONEncoder().encode(flow), as: UTF8.self)
        #expect(!text.contains("tunnelParents"))
        #expect(try JSONDecoder().decode(SwiftFlowCore.Flow.self, from: Data(text.utf8)) == flow)
    }
}
