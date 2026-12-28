import Foundation
import SwiftPacketCore
import Testing

import SwiftFlowCore

@testable import SwiftFlow

/// F3: Community ID v1, including the ICMP type/code folding the spec
/// requires (and SwiftBeat skipped). Golden values were generated with an
/// independent implementation of the corelight/community-id-spec algorithm,
/// itself validated against the spec's canonical TCP vector.
@Suite("Community ID")
struct CommunityIDTests {
    private func ep(_ address: String, _ port: UInt16 = 0) -> FlowEndpoint {
        FlowEndpoint(address: IPAddress(address)!, port: port)
    }

    @Test("Matches the canonical v1 TCP test vector")
    func canonicalVector() {
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .tcp,
            source: ep("128.232.110.120", 34855),
            destination: ep("66.35.250.204", 80))
        #expect(id == "1:LQU9qZlK+B5F3KDmev6m5PMibrg=")
    }

    @Test("Both directions of a flow hash identically")
    func directionInvariant() {
        let forward = SwiftFlowCore.CommunityID.compute(
            transport: .udp,
            source: ep("10.0.0.2", 54321),
            destination: ep("8.8.8.8", 53))
        let reverse = SwiftFlowCore.CommunityID.compute(
            transport: .udp,
            source: ep("8.8.8.8", 53),
            destination: ep("10.0.0.2", 54321))
        #expect(forward == reverse)
        #expect(forward == "1:N57djTfSBnsMHb6PN5Wdd38OkaI=")
    }

    @Test("The seed changes the hash")
    func seed() {
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .tcp,
            source: ep("128.232.110.120", 34855),
            destination: ep("66.35.250.204", 80),
            seed: 1)
        #expect(id == "1:3V71V58M3Ksw/yuFALMcW0LAHvc=")
    }

    @Test("IPv6 TCP matches the reference")
    func ipv6TCP() {
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .tcp,
            source: ep("2001:db8::1", 5000),
            destination: ep("2001:db8::2", 443))
        #expect(id == "1:T5pM/ZFXyZC7Jj5+4C8XNJUu/pY=")
    }

    @Test("ICMP echo request and reply fold to one ID")
    func icmpEchoFolds() {
        let request = SwiftFlowCore.CommunityID.compute(
            transport: .icmp,
            source: ep("10.0.0.2"), destination: ep("192.0.2.1"),
            icmpType: 8, icmpCode: 0)
        let reply = SwiftFlowCore.CommunityID.compute(
            transport: .icmp,
            source: ep("192.0.2.1"), destination: ep("10.0.0.2"),
            icmpType: 0, icmpCode: 0)
        #expect(request == reply)
        #expect(request == "1:T6rtkN+E4x5s/OaoWd1XvhANNDA=")
    }

    @Test("An unpaired ICMP message hashes one-way")
    func icmpOneWay() {
        // Destination-unreachable (type 3) has no reply counterpart: the
        // port slots carry (type, code) and the endpoints keep their
        // orientation even though the source sorts higher.
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .icmp,
            source: ep("192.0.2.1"), destination: ep("10.0.0.2"),
            icmpType: 3, icmpCode: 1)
        #expect(id == "1:zUuHQhv7raHD2p08FKljSWshJ/I=")
    }

    @Test("ICMPv6 echo request and reply fold to one ID")
    func icmpv6EchoFolds() {
        let request = SwiftFlowCore.CommunityID.compute(
            transport: .icmpv6,
            source: ep("2001:db8::1"), destination: ep("2001:db8::2"),
            icmpType: 128, icmpCode: 0)
        let reply = SwiftFlowCore.CommunityID.compute(
            transport: .icmpv6,
            source: ep("2001:db8::2"), destination: ep("2001:db8::1"),
            icmpType: 129, icmpCode: 0)
        #expect(request == reply)
        #expect(request == "1:u2vMS3HiWth2lIMKHB1fjELshpQ=")
    }

    @Test("Additional ICMPv6 spec pairs (MLD, Node Info, HAAD) fold to one ID")
    func icmpv6AdditionalPairs() {
        for (reqType, repType) in [(UInt8(130), UInt8(131)), (139, 140), (144, 145)] {
            let request = SwiftFlowCore.CommunityID.compute(
                transport: .icmpv6,
                source: ep("2001:db8::1"), destination: ep("2001:db8::2"),
                icmpType: reqType, icmpCode: 0)
            let reply = SwiftFlowCore.CommunityID.compute(
                transport: .icmpv6,
                source: ep("2001:db8::2"), destination: ep("2001:db8::1"),
                icmpType: repType, icmpCode: 0)
            #expect(request != nil)
            #expect(request == reply)
        }
    }

    @Test("Portless protocols hash without port bytes")
    func portless() {
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .gre,
            source: ep("10.0.0.2"), destination: ep("192.0.2.1"))
        #expect(id == "1:qITbdC/J90r6vgIaSbuCjucjtAQ=")
        // Direction-insensitive too.
        let reverse = SwiftFlowCore.CommunityID.compute(
            transport: .gre,
            source: ep("192.0.2.1"), destination: ep("10.0.0.2"))
        #expect(id == reverse)
    }

    @Test("Mixed address families yield nil")
    func mixedFamilies() {
        let id = SwiftFlowCore.CommunityID.compute(
            transport: .tcp,
            source: ep("10.0.0.2", 1),
            destination: ep("2001:db8::1", 2))
        #expect(id == nil)
    }

    @Test("Agrees with SwiftPacket's implementation on random endpoints")
    func matchesSwiftPacket() {
        var generator = SystemRandomNumberGenerator()
        for round in 0..<2000 {
            let size = round % 2 == 0 ? 4 : 16
            func address() -> [UInt8] {
                // Few distinct bytes, so equal prefixes and addresses occur.
                (0..<size).map { _ in [0, 1, 0x7F, 0x80, 0xFF].randomElement(using: &generator)! }
            }
            let source = address(), destination = address()
            let ports = (UInt16.random(in: 0...3), UInt16.random(in: 0...3))
            let seed = UInt16.random(in: 0...2)
            let transport = [
                TransportProtocol.tcp, .udp, .sctp, .udpLite, .gre, .icmp, .icmpv6,
            ].randomElement(using: &generator)!
            let icmp = Bool.random() ? UInt8.random(in: 0...160) : nil
            #expect(
                SwiftFlowCore.CommunityID.compute(
                    transport: transport,
                    source: FlowEndpoint(address: IPAddress(bytes: source)!, port: ports.0),
                    destination: FlowEndpoint(address: IPAddress(bytes: destination)!, port: ports.1),
                    icmpType: icmp, icmpCode: icmp.map { $0 & 3 }, seed: seed)
                    == SwiftPacketCore.CommunityID.compute(
                        proto: IPProtocol(rawValue: transport.rawValue),
                        sourceIP: source, destinationIP: destination,
                        sourcePort: transport.carriesPorts ? ports.0 : nil,
                        destinationPort: transport.carriesPorts ? ports.1 : nil,
                        icmpType: icmp, icmpCode: icmp.map { $0 & 3 }, seed: seed))
        }
    }
}
