import Foundation
import SwiftFlowCore
import SwiftPacketCore

// Throughput evidence for the F1 decode-once claim: the same packet mix
// decoded (a) once per packet through `DecodedSession` (StackDecoder,
// reusable typed slots), (b) once per packet through `Packet.decode` (boxed
// `[any Layer]`), and (c) the SwiftBeat status quo this library replaces —
// four independent `Packet.decode` calls per packet, one per consumer
// (connection tracking, inspection, weirds, reassembly).
//
// Run with: swift run -c release swiftflow-bench decode [iterations]

// MARK: - In-memory fixture frames (a small copy of the test harness builder)

private func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var index = 0
    while index < bytes.count {
        let high = UInt16(bytes[index]) << 8
        let low = index + 1 < bytes.count ? UInt16(bytes[index + 1]) : 0
        sum &+= UInt32(high | low)
        index += 2
    }
    while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
    return ~UInt16(sum)
}

private func frame(proto: UInt8, payload: [UInt8]) -> [UInt8] {
    var segment: [UInt8] = []
    func be16(_ v: UInt16, into a: inout [UInt8]) {
        a.append(UInt8(v >> 8))
        a.append(UInt8(v & 0xFF))
    }
    if proto == 17 {
        be16(54321, into: &segment)
        be16(53, into: &segment)
        be16(UInt16(8 + payload.count), into: &segment)
        be16(0, into: &segment)
        segment.append(contentsOf: payload)
    } else {
        be16(49152, into: &segment)
        be16(80, into: &segment)
        segment.append(contentsOf: [0, 0, 0, 1, 0, 0, 0, 0])  // seq/ack
        segment.append(0x50)
        segment.append(0x18)  // PSH+ACK
        be16(0xFFFF, into: &segment)
        be16(0, into: &segment)
        be16(0, into: &segment)
        segment.append(contentsOf: payload)
    }
    let source: [UInt8] = [10, 0, 0, 2], destination: [UInt8] = [93, 184, 216, 34]
    var pseudo = source + destination + [0, proto]
    be16(UInt16(segment.count), into: &pseudo)
    let checksum = internetChecksum(pseudo + segment)
    let checksumOffset = proto == 17 ? 6 : 16
    segment[checksumOffset] = UInt8(checksum >> 8)
    segment[checksumOffset + 1] = UInt8(checksum & 0xFF)

    var ip: [UInt8] = [0x45, 0]
    be16(UInt16(20 + segment.count), into: &ip)
    be16(0x1234, into: &ip)
    be16(0, into: &ip)
    ip.append(contentsOf: [64, proto, 0, 0])
    ip.append(contentsOf: source)
    ip.append(contentsOf: destination)
    let headerChecksum = internetChecksum(ip)
    ip[10] = UInt8(headerChecksum >> 8)
    ip[11] = UInt8(headerChecksum & 0xFF)

    var out: [UInt8] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]
    be16(0x0800, into: &out)
    return out + ip + segment
}

private let frames = [
    frame(proto: 6, payload: Array("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".utf8)),
    frame(proto: 17, payload: Array(repeating: 0x41, count: 64)),
    frame(proto: 6, payload: Array(repeating: 0x42, count: 512)),
]
private let decodePackets = frames.enumerated().map { index, bytes in
    CapturedPacket(
        data: Data(bytes),
        info: CaptureInfo(
            timestamp: Date(timeIntervalSince1970: 1_700_000_000 + Double(index)),
            captureLength: bytes.count, originalLength: bytes.count),
        linkType: .ethernet)
}

@inline(never)
private func measure(_ label: String, iterations: Int, _ body: () -> Int) -> Double {
    _ = body()  // warm up
    let start = ContinuousClock.now
    let sink = body()
    let elapsed = ContinuousClock.now - start
    let seconds = Double(elapsed.components.seconds)
        + Double(elapsed.components.attoseconds) / 1e18
    let perPacket = seconds / Double(iterations * decodePackets.count) * 1e9
    let paddedLabel = label.padding(toLength: 34, withPad: " ", startingAt: 0)
    print(paddedLabel + String(format: "%8.3f s   %8.1f ns/packet   (sink %d)", seconds, perPacket, sink))
    return seconds
}

/// Prints the cost of one shared decode against one decode per consumer.
func compareDecoding(iterations: Int) {
    let registry = DecoderRegistry.standard

    let session = measure("DecodedSession (decode once)", iterations: iterations) {
        var session = DecodedSession(registry: registry)
        var ports = 0
        for _ in 0..<iterations {
            for captured in decodePackets {
                session.decode(captured)
                ports += Int(session.transport?.destinationPort ?? 0)
                ports += session.flowKey != nil ? 1 : 0
            }
        }
        return ports
    }

    let single = measure("Packet.decode (decode once)", iterations: iterations) {
        var ports = 0
        for _ in 0..<iterations {
            for captured in decodePackets {
                let packet = captured.decoded(using: registry)
                if let tcp = packet.layer(TCP.self) { ports += Int(tcp.destinationPort) }
                if let udp = packet.layer(UDP.self) { ports += Int(udp.destinationPort) }
                ports += packet.connectionKey != nil ? 1 : 0
            }
        }
        return ports
    }

    let quadruple = measure("Packet.decode ×4 (SwiftBeat loop)", iterations: iterations) {
        var ports = 0
        for _ in 0..<iterations {
            for captured in decodePackets {
                // One decode per consumer, as SwiftBeat's analysis loop did:
                // connection tracking, inspection, weirds, reassembly.
                for _ in 0..<4 {
                    let packet = captured.decoded(using: registry)
                    if let tcp = packet.layer(TCP.self) { ports += Int(tcp.destinationPort) }
                }
            }
        }
        return ports
    }

    print(String(format: "speedup vs single decode:   %.2fx", single / session))
    print(String(format: "speedup vs SwiftBeat loop:  %.2fx", quadruple / session))
}
