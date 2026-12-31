import Foundation
import SwiftPacket

/// Builds tiny, valid frames and `.pcap` files entirely in memory, so engine
/// tests are deterministic and need no capture privileges (and therefore run
/// fine on CI). Ported from SwiftBeat's harness — the byte-assembled frames
/// with valid checksums are what make privilege-free end-to-end tests
/// possible.
///
/// Format reference: classic pcap — a 24-byte global header, then per packet
/// a 16-byte record header followed by the raw frame bytes.
enum PcapFixture {
    // MARK: Frames

    /// Ethernet + IPv4 + UDP + DNS query for example.com (A/IN).
    /// 14 + 20 + 8 + 29 = 71 bytes on the wire.
    static func dnsQueryFrame() -> [UInt8] {
        var dns: [UInt8] = []
        dns.appendBE16(0xBEEF)  // transaction ID
        dns.appendBE16(0x0100)  // flags: standard query, RD
        dns.appendBE16(1)  // QDCOUNT
        dns.appendBE16(0)  // ANCOUNT
        dns.appendBE16(0)  // NSCOUNT
        dns.appendBE16(0)  // ARCOUNT
        dns.append(7)
        dns.append(contentsOf: Array("example".utf8))
        dns.append(3)
        dns.append(contentsOf: Array("com".utf8))
        dns.append(0)  // root label
        dns.appendBE16(1)  // QTYPE A
        dns.appendBE16(1)  // QCLASS IN

        return frame(
            proto: 17,
            source: (10, 0, 0, 2), sourcePort: 54321,
            destination: (8, 8, 8, 8), destinationPort: 53,
            payload: dns
        )
    }

    /// Ethernet + IPv4 + UDP + DNS response answering `dnsQueryFrame()`
    /// (one A record, compressed name). Travels server → client.
    static func dnsResponseFrame() -> [UInt8] {
        var dns: [UInt8] = []
        dns.appendBE16(0xBEEF)  // transaction ID (matches the query)
        dns.appendBE16(0x8180)  // flags: response, RD, RA
        dns.appendBE16(1)  // QDCOUNT
        dns.appendBE16(1)  // ANCOUNT
        dns.appendBE16(0)  // NSCOUNT
        dns.appendBE16(0)  // ARCOUNT
        dns.append(7)
        dns.append(contentsOf: Array("example".utf8))
        dns.append(3)
        dns.append(contentsOf: Array("com".utf8))
        dns.append(0)
        dns.appendBE16(1)  // QTYPE A
        dns.appendBE16(1)  // QCLASS IN
        dns.appendBE16(0xC00C)  // compressed name pointer to the question
        dns.appendBE16(1)  // TYPE A
        dns.appendBE16(1)  // CLASS IN
        dns.appendBE32(60)  // TTL
        dns.appendBE16(4)  // RDLENGTH
        dns.append(contentsOf: [93, 184, 216, 34])  // RDATA

        return frame(
            proto: 17,
            source: (8, 8, 8, 8), sourcePort: 53,
            destination: (10, 0, 0, 2), destinationPort: 54321,
            payload: dns
        )
    }

    /// Ethernet + IPv4 + TCP SYN to port 80, no payload.
    static func tcpSynFrame() -> [UInt8] {
        frame(
            proto: 6,
            source: (10, 0, 0, 2), sourcePort: 49152,
            destination: (93, 184, 216, 34), destinationPort: 80,
            payload: []
        )
    }

    // MARK: Flexible TCP segments

    struct TCPFlags {
        var syn = false
        var ack = false
        var fin = false
        var rst = false
        var psh = false
    }

    /// Client and server used by all `tcpFrame` segments.
    static let tcpClient: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2)
    static let tcpClientPort: UInt16 = 49152
    static let tcpServer: (UInt8, UInt8, UInt8, UInt8) = (93, 184, 216, 34)
    static let tcpServerPort: UInt16 = 80

    /// Builds one Ethernet + IPv4 + TCP segment with arbitrary sequence,
    /// flags, and payload, in either direction of the fixed client/server
    /// pair. Checksums are valid.
    static func tcpFrame(
        fromClient: Bool,
        seq: UInt32,
        ack: UInt32 = 0,
        flags: TCPFlags,
        payload: [UInt8] = []
    ) -> [UInt8] {
        let source = fromClient ? tcpClient : tcpServer
        let sourcePort = fromClient ? tcpClientPort : tcpServerPort
        let destination = fromClient ? tcpServer : tcpClient
        let destinationPort = fromClient ? tcpServerPort : tcpClientPort

        var segment: [UInt8] = []
        segment.appendBE16(sourcePort)
        segment.appendBE16(destinationPort)
        segment.appendBE32(seq)
        segment.appendBE32(ack)
        segment.append(0x50)  // data offset 5 (20 bytes), no options
        var flagByte: UInt8 = 0
        if flags.fin { flagByte |= 0x01 }
        if flags.syn { flagByte |= 0x02 }
        if flags.rst { flagByte |= 0x04 }
        if flags.psh { flagByte |= 0x08 }
        if flags.ack { flagByte |= 0x10 }
        segment.append(flagByte)
        segment.appendBE16(0xFFFF)  // window
        segment.appendBE16(0)  // checksum placeholder (offset 16)
        segment.appendBE16(0)  // urgent pointer
        segment.append(contentsOf: payload)

        var pseudo: [UInt8] = []
        pseudo.append(contentsOf: [source.0, source.1, source.2, source.3])
        pseudo.append(contentsOf: [destination.0, destination.1, destination.2, destination.3])
        pseudo.append(0)
        pseudo.append(6)  // TCP
        pseudo.appendBE16(UInt16(segment.count))
        let checksum = internetChecksum16(pseudo + segment)
        segment[16] = UInt8(checksum >> 8)
        segment[17] = UInt8(checksum & 0xFF)

        return assembleIPv4Ethernet(
            proto: 6, source: source, destination: destination, segment: segment)
    }

    // MARK: ICMP frames

    /// Ethernet + IPv4 + ICMP with the given type/code and echo id/seq +
    /// payload. Type 8/0 is an echo request; 0/0 its reply.
    static func icmpFrame(
        type: UInt8,
        code: UInt8,
        source: (UInt8, UInt8, UInt8, UInt8) = (10, 0, 0, 2),
        destination: (UInt8, UInt8, UInt8, UInt8) = (192, 0, 2, 1),
        payload: [UInt8] = Array("abcdefgh".utf8)
    ) -> [UInt8] {
        var icmp: [UInt8] = []
        icmp.append(type)
        icmp.append(code)
        icmp.appendBE16(0)  // checksum placeholder
        icmp.appendBE16(0x1234)  // identifier
        icmp.appendBE16(1)  // sequence number
        icmp.append(contentsOf: payload)
        let checksum = internetChecksum16(icmp)
        icmp[2] = UInt8(checksum >> 8)
        icmp[3] = UInt8(checksum & 0xFF)

        return assembleIPv4Ethernet(
            proto: 1, source: source, destination: destination, segment: icmp
        )
    }

    // MARK: Corrupted frames

    /// A DNS query frame with its IPv4 header checksum deliberately
    /// corrupted (`bad_IP_checksum`).
    static func badIPChecksumFrame() -> [UInt8] {
        var frame = dnsQueryFrame()
        // The IPv4 header checksum sits at bytes 24–25 (14 Ethernet + 10).
        frame[24] ^= 0xFF
        return frame
    }

    /// A TCP frame whose transport checksum is deliberately corrupted
    /// (`bad_TCP_checksum`). The IP header stays valid.
    static func badTCPChecksumFrame() -> [UInt8] {
        var frame = tcpFrame(
            fromClient: true, seq: 1000, flags: TCPFlags(syn: true))
        // The TCP checksum sits at bytes 14 (Ethernet) + 20 (IP) + 16.
        frame[50] ^= 0xFF
        return frame
    }

    /// A DNS/UDP frame whose UDP checksum is deliberately corrupted
    /// (`bad_UDP_checksum`). Kept nonzero so it can't read as "not computed".
    static func badUDPChecksumFrame() -> [UInt8] {
        var frame = dnsQueryFrame()
        // The UDP checksum sits at bytes 14 (Ethernet) + 20 (IP) + 6.
        frame[40] ^= 0xFF
        frame[41] ^= 0x55
        if frame[40] == 0 && frame[41] == 0 { frame[41] = 1 }
        return frame
    }

    // MARK: IPv4 fragments

    /// Splits `frame` (an Ethernet + IPv4 frame from the builders here) into
    /// valid IPv4 fragments of `fragmentBytes` payload each (a multiple
    /// of 8). Same identification, MF set on all but the last, offsets in
    /// 8-byte units — what a router would emit.
    static func fragmented(_ frame: [UInt8], fragmentBytes: Int = 16) -> [[UInt8]] {
        precondition(fragmentBytes % 8 == 0)
        let etherHeader = Array(frame[0..<14])
        let ipHeader = Array(frame[14..<34])  // IHL 5, as built here
        let payload = Array(frame[34...])  // the transport segment

        var fragments: [[UInt8]] = []
        var offset = 0
        while offset < payload.count {
            let end = Swift.min(offset + fragmentBytes, payload.count)
            let piece = Array(payload[offset..<end])
            let isLast = end == payload.count

            var ip = ipHeader
            let totalLength = UInt16(20 + piece.count)
            ip[2] = UInt8(totalLength >> 8)
            ip[3] = UInt8(totalLength & 0xFF)
            let fragmentField = UInt16(offset / 8) | (isLast ? 0 : 0x2000)  // MF
            ip[6] = UInt8(fragmentField >> 8)
            ip[7] = UInt8(fragmentField & 0xFF)
            ip[10] = 0
            ip[11] = 0
            let checksum = internetChecksum16(ip)
            ip[10] = UInt8(checksum >> 8)
            ip[11] = UInt8(checksum & 0xFF)

            fragments.append(etherHeader + ip + piece)
            offset = end
        }
        return fragments
    }

    // MARK: VLAN tagging

    /// Splices an 802.1Q tag into an Ethernet frame: the 4-byte tag (TPID
    /// 0x8100 + TCI) sits between the source MAC and the original EtherType,
    /// so the inner packet is otherwise untouched.
    static func vlanTagged(_ frame: [UInt8], vlan: UInt16 = 100) -> [UInt8] {
        var tagged = Array(frame[0..<12])
        tagged.appendBE16(0x8100)
        tagged.appendBE16(vlan & 0x0FFF)
        tagged.append(contentsOf: frame[12...])
        return tagged
    }

    // MARK: CapturedPacket wrapping

    /// Wraps a frame as a `CapturedPacket`, for tests that don't need the
    /// pcap file container.
    static func captured(
        _ frame: [UInt8],
        at timestamp: Date = Date(timeIntervalSince1970: 1_700_000_000)
    ) -> CapturedPacket {
        CapturedPacket(
            data: Data(frame),
            info: CaptureInfo(
                timestamp: timestamp,
                captureLength: frame.count, originalLength: frame.count),
            linkType: .ethernet)
    }

    // MARK: Linux SLL framing

    /// Re-frames an Ethernet fixture frame as Linux cooked capture (SLL,
    /// linktype 113): the 16-byte SLL header replaces the 14-byte Ethernet
    /// one, keeping the EtherType and everything above it.
    static func sllFramed(_ frame: [UInt8]) -> [UInt8] {
        var sll: [UInt8] = []
        sll.appendBE16(0)  // packet type: unicast to us
        sll.appendBE16(1)  // ARPHRD_ETHER
        sll.appendBE16(6)  // link address length
        sll.append(contentsOf: frame[6..<12])  // source MAC
        sll.append(contentsOf: [0, 0])  // address padding to 8 bytes
        sll.append(frame[12])  // EtherType (from the Ethernet header)
        sll.append(frame[13])
        sll.append(contentsOf: frame[14...])
        return sll
    }

    // MARK: pcap container

    /// Wraps frames in a classic little-endian pcap file.
    static func fileData(frames: [[UInt8]], linkType: UInt32 = 1) -> Data {
        var out: [UInt8] = []
        out.appendLE32(0xA1B2_C3D4)  // magic
        out.appendLE16(2)  // version major
        out.appendLE16(4)  // version minor
        out.appendLE32(0)  // thiszone
        out.appendLE32(0)  // sigfigs
        out.appendLE32(65535)  // snaplen
        out.appendLE32(linkType)  // linktype (1 = Ethernet, 113 = SLL)

        for (index, frame) in frames.enumerated() {
            out.appendLE32(1_700_000_000 + UInt32(index))  // ts seconds
            out.appendLE32(0)  // ts microseconds
            out.appendLE32(UInt32(frame.count))  // captured length
            out.appendLE32(UInt32(frame.count))  // original length
            out.append(contentsOf: frame)
        }
        return Data(out)
    }

    /// Writes a pcap containing `frames` to a unique temporary file.
    static func write(frames: [[UInt8]], linkType: UInt32 = 1) throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftflow-fixture-\(UUID().uuidString)")
            .appendingPathExtension("pcap")
        try fileData(frames: frames, linkType: linkType).write(to: url)
        return url
    }

    // MARK: Frame assembly

    private typealias IPv4Tuple = (UInt8, UInt8, UInt8, UInt8)

    /// Assembles Ethernet + IPv4 + (UDP or TCP) with valid IPv4 header and
    /// transport checksums. `proto` 17 builds UDP; 6 builds a TCP SYN with no
    /// options.
    private static func frame(
        proto: UInt8,
        source: IPv4Tuple, sourcePort: UInt16,
        destination: IPv4Tuple, destinationPort: UInt16,
        payload: [UInt8]
    ) -> [UInt8] {
        // Transport segment (checksum zeroed for now).
        var segment: [UInt8] = []
        if proto == 17 {
            segment.appendBE16(sourcePort)
            segment.appendBE16(destinationPort)
            segment.appendBE16(UInt16(8 + payload.count))
            segment.appendBE16(0)  // checksum placeholder
            segment.append(contentsOf: payload)
        } else {
            segment.appendBE16(sourcePort)
            segment.appendBE16(destinationPort)
            segment.appendBE32(1)  // sequence number
            segment.appendBE32(0)  // ack number
            segment.append(0x50)  // data offset 5 (20 bytes), no options
            segment.append(0x02)  // flags: SYN
            segment.appendBE16(0xFFFF)  // window
            segment.appendBE16(0)  // checksum placeholder
            segment.appendBE16(0)  // urgent pointer
            segment.append(contentsOf: payload)
        }

        // Transport checksum over the IPv4 pseudo-header + segment. The
        // checksum offset differs by protocol: byte 6 in the 8-byte UDP
        // header, byte 16 in the 20-byte TCP header.
        var pseudo: [UInt8] = []
        pseudo.append(contentsOf: [source.0, source.1, source.2, source.3])
        pseudo.append(contentsOf: [destination.0, destination.1, destination.2, destination.3])
        pseudo.append(0)
        pseudo.append(proto)
        pseudo.appendBE16(UInt16(segment.count))
        let transportChecksum = internetChecksum16(pseudo + segment)
        let checksumOffset = proto == 17 ? 6 : 16
        segment[checksumOffset] = UInt8(transportChecksum >> 8)
        segment[checksumOffset + 1] = UInt8(transportChecksum & 0xFF)

        return assembleIPv4Ethernet(
            proto: proto, source: source, destination: destination, segment: segment)
    }

    /// Wraps a finished transport segment (checksum already set) in a valid
    /// IPv4 header and Ethernet frame.
    private static func assembleIPv4Ethernet(
        proto: UInt8,
        source: IPv4Tuple,
        destination: IPv4Tuple,
        segment: [UInt8]
    ) -> [UInt8] {
        var ip: [UInt8] = []
        ip.append(0x45)  // version 4, IHL 5
        ip.append(0)  // DSCP/ECN
        ip.appendBE16(UInt16(20 + segment.count))
        ip.appendBE16(0x1234)  // identification
        ip.appendBE16(0)  // flags + fragment offset
        ip.append(64)  // TTL
        ip.append(proto)
        ip.appendBE16(0)  // header checksum placeholder
        ip.append(contentsOf: [source.0, source.1, source.2, source.3])
        ip.append(contentsOf: [destination.0, destination.1, destination.2, destination.3])
        let headerChecksum = internetChecksum16(ip)
        ip[10] = UInt8(headerChecksum >> 8)
        ip[11] = UInt8(headerChecksum & 0xFF)

        var frame: [UInt8] = []
        frame.append(contentsOf: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55])  // dst MAC
        frame.append(contentsOf: [0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB])  // src MAC
        frame.appendBE16(0x0800)  // EtherType: IPv4
        frame.append(contentsOf: ip)
        frame.append(contentsOf: segment)
        return frame
    }

    /// RFC 1071 Internet checksum (16-bit ones' complement sum). Named to
    /// avoid colliding with SwiftPacket's `internetChecksum(_: Data)`.
    static func internetChecksum16(_ bytes: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index < bytes.count {
            let high = UInt16(bytes[index]) << 8
            let low = index + 1 < bytes.count ? UInt16(bytes[index + 1]) : 0
            sum &+= UInt32(high | low)
            index += 2
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return ~UInt16(sum)
    }
}

// MARK: - Byte-appending helpers

extension [UInt8] {
    fileprivate mutating func appendBE16(_ value: UInt16) {
        append(UInt8(value >> 8))
        append(UInt8(value & 0xFF))
    }

    fileprivate mutating func appendBE32(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    fileprivate mutating func appendLE16(_ value: UInt16) {
        append(UInt8(value & 0xFF))
        append(UInt8(value >> 8))
    }

    fileprivate mutating func appendLE32(_ value: UInt32) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 24) & 0xFF))
    }
}

/// Replays in-memory frames as an async `CapturedPacket` stream, for pipeline
/// tests that don't need a file on disk.
func replay(_ frames: [[UInt8]], every seconds: Double = 1) -> AsyncStream<CapturedPacket> {
    let packets = frames.enumerated().map { index, frame in
        PcapFixture.captured(
            frame, at: Date(timeIntervalSince1970: 1_700_000_000 + Double(index) * seconds))
    }
    return AsyncStream { continuation in
        for packet in packets {
            continuation.yield(packet)
        }
        continuation.finish()
    }
}

/// The parts one after another. Unlike a long sum of array literals, Swift 6.1
/// can type-check this in time.
func joined(_ parts: [UInt8]...) -> [UInt8] { parts.flatMap { $0 } }
