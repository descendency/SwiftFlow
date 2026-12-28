import Foundation
import SwiftPacketCore

// Synthetic traffic for the stage benchmarks: complete Ethernet frames, built
// once before timing starts. Checksums are valid, so anomaly checks time clean
// traffic.

enum Workload: String, CaseIterable {
    case smallHTTP = "Small HTTP"
    case bulkHTTP = "Bulk HTTP"
    case tls = "TLS"
    case dns = "DNS"
    case synFlood = "SYN flood"
    case ssh = "SSH"
    case redis = "Redis"
    case ipv6 = "HTTP over IPv6"
    case manyFlows = "100,000 flows"
    case mixed = "Mixed"
    case expiryBurst = "Expiry burst"

    /// Frames in capture order, each with its gap to the previous one in
    /// nanoseconds.
    var frames: [(gap: Int64, bytes: [UInt8])] {
        switch self {
        case .smallHTTP:
            return paced(interleave((0..<4000).map { httpSession($0, bodyBytes: 4000) }, width: 100))
        case .bulkHTTP:
            return paced(interleave((0..<8).map { httpSession($0, bodyBytes: 4_000_000) }, width: 8))
        case .tls:
            return paced(interleave((0..<4000).map { tlsSession($0, bytes: 6000) }, width: 100))
        case .dns:
            return paced(interleave((0..<20000).map(dnsExchange), width: 100))
        case .synFlood:
            return paced((0..<50000).map { tcpFrame(client($0), 1234, server, 80, 1, .syn) })
        case .ssh:
            return paced(interleave((0..<2000).map(sshSession), width: 100))
        case .redis:
            return paced(interleave((0..<200).map(redisSession), width: 50))
        case .ipv6:
            return paced(
                interleave((0..<4000).map { httpSession($0, bodyBytes: 4000, v6: true) }, width: 100))
        case .manyFlows:
            // Bytes no analyzer recognizes, so this shows tracking alone.
            let payload = [UInt8](repeating: 1, count: 200), flows = 100_000
            var frames = (0..<flows).map { tcpFrame(client($0), 1234, server, 9999, 1, .syn) }
            for index in 0..<200_000 {
                frames.append(
                    tcpFrame(
                        client(index % flows), 1234, server, 9999,
                        2 + UInt32(index / flows * 200), .push, payload))
            }
            return paced(frames)
        case .mixed:
            var sessions: [[[UInt8]]] = []
            for index in 0..<2000 {
                sessions.append(dnsExchange(3 * index))
                sessions.append(httpSession(3 * index + 1, bodyBytes: 8000))
                sessions.append(tlsSession(3 * index + 2, bytes: 12000))
                sessions.append(dnsExchange(3 * index + 1))
            }
            return paced(interleave(sessions, width: 200))
        case .expiryBurst:
            // Requests that never get an answer, all timing out on one packet.
            let requests = (0..<10_000).flatMap { index in
                [
                    tcpFrame(client(index), 1234, server, 80, 1, .syn),
                    tcpFrame(client(index), 1234, server, 80, 2, .push, httpRequest),
                ]
            }
            return paced(requests)
                + [(gap: 300_000_000_000, bytes: tcpFrame(client(1 << 20), 1, server, 80, 1, .syn))]
        }
    }

    /// The frames as captured packets.
    var packets: [CapturedPacket] {
        var time: Int64 = 1_700_000_000_000_000_000
        return frames.map { frame in
            time += frame.gap
            return CapturedPacket(
                data: Data(frame.bytes),
                info: CaptureInfo(
                    timestampNanoseconds: time, captureLength: frame.bytes.count,
                    originalLength: frame.bytes.count),
                linkType: .ethernet)
        }
    }
}

private func paced(_ frames: [[UInt8]]) -> [(gap: Int64, bytes: [UInt8])] {
    frames.map { (gap: 10_000, bytes: $0) }
}

/// Advances `width` sessions in step, so their packets interleave.
private func interleave(_ sessions: [[[UInt8]]], width: Int) -> [[UInt8]] {
    var out: [[UInt8]] = []
    for start in stride(from: 0, to: sessions.count, by: width) {
        let group = sessions[start..<min(start + width, sessions.count)]
        for step in 0..<(group.map(\.count).max() ?? 0) {
            for session in group where step < session.count { out.append(session[step]) }
        }
    }
    return out
}

// MARK: - Frames

private func append16(_ value: Int, to bytes: inout [UInt8]) {
    bytes.append(UInt8(value >> 8 & 0xFF))
    bytes.append(UInt8(value & 0xFF))
}

private func append32(_ value: UInt32, to bytes: inout [UInt8]) {
    append16(Int(value >> 16), to: &bytes)
    append16(Int(value & 0xFFFF), to: &bytes)
}

private let server: [UInt8] = [93, 184, 216, 34]
private let resolver: [UInt8] = [8, 8, 8, 8]

private func client(_ index: Int) -> [UInt8] {
    [10, UInt8(index >> 16 & 0xFF), UInt8(index >> 8 & 0xFF), UInt8(index & 0xFF)]
}

/// Embeds an IPv4 address in 2001:db8::/96.
private func v6(_ address: [UInt8]) -> [UInt8] {
    [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0] + address
}

private func ipFrame(
    _ proto: UInt8, _ source: [UInt8], _ destination: [UInt8], _ segment: [UInt8]
) -> [UInt8] {
    var out: [UInt8] = [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB]
    out.reserveCapacity(54 + segment.count)
    if source.count == 16 {
        out += [0x86, 0xDD, 0x60, 0, 0, 0]
        append16(segment.count, to: &out)
        out += [proto, 64] + source + destination
    } else {
        var header: [UInt8] = [0x45, 0]
        append16(20 + segment.count, to: &header)
        header += [0, 0, 0, 0, 64, proto, 0, 0] + source + destination
        store(checksum(header), at: 10, in: &header)
        out += [0x08, 0x00] + header
    }
    var pseudoHeader = source + destination + [0, proto]
    append16(segment.count, to: &pseudoHeader)
    var segment = segment
    store(checksum(pseudoHeader + segment), at: proto == 6 ? 16 : 6, in: &segment)
    return out + segment
}

/// The Internet checksum (RFC 1071).
private func checksum(_ bytes: [UInt8]) -> Int {
    var sum = 0
    for index in stride(from: 0, to: bytes.count, by: 2) {
        sum += Int(bytes[index]) << 8 | (index + 1 < bytes.count ? Int(bytes[index + 1]) : 0)
    }
    while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
    return ~sum & 0xFFFF
}

private func store(_ value: Int, at offset: Int, in bytes: inout [UInt8]) {
    bytes[offset] = UInt8(value >> 8)
    bytes[offset + 1] = UInt8(value & 0xFF)
}

private enum Flags: UInt8 {
    case syn = 0x02, synAck = 0x12, ack = 0x10, push = 0x18, fin = 0x11
}

private func tcpFrame(
    _ source: [UInt8], _ sourcePort: Int, _ destination: [UInt8], _ destinationPort: Int,
    _ sequence: UInt32, _ flags: Flags, _ payload: [UInt8] = []
) -> [UInt8] {
    var segment: [UInt8] = []
    segment.reserveCapacity(20 + payload.count)
    append16(sourcePort, to: &segment)
    append16(destinationPort, to: &segment)
    append32(sequence, to: &segment)
    append32(1, to: &segment)
    segment += [0x50, flags.rawValue, 0xFF, 0xFF, 0, 0, 0, 0]
    return ipFrame(6, source, destination, segment + payload)
}

private func udpFrame(
    _ source: [UInt8], _ sourcePort: Int, _ destination: [UInt8], _ destinationPort: Int,
    _ payload: [UInt8]
) -> [UInt8] {
    var segment: [UInt8] = []
    append16(sourcePort, to: &segment)
    append16(destinationPort, to: &segment)
    append16(8 + payload.count, to: &segment)
    append16(0, to: &segment)
    return ipFrame(17, source, destination, segment + payload)
}

// MARK: - Conversations

/// A TCP connection from handshake to both FINs, carrying `turns` in order.
/// Even turns come from the client.
private func tcpSession(_ index: Int, port: Int, v6 isV6: Bool = false, turns: [[UInt8]]) -> [[UInt8]] {
    let from = isV6 ? v6(client(index)) : client(index)
    let to = isV6 ? v6(server) : server
    let clientPort = 20000 + index % 40000
    var clientNext: UInt32 = 1001, serverNext: UInt32 = 5001
    var frames = [
        tcpFrame(from, clientPort, to, port, 1000, .syn),
        tcpFrame(to, port, from, clientPort, 5000, .synAck),
        tcpFrame(from, clientPort, to, port, 1001, .ack),
    ]
    for (turn, bytes) in turns.enumerated() {
        for start in stride(from: 0, to: bytes.count, by: 1400) {
            let chunk = Array(bytes[start..<min(start + 1400, bytes.count)])
            if turn % 2 == 0 {
                frames.append(tcpFrame(from, clientPort, to, port, clientNext, .push, chunk))
                clientNext += UInt32(chunk.count)
            } else {
                frames.append(tcpFrame(to, port, from, clientPort, serverNext, .push, chunk))
                serverNext += UInt32(chunk.count)
            }
        }
    }
    frames.append(tcpFrame(from, clientPort, to, port, clientNext, .fin))
    frames.append(tcpFrame(to, port, from, clientPort, serverNext, .fin))
    return frames
}

private let httpRequest = Array(
    ("GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: Mozilla/5.0\r\n"
        + "Accept: */*\r\n\r\n").utf8)

private func httpSession(_ index: Int, bodyBytes: Int, v6: Bool = false) -> [[UInt8]] {
    let head = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: \(bodyBytes)\r\n\r\n"
    return tcpSession(
        index, port: 80, v6: v6,
        turns: [httpRequest, Array(head.utf8) + [UInt8](repeating: 0x41, count: bodyBytes)])
}

private func tlsHandshake(_ type: UInt8, _ body: [UInt8]) -> [UInt8] {
    var out: [UInt8] = [22, 3, 3]
    append16(body.count + 4, to: &out)
    out += [type, 0]
    append16(body.count, to: &out)
    return out + body
}

private let clientHello: [UInt8] = {
    var body: [UInt8] = [3, 3] + (0..<32).map { UInt8($0) } + [0]
    let ciphers = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030]
    append16(ciphers.count * 2, to: &body)
    for cipher in ciphers { append16(cipher, to: &body) }
    body += [1, 0]
    let host = Array("www.example.com".utf8)
    var extensions: [UInt8] = [0, 0]
    append16(host.count + 5, to: &extensions)
    append16(host.count + 3, to: &extensions)
    extensions.append(0)
    append16(host.count, to: &extensions)
    extensions += host
    extensions += [0, 0x2B, 0, 3, 2, 3, 4]  // supported_versions
    extensions += [0, 0x0A, 0, 4, 0, 2, 0, 0x1D]  // supported_groups
    extensions += [0, 0x0D, 0, 4, 0, 2, 4, 3]  // signature_algorithms
    extensions += [0, 0x10, 0, 5, 0, 3, 2, 0x68, 0x32]  // ALPN: h2
    append16(extensions.count, to: &body)
    return tlsHandshake(1, body + extensions)
}()

private let serverHello = tlsHandshake(
    2,
    [3, 3] + [UInt8](repeating: 7, count: 32) + [0, 0x13, 0x01, 0, 0, 6, 0, 0x2B, 0, 2, 3, 4])

private func tlsSession(_ index: Int, bytes: Int) -> [[UInt8]] {
    var reply = serverHello
    var left = bytes
    while left > 0 {
        let size = min(left, 16000)
        reply += [23, 3, 3]
        append16(size, to: &reply)
        reply += [UInt8](repeating: 0x5A, count: size)
        left -= size
    }
    return tcpSession(index, port: 443, turns: [clientHello, reply])
}

private func dnsExchange(_ index: Int) -> [[UInt8]] {
    // Built in steps: Swift 6.1 cannot type-check the sums in time.
    var question: [UInt8] = []
    for label in ["www", "example", "com"] {
        question.append(UInt8(label.utf8.count))
        question += Array(label.utf8)
    }
    question += [0, 0, 1, 0, 1]
    var id: [UInt8] = []
    append16(index & 0xFFFF, to: &id)
    var query = id
    query += [1, 0, 0, 1, 0, 0, 0, 0, 0, 0]
    query += question
    let answer: [UInt8] = [0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 93, 184, 216, 34]
    var response = id
    response += [0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
    response += question
    response += answer
    let port = 20000 + index % 40000
    return [
        udpFrame(client(index), port, resolver, 53, query),
        udpFrame(resolver, 53, client(index), port, response),
    ]
}

private func sshSession(_ index: Int) -> [[UInt8]] {
    func keyExchange(_ lists: [String]) -> [UInt8] {
        var payload: [UInt8] = [20] + [UInt8](repeating: 9, count: 16)
        for list in lists {
            append32(UInt32(list.utf8.count), to: &payload)
            payload += Array(list.utf8)
        }
        payload += [0, 0, 0, 0, 0]
        let padding = 8 - (payload.count + 5) % 8 + 4
        var packet: [UInt8] = []
        append32(UInt32(payload.count + 1 + padding), to: &packet)
        packet.append(UInt8(padding))
        packet += payload
        packet += [UInt8](repeating: 0, count: padding)
        return packet
    }
    let lists = [
        "curve25519-sha256,ecdh-sha2-nistp256", "ssh-ed25519,rsa-sha2-512",
        "aes256-gcm@openssh.com,aes128-ctr", "aes256-gcm@openssh.com,aes128-ctr",
        "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "",
    ]
    var turns = [
        Array("SSH-2.0-OpenSSH_9.6\r\n".utf8) + keyExchange(lists),
        Array("SSH-2.0-OpenSSH_9.3\r\n".utf8) + keyExchange(lists),
    ]
    // Encrypted keystrokes and echoes.
    for _ in 0..<10 {
        turns.append([UInt8](repeating: 0xA5, count: 36))
        turns.append([UInt8](repeating: 0x5A, count: 100))
    }
    return tcpSession(index, port: 22, turns: turns)
}

private func redisSession(_ index: Int) -> [[UInt8]] {
    let command = Array("*2\r\n$3\r\nGET\r\n$10\r\nsession:42\r\n".utf8)
    let reply = Array("$11\r\nhello world\r\n".utf8)
    return tcpSession(
        index, port: 6379, turns: (0..<100).map { $0 % 2 == 0 ? command : reply })
}
