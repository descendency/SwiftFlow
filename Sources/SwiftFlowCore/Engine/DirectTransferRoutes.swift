import Foundation
import SwiftPacketCore

/// Sends a file transfer between two IRC clients to the worker that reads the
/// connection in which it was offered.
///
/// A worker gets all packets between two addresses, and these are others. So
/// this looks for offers on the ports of IRC itself, in packets that are not
/// encrypted. An offer on another port, one in two packets, and one in a tunnel
/// or a capture without Ethernet are only found with one worker.
struct DirectTransferRoutes {
    private struct Route: Sendable {
        let hash: UInt64
        var lastSeen: Int64
    }
    private static let maxRoutes = 4096
    /// In nanoseconds, like the silence after which a connection ends.
    private static let timeout: Int64 = 300_000_000_000
    private static let ports: ClosedRange<UInt16> = 6665...6669

    private var routes = LRUMap<FlowEndpoint, Route>()

    /// `hash`, or that of the connection with the offer.
    mutating func route(_ packet: CapturedPacket, _ hash: UInt64) -> UInt64 {
        guard packet.linkType == .ethernet, let segment = Self.segment(packet.data, ofAnyPort: !routes.isEmpty) else { return hash }
        let now = packet.info.timestampNanoseconds
        if !routes.isEmpty {
            for endpoint in [segment.destination, segment.source] {
                let found = routes.update(endpoint) {
                    $0.lastSeen = max($0.lastSeen, now)
                    return $0.hash
                }
                if let found { return found }
            }
        }
        if Self.ports.contains(segment.source.port) || Self.ports.contains(segment.destination.port) {
            note(segment.payload, hash, at: now)
        }
        return hash
    }

    private mutating func note(_ payload: Data, _ hash: UInt64, at now: Int64) {
        guard payload.range(of: Data("\u{1}DCC ".utf8)) != nil else { return }
        for line in payload.split(separator: 0x0A) {
            let text = String(decoding: line.last == 0x0D ? line.dropLast() : line, as: UTF8.self)
            guard let offer = IRCMessage.parse(text)?.directOffer, offer.port > 0,
                let address = offer.address.flatMap({ IPAddress($0) })
            else { continue }
            if routes.count >= Self.maxRoutes {
                _ = routes.removeAll { now - $0.lastSeen > Self.timeout }
                // The others may be in use.
                if routes.count >= Self.maxRoutes { return }
            }
            routes.upsert(FlowEndpoint(address: address, port: offer.port), value: Route(hash: hash, lastSeen: now))
        }
    }

    /// Most packets of most captures need no more than a look at their ports.
    private static func segment(
        _ frame: Data, ofAnyPort isAnyPort: Bool
    ) -> (source: FlowEndpoint, destination: FlowEndpoint, payload: Data)?
    {
        func number(_ place: Int) -> UInt16 {
            UInt16(frame[frame.startIndex + place]) << 8 | UInt16(frame[frame.startIndex + place + 1])
        }
        func address(_ place: Int, _ count: Int) -> IPAddress? {
            IPAddress(bytes: frame.dropFirst(place).prefix(count))
        }
        guard frame.count >= 54 else { return nil }
        var start = 14
        while number(start - 2) == 0x8100 || number(start - 2) == 0x88A8 {
            start += 4
            guard start <= 22, frame.count >= start + 40 else { return nil }
        }
        let first = frame[frame.startIndex + start]
        let places: (source: Int, destination: Int, size: Int)
        let tcp: Int
        switch number(start - 2) {
        case 0x0800 where first >> 4 == 4:
            // Not a later fragment.
            guard frame[frame.startIndex + start + 9] == 6, number(start + 6) & 0x1FFF == 0 else { return nil }
            places = (start + 12, start + 16, 4)
            tcp = start + Int(first & 0x0F) * 4
        case 0x86DD where first >> 4 == 6:
            guard frame[frame.startIndex + start + 6] == 6 else { return nil }
            places = (start + 8, start + 24, 16)
            tcp = start + 40
        default: return nil
        }
        guard frame.count >= tcp + 20, isAnyPort || ports.contains(number(tcp)) || ports.contains(number(tcp + 2)),
            let source = address(places.source, places.size), let destination = address(places.destination, places.size)
        else { return nil }
        let payload = tcp + Int(frame[frame.startIndex + tcp + 12] >> 4) * 4
        return (
            FlowEndpoint(address: source, port: number(tcp)), FlowEndpoint(address: destination, port: number(tcp + 2)),
            frame.dropFirst(payload)
        )
    }
}
