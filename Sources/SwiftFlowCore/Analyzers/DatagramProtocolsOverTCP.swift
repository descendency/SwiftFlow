import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// RADIUS (RFC 6613) and SNMP (RFC 3430) over TCP. The messages are those of
// UDP, one after the other. Each tells its own length.
// ─────────────────────────────────────────────────────────────────────

/// The messages of both directions, cut at their own lengths and paired.
private struct MessageStream: Sendable {
    /// The most that the start of a message needs to tell its length.
    static let headerBytes = 20

    private let id: TCPConnectionID
    private var client = ByteQueue()
    private var server = ByteQueue()
    /// The directions that lost bytes, and have not started a message since.
    private var lost: Set<StreamDirection> = []
    private var matcher = TransactionMatcher(maxPending: 256)

    init(_ connection: TCPConnectionID) { id = connection }

    /// `length` gives the bytes of the message at the start, and nil for other bytes.
    mutating func handle(
        _ event: ConnectionStreamEvent, at now: Duration, length: (Data) -> Int?,
        message: (Data, StreamDirection) -> ProtocolMessage?
    ) -> [Transaction] {
        switch event {
        case .data(let side, let data):
            if lost.contains(side) {
                guard data.count >= Self.headerBytes, length(data) != nil else { return [] }
                lost.remove(side)
            }
            var out = matcher.expire(at: now)
            var queue = side == .clientToServer ? client : server
            // One owner, so that the queue need not copy its bytes.
            if side == .clientToServer { client = ByteQueue() } else { server = ByteQueue() }
            queue.append(data)
            while queue.count >= Self.headerBytes {
                let bytes = queue.unread
                guard let count = length(bytes) else {
                    queue.removeAll()
                    lost.insert(side)
                    break
                }
                guard bytes.count >= count else { break }
                if let message = message(Data(bytes.prefix(count)), side) {
                    out += matcher.observe(message, place(from: side, bytes: count), at: now)
                }
                queue.removeFirst(count)
            }
            if side == .clientToServer { client = queue } else { server = queue }
            return out
        case .gap(let side, _):
            if side == .clientToServer { client.removeAll() } else { server.removeAll() }
            lost.insert(side)
            return []
        case .closed: return matcher.flush()
        }
    }

    private func place(from side: StreamDirection, bytes: Int) -> MessagePlace {
        let isClient = side == .clientToServer
        return MessagePlace(
            transport: .tcp, source: isClient ? id.client : id.server, destination: isClient ? id.server : id.client,
            bytes: bytes)
    }
}

// MARK: - RADIUS (TCP/1812, 1813, 3799)

/// Reports the requests of a RADIUS connection (RFC 6613) with their answers.
public struct RADIUSConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [1812, 1813, 3799]

    private var stream: MessageStream

    public init(connection: TCPConnectionID) { stream = MessageStream(connection) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        stream.handle(event, at: now, length: Self.length) { data, _ in
            guard let radius = (try? RADIUSDecoder().decode(data))?.layer as? RADIUS else { return nil }
            return ProtocolMessage(radius)
        }
    }

    private static func length(_ data: Data) -> Int? {
        let head = [UInt8](data.prefix(4))
        let length = Int(head[2]) << 8 | Int(head[3])
        return (1...5).contains(head[0]) || (11...13).contains(head[0]) || (40...45).contains(head[0])
            ? ((20...4096).contains(length) ? length : nil) : nil
    }
}

// MARK: - SNMP (TCP/161, 162)

/// Reports the requests and traps of an SNMP connection (RFC 3430).
public struct SNMPConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [161, 162]
    private static let maximumLength = 1 << 16

    private let isForTraps: Bool
    private var stream: MessageStream

    public init(connection: TCPConnectionID) {
        stream = MessageStream(connection)
        isForTraps = connection.server.port == 162
    }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        stream.handle(event, at: now, length: Self.length) { data, side in
            SNMPMessage.parse(data).map { ProtocolMessage($0, toTrapPort: isForTraps && side == .clientToServer) }
        }
    }

    /// A message is a SEQUENCE that starts with the version.
    private static func length(_ data: Data) -> Int? {
        let head = [UInt8](data.prefix(8))
        guard head[0] == 0x30 else { return nil }
        var (length, size) = (Int(head[1]), 2)
        if length > 0x7F {
            let octets = length & 0x7F
            guard (1...4).contains(octets) else { return nil }
            length = head[2..<2 + octets].reduce(0) { $0 << 8 | Int($1) }
            size += octets
        }
        guard length >= 8, length <= maximumLength, head[size] == 2 else { return nil }
        return size + length
    }
}
