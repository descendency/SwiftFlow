import Foundation
import SwiftPacketCore

/// Per-connection analyzer of RFB, the protocol of VNC.
///
/// A session is one transaction, from the version that the server names to the
/// description of its desktop, or to a refusal. Nothing reads what follows. If
/// the security type encrypts the rest, the answer is `hidden`.
public struct RFBConnectionAnalyzer: ProtocolAnalyzer {
    public static let defaultPorts: [UInt16] = [5900, 5901, 5902, 5903]

    /// What comes next.
    private enum Step: Sendable {
        case versions
        /// The list of the server, or its decision in 3.3.
        case types
        case choice
        case vncChallenge, vncAnswer
        case appleChallenge
        case appleAnswer(keyLength: Int)
        case result
        /// The text that explains a refusal.
        case reason(String)
        case share, desktop
        case done
    }

    private let id: TCPConnectionID
    private var step = Step.versions
    private var buffers = BothSides(ByteQueue())
    private var versions: BothSides<RFBVersion?> = BothSides(nil)
    private var session: OpenExchange?
    private var security: RFBSecurityType?
    private static let maxTextBytes = 4096

    public init(connection: TCPConnectionID) { id = connection }

    public static func matchesContent(_ data: Data) -> Bool { RFBVersion.parse(data) != nil }
    public static func claims(_ data: Data) -> Bool { matchesContent(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        // Most of a session are pixels.
        if case .done = step { return [] }
        switch event {
        case .data(let side, let data):
            buffers[side].append(data)
            if session == nil { session = OpenExchange(text: "RFB", start: now, bytes: 0) }
            var out: [Transaction] = []
            while let more = advance(at: now) {
                out += more
                if case .done = step { break }
            }
            return out
        case .gap, .closed:
            if case .reason(let text) = step { return finish(.error, text, at: now) }
            return finish(.unanswered, nil)
        }
    }

    private mutating func finish(_ status: Transaction.Status, _ answer: String?, at now: Duration? = nil) -> [Transaction] {
        step = .done
        buffers = BothSides(ByteQueue())
        guard var session, versions[.clientToServer] != nil || versions[.serverToClient] != nil else { return [] }
        self.session = nil
        let version = versions[.clientToServer] ?? versions[.serverToClient]
        session.text = ["RFB", version.map { "\($0.major).\($0.minor)" }, security?.description].compactMap { $0 }
            .joined(separator: " ")
        session.set(.rfbSecurity, security?.description)
        return [session.transaction("rfb", id, status, answer: answer, at: now)]
    }

    /// Takes bytes of one side, or `nil` if they have not all arrived.
    private mutating func take(_ count: Int, _ side: StreamDirection) -> Data? {
        guard buffers[side].count >= count else { return nil }
        let bytes = Data(buffers[side].unread.prefix(count))
        buffers[side].removeFirst(count)
        if side == .clientToServer { session?.bytes += count } else { session?.bytesBack += count }
        return bytes
    }

    private static func number(_ bytes: Data) -> UInt32 { bytes.reduce(0) { $0 << 8 | UInt32($1) } }

    /// Reads one message, or returns `nil` if it has not arrived.
    private mutating func advance(at now: Duration) -> [Transaction]? {
        switch step {
        case .versions:
            for side in [StreamDirection.serverToClient, .clientToServer] where versions[side] == nil {
                guard let bytes = take(RFBVersion.size, side) else { continue }
                guard let version = RFBVersion.parse(bytes) else {
                    return finish(.unanswered, nil)
                }
                versions[side] = version
                let isClient = side == .clientToServer
                session?.set(isClient ? .rfbClientVersion : .rfbServerVersion, version.description)
                session?.facts.add(isClient ? "clientVersion" : "serverVersion", version.description)
                return []
            }
            guard versions[.clientToServer] != nil, versions[.serverToClient] != nil else { return nil }
            step = .types
            return []
        case .types:
            guard versions[.clientToServer]?.listsSecurityTypes == true else {
                guard let bytes = take(4, .serverToClient) else { return nil }
                return choose(RFBSecurityType(rawValue: Self.number(bytes)), at: now)
            }
            guard let count = buffers[.serverToClient].unread.first,
                let bytes = take(1 + Int(count), .serverToClient)
            else { return nil }
            guard count > 0 else { return choose(.invalid, at: now) }
            session?.details.add("offer", bytes.dropFirst().map { RFBSecurityType(rawValue: UInt32($0)).description })
            step = .choice
            return []
        case .choice:
            guard let bytes = take(1, .clientToServer) else { return nil }
            return choose(RFBSecurityType(rawValue: Self.number(bytes)), at: now)
        case .vncChallenge:
            guard take(16, .serverToClient) != nil else { return nil }
            step = .vncAnswer
        case .vncAnswer:
            guard take(16, .clientToServer) != nil else { return nil }
            step = .result
        case .appleChallenge:
            guard let challenge = RFBAppleChallenge.parse(buffers[.serverToClient].unread),
                take(challenge.bytesConsumed, .serverToClient) != nil
            else { return buffers[.serverToClient].count > 65_536 * 2 ? finish(.unanswered, nil) : nil }
            step = .appleAnswer(keyLength: challenge.publicKey.count)
        case .appleAnswer(let length):
            guard take(128 + length, .clientToServer) != nil else { return nil }
            step = .result
        case .result:
            guard let bytes = take(4, .serverToClient) else { return nil }
            let result = Self.number(bytes)
            session?.facts.add("auth", flag: result == 0)
            if result == 0 {
                step = .share
                return []
            }
            let text = result == 2 ? "too many attempts" : "authentication failed"
            guard versions[.clientToServer]?.explainsFailures == true else { return finish(.error, text, at: now) }
            step = .reason(text)
        case .reason(let text):
            let bytes = buffers[.serverToClient].unread
            guard bytes.count >= 4 else { return nil }
            let length = min(Int(Self.number(bytes.prefix(4))), Self.maxTextBytes)
            guard let reason = take(4 + length, .serverToClient)?.dropFirst(4) else { return nil }
            return finish(.error, length > 0 ? "\(text): \(String(decoding: reason, as: UTF8.self))" : text, at: now)
        case .share:
            guard let bytes = take(1, .clientToServer) else { return nil }
            session?.details.add("access", bytes.first == 0 ? "exclusive" : "shared")
            session?.facts.add("share", flag: bytes.first != 0)
            step = .desktop
        case .desktop:
            guard let desktop = RFBServerInit.parse(buffers[.serverToClient].unread),
                desktop.nameBytes.count >= min(desktop.nameLength, Self.maxTextBytes)
            else { return nil }
            _ = take(min(buffers[.serverToClient].count, desktop.bytesConsumed), .serverToClient)
            let name = desktop.nameBytes.prefix(Self.maxTextBytes)
            if !name.isEmpty { session?.fields[.rfbDesktop] = Array(name) }
            session?.details.add("depth", "\(desktop.pixelFormat.depth)")
            session?.facts.add("width", number: desktop.width)
            session?.facts.add("height", number: desktop.height)
            let size = "\(desktop.width)x\(desktop.height)"
            return finish(.ok, name.isEmpty ? size : "\(size) \(String(decoding: name, as: UTF8.self))", at: now)
        case .done: return nil
        }
        return []
    }

    private mutating func choose(_ type: RFBSecurityType, at now: Duration) -> [Transaction] {
        security = type
        session?.facts.add("security", number: type.rawValue)
        switch type {
        case .invalid: step = .reason("refused")
        case .none:
            // Only 3.8 says that nothing went wrong.
            step = versions[.clientToServer]?.explainsFailures == true ? .result : .share
        case .vnc: step = .vncChallenge
        case .appleRemoteDesktop: step = .appleChallenge
        default: return finish(.ok, "hidden", at: now)
        }
        return []
    }
}
