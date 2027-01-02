import Foundation
import SwiftPacketCore

/// What a proxy has connected: where to, and what arrived together with its answer.
struct OpenedTunnel: Sendable {
    /// The port of the target. Its protocol chooses the analyzer, as the port of a server does.
    var port: UInt16?
    /// Bytes that belong to the connection inside.
    var rest: [ConnectionStreamEvent] = []
    /// What the analyzer of the proxy had still open.
    var ended: [Transaction] = []
}

/// An analyzer of a proxy. When its handshake has succeeded, ``AnalyzerRegistry`` reads the rest of the
/// connection as a new one.
protocol TunnelingAnalyzer: ProtocolAnalyzer {
    /// The tunnel that the last event opened. Later bytes do not come here.
    func openedTunnel(at now: Duration) -> OpenedTunnel?
}

extension Transaction {
    /// Whether it can have opened a tunnel. Cheaper to ask than an analyzer.
    var mayOpenTunnel: Bool {
        switch type {
        case "socks": status == .ok
        case "http": status == .ok && buffers[.httpMethod].map { $0.elementsEqual("CONNECT".utf8) } == true
        default: false
        }
    }
}

/// Per-connection analyzer of SOCKS 4, 4a and 5.
///
/// The handshake is one transaction, from the first message to the answer of the proxy, or to the refusal
/// of a login. What follows a CONNECT or BIND that worked is read as a connection of its own.
public struct SOCKSConnectionAnalyzer: TunnelingAnalyzer {
    public static let defaultPorts: [UInt16] = [1080]

    /// What comes next.
    private enum Step: Sendable {
        case start
        case request4, reply4
        case choice
        case login, loginReply
        /// A login with GSSAPI. Its messages come from both sides in turn.
        case security
        case request5, reply5
        /// The proxy tells who has connected after a BIND.
        case peer
        case done
    }

    private let id: TCPConnectionID
    private var step = Step.start
    private var buffers = BothSides(ByteQueue())
    private var session: OpenExchange?
    private var command: SOCKSCommand?
    private var port: UInt16 = 0
    private var opened: OpenedTunnel?

    public init(connection: TCPConnectionID) { id = connection }

    /// The client speaks first, in one small message.
    public static func matchesContent(_ data: Data) -> Bool { SOCKS5Greeting.isWhole(data) || SOCKS4Request.isWhole(data) }
    public static func claims(_ data: Data) -> Bool { SOCKS5Greeting.isWhole(data) }

    public mutating func handle(_ event: ConnectionStreamEvent, at now: Duration) -> [Transaction] {
        if case .done = step { return [] }
        switch event {
        case .data(let side, let data):
            buffers[side].append(data)
            while true {
                if let end = advance(at: now) { return end }
                if !isMoving { return [] }
            }
        case .gap, .closed:
            // Without the second answer a BIND has still been granted.
            if case .peer = step { return finish(.ok, Self.success, at: nil) }
            return finish(.unanswered, nil, at: nil)
        }
    }

    private static let success = "succeeded"
    /// The last call of ``advance(at:)`` read a message.
    private var isMoving = false

    func openedTunnel(at now: Duration) -> OpenedTunnel? { opened }

    /// Takes a message of one side. Returns `nil` if it has not arrived, or ends the analysis if it is none.
    private mutating func take<M>(
        _ side: StreamDirection, _ parse: (Data) -> SOCKSParseResult<M>, _ broken: inout Bool
    ) -> M? {
        guard !buffers[side].isEmpty else { return nil }
        switch parse(buffers[side].unread) {
        case .incomplete: return nil
        case .malformed:
            broken = true
            return nil
        case .message(let message, let count):
            buffers[side].removeFirst(count)
            if side == .clientToServer { session?.bytes += count } else { session?.bytesBack += count }
            isMoving = true
            return message
        }
    }

    /// Reads one message, and returns the transactions if it was the last.
    private mutating func advance(at now: Duration) -> [Transaction]? {
        isMoving = false
        var broken = false
        switch step {
        case .start:
            guard let first = buffers[.clientToServer].unread.first else {
                // The proxy never speaks first.
                return buffers[.serverToClient].isEmpty ? nil : finish(.unanswered, nil, at: nil)
            }
            if session == nil { session = OpenExchange(text: "SOCKS", start: now, bytes: 0) }
            if first == 4 {
                (step, isMoving) = (.request4, true)
            } else if let greeting = take(.clientToServer, SOCKS5Greeting.parse, &broken) {
                note(version: "5")
                session?.details.add("offer", greeting.methods.map(\.description))
                step = .choice
            }
        case .request4:
            guard let request = take(.clientToServer, SOCKS4Request.parse, &broken) else { break }
            note(version: "4")
            session?.set(.socksUser, request.user)
            session?.facts.add("request.host", request.address.description)
            note(request.command, request.host, request.port)
            step = .reply4
        case .reply4:
            guard let reply = take(.serverToClient, SOCKS4Reply.parse, &broken) else { break }
            session?.facts.add("replyCode", number: reply.code)
            noteBound(.ipv4(reply.address), reply.port)
            return answer(reply.isSuccess, SOCKS4Reply.name(of: reply.code), at: now)
        case .choice:
            guard let choice = take(.serverToClient, SOCKS5Choice.parse, &broken) else { break }
            session?.set(.socksMethod, choice.method.description)
            switch choice.method {
            case .none: step = .request5
            case .password: step = .login
            case .gssapi: step = .security
            case .unacceptable: return finish(.error, "no acceptable method", at: now)
            default: return finish(.ok, "hidden", at: now)
            }
        case .login:
            guard let login = take(.clientToServer, SOCKS5Login.parse, &broken) else { break }
            session?.set(.socksUser, login.user)
            session?.facts.add("user", login.user)
            step = .loginReply
        case .loginReply:
            guard let reply = take(.serverToClient, SOCKS5LoginReply.parse, &broken) else { break }
            session?.details.add("login", reply.isSuccess ? "accepted" : "refused")
            session?.facts.add("loginCode", number: reply.code)
            guard reply.isSuccess else { return finish(.error, "login refused", at: now) }
            step = .request5
        case .security:
            for side in [StreamDirection.clientToServer, .serverToClient] {
                guard let message = take(side, SOCKS5SecurityMessage.parse, &broken) else { continue }
                if message.isAbort {
                    session?.details.add("login", "refused")
                    return finish(.error, "login refused", at: now)
                }
                // The request comes inside such messages unless both sides choose no protection.
                if message.kind == 3 { return finish(.ok, "hidden", at: now) }
                break
            }
            if !isMoving, buffers[.clientToServer].unread.first == 5 { (step, isMoving, broken) = (.request5, true, false) }
        case .request5:
            guard let request = take(.clientToServer, SOCKS5Request.parse, &broken) else { break }
            session?.facts.add("request." + (request.host.name == nil ? "host" : "name"), request.host.description)
            note(request.command, request.host, request.port)
            step = .reply5
        case .reply5:
            guard let reply = take(.serverToClient, SOCKS5Reply.parse, &broken) else { break }
            session?.facts.add("replyCode", number: reply.code)
            noteBound(reply.host, reply.port)
            return answer(reply.isSuccess, SOCKS5Reply.name(of: reply.code), at: now)
        case .peer:
            let isOld = session?.facts["version"] == "4"
            let peer: (Bool, String, SOCKSHost, UInt16)?
            if isOld {
                peer = take(.serverToClient, SOCKS4Reply.parse, &broken).map {
                    ($0.isSuccess, SOCKS4Reply.name(of: $0.code), .ipv4($0.address), $0.port)
                }
            } else {
                peer = take(.serverToClient, SOCKS5Reply.parse, &broken).map {
                    ($0.isSuccess, SOCKS5Reply.name(of: $0.code), $0.host, $0.port)
                }
            }
            guard let peer else { break }
            guard peer.0 else { return finish(.error, peer.1, at: now) }
            session?.details.add("peer", Self.endpoint(peer.2, peer.3))
            return open(nil, at: now)
        case .done: break
        }
        return broken ? finish(.unanswered, nil, at: nil) : nil
    }

    private mutating func note(version: String) {
        session?.set(.socksVersion, version)
        session?.facts.add("version", version)
    }

    private mutating func note(_ command: SOCKSCommand, _ host: SOCKSHost, _ port: UInt16) {
        (self.command, self.port) = (command, port)
        session?.text = "\(command) \(Self.endpoint(host, port))"
        session?.set(.socksCommand, command.description)
        session?.set(.socksHost, host.description)
        session?.set(.socksPort, "\(port)")
        if let name = host.name, session?.facts["request.name"] == nil { session?.facts.add("request.name", name) }
        session?.facts.add("request_p", number: port)
    }

    private mutating func noteBound(_ host: SOCKSHost, _ port: UInt16) {
        session?.set(.socksBoundHost, host.description)
        session?.set(.socksBoundPort, "\(port)")
        session?.facts.add("bound." + (host.name == nil ? "host" : "name"), host.description)
        session?.facts.add("bound_p", number: port)
    }

    private static func endpoint(_ host: SOCKSHost, _ port: UInt16) -> String {
        if case .ipv6 = host { return "[\(host)]:\(port)" }
        return "\(host):\(port)"
    }

    private mutating func answer(_ isSuccess: Bool, _ text: String, at now: Duration) -> [Transaction]? {
        guard isSuccess else { return finish(.error, text, at: now) }
        switch command {
        case .connect: return open(port, at: now)
        case .bind:
            step = .peer
            return nil
        // The datagrams go elsewhere.
        default: return finish(.ok, text, at: now)
        }
    }

    private mutating func open(_ port: UInt16?, at now: Duration) -> [Transaction] {
        var tunnel = OpenedTunnel(port: port)
        for side in [StreamDirection.clientToServer, .serverToClient] where !buffers[side].isEmpty {
            tunnel.rest.append(.data(side, buffers[side].unread))
        }
        opened = tunnel
        return finish(.ok, Self.success, at: now)
    }

    private mutating func finish(_ status: Transaction.Status, _ answer: String?, at now: Duration?) -> [Transaction] {
        step = .done
        buffers = BothSides(ByteQueue())
        // Without a version nothing was SOCKS.
        guard var session, let version = session.facts["version"] else { return [] }
        self.session = nil
        session.text = "SOCKS\(version)" + (command == nil ? "" : " " + session.text)
        return [session.transaction("socks", id, status, answer: answer, at: now)]
    }
}
