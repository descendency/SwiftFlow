import Foundation
import SwiftPacketCore

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// Reads what is inside the encryption of an SSH connection: logins, channels,
/// forwarded ports, and files. Side 0 is the client.
struct SSHSessionReader: Sendable {
    fileprivate struct Login: Sendable {
        let start: Duration
        let query: String
        var details: ProtocolDetails
        let bytesOut: Int
    }
    private struct Forward: Sendable {
        let start: Duration
        /// `nil` for a request that needs no record, such as a keepalive.
        let query: String?
        let bytes: Int
    }
    fileprivate struct Channel: Sendable {
        let start: Duration
        var name: String
        var details = ProtocolDetails()
        var bytes = [0, 0]
        /// Output on the error stream.
        var errorBytes = 0
        var isClosed = [false, false]
        var outcome: (text: String, isOK: Bool)?
        /// The requests of each side that wait for an answer.
        var asked: [[String]] = [[], []]
        var sftp: SFTPReader?
        var scp: SCPReader?
        /// The numbers by which each side knows the channel.
        var numbers: [UInt32?] = [nil, nil]
    }

    private let id: TCPConnectionID
    private let fileOptions: FileOptions
    private(set) var notes = ProtocolDetails()
    private var login: Login?
    private var forwards: [[Forward]] = [[], []]
    private var channels: [Int: Channel] = [:]
    private var nextChannel = 0
    /// Channels by the number that each side gave them.
    private var byNumber: [[UInt32: Int]] = [[:], [:]]
    private static let maxChannels = 1024
    private static let maxForwards = 256

    init(id: TCPConnectionID, fileOptions: FileOptions) { (self.id, self.fileOptions) = (id, fileOptions) }

    mutating func read(_ message: SSHMessage, side: Int, bytes: Int, at now: Duration) -> [Transaction] {
        switch message {
        case .authRequest(let user, _, let method):
            let earlier = finishLogin(nil, .unanswered, bytesIn: 0, at: now)
            login = Login(start: now, method, user: user, bytes: bytes)
            return earlier
        case .authKeyAccepted: return finishLogin("accepted", .ok, bytesIn: bytes, at: now)
        case .authPasswordExpired: return finishLogin("password expired", .error, bytesIn: bytes, at: now)
        case .authPrompts(_, let instruction, let prompts):
            login?.details.add("instruction", instruction)
            login?.details.add("prompt", prompts.map(\.text))
        case .authSuccess: return finishLogin("success", .ok, bytesIn: bytes, at: now)
        case .authFailure(let remaining, let isPartial):
            login?.details.add("remaining", remaining)
            return finishLogin(
                isPartial ? "partial success" : "failure", isPartial ? .ok : .error, bytesIn: bytes, at: now)
        case .authBanner(let text): notes.add("ssh.banner", text.trimmingCharacters(in: .whitespacesAndNewlines))

        case .globalRequest(let name, let wantsReply, let request):
            notes.add("ssh.request", name)
            var query: String?
            switch request {
            case .forward(let address, let port), .cancelForward(let address, let port):
                query = "\(name) \(address.isEmpty ? "*" : address):\(port)"
            case .hostKeys(let keys): notes.add("ssh.hostKey", keys.lazy.map(Self.fingerprint))
            case .other: break
            }
            guard wantsReply, forwards[side].count < Self.maxForwards else { break }
            forwards[side].append(Forward(start: now, query: query, bytes: bytes))
        case .requestSuccess(let data):
            var text = "OK"
            // The port that the server chose.
            if data.count == 4 { text = "port \(data.reduce(0) { $0 << 8 | Int($1) })" }
            return finishForward(1 - side, text, .ok, bytesIn: bytes, at: now)
        case .requestFailure: return finishForward(1 - side, "refused", .error, bytesIn: bytes, at: now)

        case .channelOpen(let kind, let sender, _, _):
            guard channels.count < Self.maxChannels else { break }
            var channel = Channel(start: now, name: Self.name(kind))
            channel.numbers[side] = sender
            if side == 1 { channel.details.add("openedBy", "server") }
            switch kind {
            case .directTCPIP(_, _, let host, let port), .forwardedTCPIP(_, _, let host, let port), .x11(let host, let port):
                channel.details.add("originator", "\(host):\(port)")
            default: break
            }
            channels[nextChannel] = channel
            byNumber[side][sender] = nextChannel
            nextChannel += 1
        case .channelConfirmation(let recipient, let sender, _, _):
            guard let index = byNumber[1 - side][recipient] else { break }
            channels[index]?.numbers[side] = sender
            byNumber[side][sender] = index
        case .channelOpenFailure(let recipient, _, let text):
            return change(recipient, side) {
                $0.outcome = ("open failed: \(text)", false)
                $0.isClosed = [true, true]
                return []
            } + finishChannel(recipient, side, at: now)
        case .channelData(let recipient, let data):
            let id = id
            return change(recipient, side) { channel in
                channel.bytes[side] += data.count
                channel.scp?.read(data, side: side)
                return channel.sftp?.read(data, side: side, id: id, at: now) ?? []
            }
        case .channelExtendedData(let recipient, _, let data):
            _ = change(recipient, side) { channel in
                channel.bytes[side] += data.count
                channel.errorBytes += data.count
                return []
            }
        case .channelRequest(let recipient, let name, let wantsReply, let request):
            let fileOptions = fileOptions
            _ = change(recipient, side) { channel in
                channel.ask(name, request, fileOptions: fileOptions)
                if wantsReply, channel.asked[side].count < 64 { channel.asked[side].append(name) }
                return []
            }
        case .channelSuccess(let recipient), .channelFailure(let recipient):
            var isFailure = false
            if case .channelFailure = message { isFailure = true }
            _ = change(recipient, side) { channel in
                guard !channel.asked[1 - side].isEmpty else { return [] }
                let name = channel.asked[1 - side].removeFirst()
                guard isFailure else { return [] }
                channel.details.add("refused", name)
                if ["exec", "shell", "subsystem"].contains(name) { channel.outcome = ("refused", false) }
                return []
            }
        case .channelClose(let recipient):
            let index = byNumber[1 - side][recipient]
            _ = change(recipient, side) { channel in
                channel.isClosed[side] = true
                return []
            }
            if let index, channels[index]?.isClosed == [true, true] {
                return finishChannel(recipient, side, at: now)
            }
        default: break
        }
        return []
    }

    /// A part of one side is missing, and its later packets do not open.
    mutating func lose(_ side: Int) {
        for index in channels.keys { channels[index]?.lose() }
    }

    /// Reports what has no answer yet.
    mutating func close(at now: Duration) -> [Transaction] {
        var out = finishLogin(nil, .unanswered, bytesIn: 0, at: now)
        for side in 0..<2 {
            while !forwards[side].isEmpty { out += finishForward(side, nil, .unanswered, bytesIn: 0, at: now) }
        }
        for index in channels.keys.sorted() { out += report(index, at: now) }
        return out
    }

    // MARK: Records

    private func record(
        _ type: String, start: Duration, _ status: Transaction.Status, _ query: String, _ response: String?,
        bytes: (Int, Int), details: ProtocolDetails = ProtocolDetails(), files: [FileObject] = [], at now: Duration
    ) -> Transaction {
        Transaction(
            type: type, transport: .tcp, client: id.client, server: id.server, start: start,
            latency: response == nil ? nil : max(.zero, now - start), status: status, query: query,
            response: response, bytesOut: bytes.0, bytesIn: bytes.1, details: details, files: files)
    }

    private mutating func finishLogin(
        _ response: String?, _ status: Transaction.Status, bytesIn: Int, at now: Duration
    ) -> [Transaction] {
        guard let login else { return [] }
        self.login = nil
        return [
            record(
                "ssh-auth", start: login.start, status, login.query, response, bytes: (login.bytesOut, bytesIn),
                details: login.details, at: now)
        ]
    }

    private mutating func finishForward(
        _ side: Int, _ response: String?, _ status: Transaction.Status, bytesIn: Int, at now: Duration
    ) -> [Transaction] {
        guard !forwards[side].isEmpty else { return [] }
        let forward = forwards[side].removeFirst()
        guard let query = forward.query else { return [] }
        return [
            record(
                "ssh-forward", start: forward.start, status, query, response, bytes: (forward.bytes, bytesIn), at: now)
        ]
    }

    /// Changes the channel that `side` addresses by the other side's number.
    private mutating func change(
        _ recipient: UInt32, _ side: Int, _ body: (inout Channel) -> [Transaction]
    ) -> [Transaction] {
        guard let index = byNumber[1 - side][recipient], channels[index] != nil else { return [] }
        return body(&channels[index]!)
    }

    private mutating func finishChannel(_ recipient: UInt32, _ side: Int, at now: Duration) -> [Transaction] {
        byNumber[1 - side][recipient].map { report($0, at: now) } ?? []
    }

    private mutating func report(_ index: Int, at now: Duration) -> [Transaction] {
        guard var channel = channels.removeValue(forKey: index) else { return [] }
        for side in 0..<2 {
            if let number = channel.numbers[side] { byNumber[side][number] = nil }
        }
        let isClosed = channel.isClosed == [true, true]
        let earlier = channel.sftp?.close(id: id, at: now) ?? []
        if channel.errorBytes > 0 { channel.details.add("errorBytes", String(channel.errorBytes)) }
        let outcome = channel.outcome ?? (isClosed ? ("closed", true) : nil)
        return earlier + [
            record(
                "ssh-channel", start: channel.start, outcome.map { $0.isOK ? .ok : .error } ?? .unanswered,
                channel.name, outcome?.text, bytes: (channel.bytes[0], channel.bytes[1]), details: channel.details,
                files: channel.scp?.files ?? [], at: now)
        ]
    }

    private static func name(_ kind: SSHChannelKind) -> String {
        switch kind {
        case .session: "session"
        case .x11: "x11"
        case .directTCPIP(let host, let port, _, _): "direct-tcpip \(host):\(port)"
        case .forwardedTCPIP(let address, let port, _, _):
            "forwarded-tcpip \(address.isEmpty ? "*" : address):\(port)"
        case .directStreamLocal(let path): "direct-streamlocal@openssh.com \(path)"
        case .agent: "auth-agent@openssh.com"
        case .other(let name, _): name
        }
    }

    fileprivate static func fingerprint(_ key: Data) -> String {
        let digits = Data(SHA256.hash(data: key)).base64EncodedString()
        return "SHA256:" + digits.prefix { $0 != "=" }
    }
}

extension SSHSessionReader.Login {
    fileprivate init(start: Duration, _ method: SSHAuthMethod, user: String, bytes: Int) {
        var details = ProtocolDetails()
        details.add("user", user)
        let name: String
        func add(_ algorithm: String, _ key: Data) {
            details.add("keyAlgorithm", algorithm)
            details.add("key", SSHSessionReader.fingerprint(key))
        }
        switch method {
        case .none: name = "none"
        case .password: name = "password"
        case .passwordChange: name = "password-change"
        case .publicKey(let algorithm, let key, let signature):
            name = signature == nil ? "publickey-query" : "publickey"
            add(algorithm, key)
        case .hostBased(let algorithm, let key, let host, let owner, _):
            name = "hostbased"
            add(algorithm, key)
            details.add("clientHost", host)
            details.add("clientUser", owner)
        case .keyboardInteractive: name = "keyboard-interactive"
        case .other(let other, _): name = other
        }
        details.add("method", name)
        (self.start, query, self.details, bytesOut) = (start, "\(name) \(user)", details, bytes)
    }
}

extension SSHSessionReader.Channel {
    fileprivate mutating func ask(_ request: String, _ content: SSHChannelRequest, fileOptions: FileOptions) {
        details.add("request", request)
        switch content {
        case .terminal(let type, let size, _): details.add("terminal", "\(type) \(size.columns)x\(size.rows)")
        case .environment(let variable, let value): details.add("environment", "\(variable)=\(value)")
        case .shell: name += " shell"
        case .execute(let command):
            name += " exec \(command)"
            scp = SCPReader(command: command, fileOptions: fileOptions)
        case .subsystem(let subsystem):
            name += " subsystem \(subsystem)"
            if subsystem == "sftp" { sftp = SFTPReader(fileOptions: fileOptions) }
        case .signal(let signal): details.add("signal", signal)
        case .exitStatus(let code): outcome = ("exit \(code)", code == 0)
        case .exitSignal(let signal, _, let text):
            outcome = ("signal \(signal)", false)
            details.add("exitText", text)
        default: break
        }
    }

    fileprivate mutating func lose() {
        sftp?.lose()
        scp = nil
    }
}

/// The files of an `scp` command (the protocol of rcp).
private struct SCPReader: Sendable {
    /// The side that sends the files.
    private let sender: Int
    private let fileOptions: FileOptions
    private var buffer = ByteQueue()
    private var current: (name: String, size: UInt64, place: UInt64, content: FileAssembler)?
    private(set) var files: [FileObject] = []
    private var isBroken = false
    private static let maxFiles = 1024

    init?(command: String, fileOptions: FileOptions) {
        let words = command.split(separator: " ")
        guard let program = words.first, program == "scp" || program.hasSuffix("/scp") else { return nil }
        let options = words.dropFirst().filter { $0.hasPrefix("-") }
        if options.contains(where: { $0.contains("t") }) { sender = 0 } else if options.contains(where: { $0.contains("f") }) {
            sender = 1
        } else {
            return nil
        }
        self.fileOptions = fileOptions
    }

    mutating func read(_ data: Data, side: Int) {
        guard side == sender, !isBroken else { return }
        buffer.append(data)
        while !buffer.isEmpty {
            if let file = current {
                let part = buffer.unread.prefix(Int(clamping: file.size - file.place))
                if !part.isEmpty {
                    var room = 0
                    current!.content.add(part, at: file.place, room: &room)
                    current!.place += UInt64(part.count)
                    buffer.removeFirst(part.count)
                }
                // One byte follows that says whether the file was read well.
                guard current!.place == file.size, let end = buffer.unread.first else { return }
                buffer.removeFirst(1)
                if end == 0, files.count < Self.maxFiles,
                    var object = current!.content.finalize(source: "SSH") {
                    object.fromClient = sender == 0
                    object.name = file.name
                    files.append(object)
                }
                current = nil
                continue
            }
            do {
                guard let (message, size) = try SCPMessage.parse(buffer.unread) else { return }
                buffer.removeFirst(size)
                if case .file(_, let size, let name) = message {
                    current = (name, size, 0, FileAssembler(fileOptions: fileOptions, fromClient: false))
                }
            } catch {
                (isBroken, buffer) = (true, ByteQueue())
                return
            }
        }
    }
}
