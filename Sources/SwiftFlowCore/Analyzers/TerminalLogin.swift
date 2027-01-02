import Foundation
import SwiftPacketCore

/// Follows the login on a terminal, as Telnet and rlogin show it: the server asks for a name
/// and a password, and the client types them.
///
/// It keeps the name and never the password. After a login that worked it reads nothing more.
/// What the server says is all that tells the result, so only common texts are understood.
struct TerminalLogin: Sendable {
    struct Attempt: Sendable, Equatable {
        enum Result: Sendable, Equatable { case accepted, refused, unanswered }

        var user: String?
        /// When the client sent the last part.
        var start: Duration
        var hasPassword = false
        var result = Result.unanswered
        /// The line with which the server refused.
        var message: String?
    }

    private enum State: Sendable {
        /// Nobody has asked for anything.
        case idle
        /// The client types its name.
        case name
        /// The name is known, and the server has not asked for more.
        case named
        case password
        /// The server checks the password.
        case waiting
        case finished
    }

    private var state = State.idle
    private var attempt: Attempt?
    /// What the client has typed of its name.
    private var typed: [UInt8] = []
    /// What the server has said since the client ended a line.
    private var answer = ""
    /// The client did not wait for the question for its password.
    private var isAhead = false
    /// The name of the attempt before.
    private var earlierUser: String?
    private var shown = 0
    private static let maxName = 256
    /// Without a question after so many bytes, this is no login.
    private static let maxShown = 1 << 16
    private static let maxAnswer = 4096

    /// The server asked for a name or a password at least once.
    private(set) var hasAsked = false
    var isFinished: Bool { state == .finished }

    /// The name is known before the server asks.
    mutating func begin(_ user: String?, at now: Duration) {
        attempt = Attempt(user: user, start: now)
        state = .named
        answer = ""
    }

    /// Reads text of the client. Everything that is not a name is dropped here.
    mutating func type(_ text: Data, at now: Duration) {
        for byte in text {
            let isEnd = byte == 0x0D || byte == 0x0A
            switch state {
            case .name:
                switch byte {
                case 0x0D, 0x0A:
                    guard !typed.isEmpty else { continue }
                    attempt = Attempt(user: String(decoding: typed, as: UTF8.self), start: now)
                    (state, answer, isAhead) = (.named, "", false)
                case 0x08, 0x7F: if !typed.isEmpty { typed.removeLast() }
                case 0x15: typed = []  // the key that deletes the line
                case 0x20...: if typed.count < Self.maxName { typed.append(byte) }
                default: continue
                }
            case .named:
                // The line feed after the name does not count.
                if isEnd { if isAhead { attempt?.start = now } } else if byte >= 0x20 { isAhead = true }
            case .password:
                guard isEnd else { continue }
                attempt?.hasPassword = true
                attempt?.start = now
                (state, answer) = (.waiting, "")
            case .idle, .waiting, .finished: continue
            }
        }
    }

    /// Reads text of the server, and returns the attempts that it ends.
    mutating func show(_ text: Data, at now: Duration) -> [Attempt] {
        guard state != .finished else { return [] }
        if !hasAsked, state == .idle {
            shown += text.count
            guard shown <= Self.maxShown else {
                state = .finished
                return []
            }
        }
        answer += Self.plain(text)
        if answer.utf8.count > Self.maxAnswer { answer = String(answer.suffix(Self.maxAnswer / 2)) }
        let lines = answer.split(whereSeparator: \.isNewline)
        // A refusal is a whole line, and a question stands at the end of an open one.
        let whole = answer.last?.isNewline == true ? lines : lines.dropLast()
        let last = (answer.last?.isNewline == true ? nil : lines.last).map { $0.trimmingCharacters(in: .whitespaces).lowercased() } ?? ""
        let asksName = Self.namePrompts.contains { last.hasSuffix($0) } && !["last login:", "failed login:"].contains(where: last.hasSuffix)
        let asksPassword = last.hasSuffix(":") && Self.passwordWords.contains { last.contains($0) }

        var out: [Attempt] = []
        switch state {
        case .idle, .name: break
        case .password:
            // The server can give up before the client has typed anything.
            guard let refusal = Self.refusal(whole) else { return [] }
            out = end(.refused, refusal)
        case .named, .waiting:
            if let refusal = Self.refusal(whole) {
                out = end(.refused, refusal)
            } else if asksName || (asksPassword && state == .waiting) {
                out = end(.refused, nil)
            } else if !asksPassword, Self.isWelcome(lines, last) {
                out = end(.accepted, nil)
                state = .finished
                return out
            }
        case .finished: return []
        }
        if asksName {
            (state, typed, hasAsked) = (.name, [], true)
            answer = ""
        } else if asksPassword {
            // Some systems ask for the password again, and keep the name.
            if attempt == nil { attempt = Attempt(user: earlierUser, start: now) }
            hasAsked = true
            state = isAhead ? .waiting : .password
            if isAhead { attempt?.hasPassword = true }
            (isAhead, answer) = (false, "")
        }
        return out
    }

    /// Ends the login with a proof that needs no terminal.
    mutating func prove(_ user: String?, _ isAccepted: Bool, at now: Duration) -> Attempt {
        if isAccepted { state = .finished }
        return Attempt(user: user, start: now, result: isAccepted ? .accepted : .refused)
    }

    /// The attempt that has no result when the connection ends, or when the rest cannot be read.
    mutating func finish() -> [Attempt] {
        defer { (state, attempt) = (.finished, nil) }
        // The connection can end in the middle of the line that refuses.
        if let refusal = Self.refusal(answer.split(whereSeparator: \.isNewline)) { return end(.refused, refusal) }
        return attempt.map { [$0] } ?? []
    }

    private mutating func end(_ result: Attempt.Result, _ message: String?) -> [Attempt] {
        guard var attempt else { return [] }
        self.attempt = nil
        (attempt.result, attempt.message) = (result, message)
        (earlierUser, state) = (attempt.user, .idle)
        return [attempt]
    }

    // MARK: Texts

    private static let namePrompts = ["login:", "login as:", "username:", "user name:", "user:", "user id:", "userid:"]
    private static let passwordWords = ["password", "passwd", "passcode"]
    private static let refusals = [
        "incorrect", "login failed", "logon failed", "failed to log", "authentication fail", "denied", "invalid",
        "bad password", "bad secret", "timed out", "too many", "not allowed", "not permitted", "unknown user",
    ]

    /// The line that says that the login failed.
    private static func refusal(_ lines: some Sequence<Substring>) -> String? {
        for line in lines {
            let text = line.lowercased()
            // Some systems tell of earlier failures after a login that worked.
            if text.contains("last login") || text.contains("last failed login") || text.contains("since the last") { return nil }
            if refusals.contains(where: text.contains) { return line.trimmingCharacters(in: .whitespaces) }
        }
        return nil
    }

    private static func isWelcome(_ lines: [Substring], _ last: String) -> Bool {
        // A message of some systems starts with a percent sign.
        if let end = last.last, "$#>%".contains(end), last != "%" { return true }
        return lines.contains {
            let text = $0.lowercased()
            return text.contains("last login") || text.contains("welcome") || text.contains("login successful")
        }
    }

    /// Text without the commands that move the cursor or choose colors.
    private static func plain(_ data: Data) -> String {
        var (out, escape): ([UInt8], Int) = ([], 0)
        for byte in data {
            switch escape {
            case 1: escape = byte == 0x5B ? 2 : 0
            case 2: if (0x40...0x7E).contains(byte) { escape = 0 }
            default:
                if byte == 0x1B { escape = 1 } else if byte >= 0x20 || byte == 0x0A || byte == 0x0D { out.append(byte) }
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
