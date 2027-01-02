import Foundation
import SwiftPacketCore

/// Hashes a mail message and its attachments while it passes, and reads its
/// header.
struct MailCapture: Sendable {
    /// What has not been read. Single lines are slow to hash.
    private var bytes = Data()
    private var hasher: FileHasher
    private var reader: MailReader
    private var isIncomplete = false

    init(fileOptions: FileOptions) {
        hasher = FileHasher(fileOptions: fileOptions)
        reader = MailReader(fileOptions: fileOptions)
    }

    mutating func append(_ data: Data) {
        guard !isIncomplete else { return }
        bytes.append(data)
        if bytes.count >= 16_384 { readBytes() }
    }

    private mutating func readBytes() {
        hasher.update(bytes)
        reader.append(bytes)
        bytes.removeAll(keepingCapacity: true)
    }

    /// A line of a message that ends with a lone dot. Lines that start with a
    /// dot have another one in front (RFC 5321 §4.5.2).
    mutating func append(line: Data) {
        append(line.first == UInt8(ascii: ".") ? line.dropFirst() : line)
    }

    /// Part of the message was lost. What follows has no known place.
    mutating func lose() { isIncomplete = true }

    typealias Contents = (files: [FileObject], details: ProtocolDetails, facts: ProtocolFacts)
    private static let fields = [
        ("date", "Date"), ("from", "From"), ("to", "To"), ("cc", "Cc"), ("replyTo", "Reply-To"), ("messageID", "Message-ID"),
        ("inReplyTo", "In-Reply-To"), ("subject", "Subject"), ("originatingAddress", "X-Originating-IP"),
        ("received", "Received"), ("userAgent", "User-Agent"), ("userAgent", "X-Mailer"), ("userAgent", "X-User-Agent"),
    ]

    /// The message as a file, its attachments, and what its header says.
    /// `isWhole` is false for a part that the client asked for.
    func finish(source: String, fromClient: Bool, isWhole: Bool = true) -> Contents {
        var files: [FileObject] = []
        var details = ProtocolDetails()
        var facts = ProtocolFacts()
        var capture = self
        capture.readBytes()
        capture.reader.finish()
        guard capture.hasher.totalBytes > 0, let message = capture.reader.message else { return (files, details, facts) }
        for (name, field) in Self.fields { facts.add(name, message.values(of: field)) }
        let isComplete = isWhole && !isIncomplete
        if isComplete, var file = capture.hasher.finalize(source: source, fromClient: fromClient) {
            file.mimeType = "message/rfc822"
            files.append(file)
        }
        // Without all of it, the header still has its meaning.
        details.add("subject", message.subject)
        details.add("messageID", message.messageID)
        for name in ["From", "To", "Cc", "Reply-To"] {
            let key = name == "Reply-To" ? "replyTo" : name.lowercased()
            details.add(key, message.addresses(name).prefix(64).lazy.map(\.address))
        }
        for field in message.values(of: "DKIM-Signature").prefix(8) {
            details.add("dkim", DKIMSignature(field)?.domain)
        }
        for part in capture.reader.parts {
            details.add("content", part.type)
            details.add("transferEncoding", part.transferEncoding == "7bit" ? nil : part.transferEncoding)
            guard isComplete, var file = part.content?.finalize(source: source, fromClient: fromClient) else { continue }
            file.name = part.name
            file.mimeType = file.mimeType ?? part.type
            details.add("attachment", part.name)
            files.append(file)
        }
        return (files, details, facts)
    }
}

/// The code in brackets that starts a reply of IMAP or POP3, such as
/// `UIDNEXT` of `[UIDNEXT 4392]`.
func bracketedCode(_ text: String) -> String? {
    guard text.hasPrefix("[") else { return nil }
    let code = text.dropFirst().prefix { $0 != " " && $0 != "]" }
    return code.isEmpty || code.count > 64 ? nil : String(code)
}
