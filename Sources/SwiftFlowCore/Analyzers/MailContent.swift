import Foundation
import SwiftPacketCore

/// Collects a mail message while it passes, then reads its header and its
/// parts.
struct MailCapture: Sendable {
    /// Larger messages are hashed but not read.
    static let maxBytes = 4 << 20

    private var bytes = Data()
    /// How many of `bytes` the hasher has seen. It is slow with single lines.
    private var hashed = 0
    private var hasher: FileHasher
    private var isTooLong = false
    private var isIncomplete = false
    private let computesMD5: Bool

    init(computesMD5: Bool) {
        self.computesMD5 = computesMD5
        hasher = FileHasher(computesMD5: computesMD5)
    }

    mutating func append(_ data: Data) {
        guard !isIncomplete else { return }
        if bytes.count + data.count > Self.maxBytes { isTooLong = true }
        if !isTooLong { bytes.append(data) }
        if isTooLong || bytes.count - hashed >= 16_384 { hashRest() }
        if isTooLong { hasher.update(data) }
    }

    private mutating func hashRest() {
        guard hashed < bytes.count else { return }
        hasher.update(bytes[(bytes.startIndex + hashed)...])
        hashed = bytes.count
    }

    /// A line of a message that ends with a lone dot. Lines that start with a
    /// dot have another one in front (RFC 5321 §4.5.2).
    mutating func append(line: Data) {
        append(line.first == UInt8(ascii: ".") ? line.dropFirst() : line)
    }

    /// Part of the message was lost. What follows has no known place.
    mutating func lose() { isIncomplete = true }

    /// The message as a file, its attachments, and what its header says.
    /// `isWhole` is false for a part that the client asked for.
    func finish(source: String, fromClient: Bool, isWhole: Bool = true) -> (files: [FileObject], details: ProtocolDetails) {
        var files: [FileObject] = []
        var details = ProtocolDetails()
        var whole = self
        whole.hashRest()
        if isWhole, !isIncomplete, var file = whole.hasher.finalize(source: source, fromClient: fromClient) {
            file.mimeType = "message/rfc822"
            files.append(file)
        }
        // Without all of it, the header still has its meaning.
        guard !bytes.isEmpty else { return (files, details) }
        let message = MIMEEntity(bytes)
        details.add("subject", message.subject)
        details.add("messageID", message.messageID)
        for name in ["From", "To", "Cc", "Reply-To"] {
            let key = name == "Reply-To" ? "replyTo" : name.lowercased()
            details.add(key, message.addresses(name).prefix(64).lazy.map(\.address))
        }
        for field in message.values(of: "DKIM-Signature").prefix(8) {
            details.add("dkim", DKIMSignature(field)?.domain)
        }
        for part in message.allParts.prefix(256) {
            details.add("content", part.contentType.value)
            details.add("transferEncoding", part.transferEncoding == "7bit" ? nil : part.transferEncoding)
            guard isWhole, !isIncomplete, !isTooLong, part.parts.isEmpty,
                part.isAttachment || part.fileName != nil
            else { continue }
            var hasher = FileHasher(computesMD5: computesMD5)
            hasher.update(part.body)
            guard var file = hasher.finalize(source: source, fromClient: fromClient) else { continue }
            file.name = part.fileName
            file.mimeType = file.mimeType ?? part.contentType.value
            details.add("attachment", part.fileName)
            files.append(file)
        }
        return (files, details)
    }
}

/// The code in brackets that starts a reply of IMAP or POP3, such as
/// `UIDNEXT` of `[UIDNEXT 4392]`.
func bracketedCode(_ text: String) -> String? {
    guard text.hasPrefix("[") else { return nil }
    let code = text.dropFirst().prefix { $0 != " " && $0 != "]" }
    return code.isEmpty || code.count > 64 ? nil : String(code)
}
