import Foundation
import SwiftPacketCore
import Testing

@testable import SwiftFlowCore

@Suite("Mail that is read while it passes")
struct MailReaderTests {
    /// What the reader finds if `data` arrives in pieces.
    private func parts(_ data: Data, step: () -> Int) -> [String] {
        var reader = MailReader(computesMD5: false)
        var rest = data[...]
        while !rest.isEmpty {
            let count = step()
            reader.append(Data(rest.prefix(count)))
            rest = rest.dropFirst(count)
        }
        reader.finish()
        return reader.parts.map {
            let file = $0.content?.finalize(source: "", fromClient: true)
            return "\($0.type) \($0.transferEncoding) \($0.name ?? "-") \(file?.totalBytes ?? 0) \(file?.sha256 ?? "-")"
        }
    }

    /// What `MIMEEntity` finds in the whole message.
    private func expected(_ data: Data) -> [String] {
        MIMEEntity(data).allParts.map { part in
            var hasher = FileHasher(computesMD5: false)
            if part.parts.isEmpty, part.isAttachment || part.fileName != nil { hasher.update(part.body) }
            let file = hasher.finalize(source: "", fromClient: true)
            return "\(part.contentType.value) \(part.transferEncoding) \(part.fileName ?? "-") \(file?.totalBytes ?? 0) \(file?.sha256 ?? "-")"
        }
    }

    private func check(_ text: String, sourceLocation: SourceLocation = #_sourceLocation) {
        let data = Data(text.utf8)
        for step in [1, 2, 3, 7, 50, 1000, 100_000] {
            #expect(parts(data) { step } == expected(data), "\(step) bytes at a time", sourceLocation: sourceLocation)
        }
    }

    @Test func nestedParts() {
        let inner = "Subject: in\r\nContent-Type: multipart/mixed; boundary=in\r\n\r\n--in\r\n"
            + "Content-Disposition: attachment; filename=a.txt\r\n\r\none\r\n\r\n--in\r\n"
            + "Content-Disposition: attachment; filename=b.bin\r\nContent-Transfer-Encoding: base64\r\n\r\nYWJj\r\nZA==\r\n--in--\r\n"
        check(
            "Subject: out\r\nContent-Type: multipart/mixed; boundary=\"out\"\r\n\r\npreamble\r\n--out\r\n\r\ntext\r\n--out\r\n"
                + "Content-Type: message/rfc822; name=in.eml\r\n\r\n\(inner)\r\n--out\r\n"
                + "Content-Type: message/rfc822; name=coded.eml\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                + Data(inner.utf8).base64EncodedString(options: [.lineLength76Characters, .endLineWithCarriageReturn])
                + "\r\n--out\r\nContent-Type: text/csv; name=q.csv\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"
                + "a=3Db= \r\nc=\r\n\r\n--outer\r\n--out-- \r\nepilogue\r\n--out\r\n")
    }

    @Test func partsWithoutAnEnd() {
        check("Content-Type: text/plain; name=x\r\n\r\nno parts\r\n")
        check("Content-Type: multipart/mixed; boundary=b; name=x\r\n\r\nno parts\r\n")
        check("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain; name=x\r\n\r\ncut off\r\n")
        check("Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: message/rfc822")
        check("Content-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain; name=x\n\nunix\n\n--b--\n")
        check("no header at all\r\n")
        check("")
    }

    @Test func randomMessages() {
        var random = SystemRandomNumberGenerator()
        let pieces = [
            "--a", "--b", "--a--", "--b--", "--", "-", "\r\n", "\r\n", "\r\n", "\r\n\r\n", "\n", "\r", "=", "=3D", "= ", "YWJj", "text",
            "Content-Type: multipart/mixed; boundary=a\r\n", "Content-Type: multipart/mixed; boundary=b; name=m\r\n",
            "Content-Type: message/rfc822\r\n", "Content-Type: message/rfc822; name=r\r\n", "Content-Disposition: attachment; filename=f\r\n",
            "Content-Transfer-Encoding: base64\r\n", "Content-Transfer-Encoding: quoted-printable\r\n", "X: y\r\n", " ",
        ]
        for _ in 0..<5000 {
            var text = "Content-Type: multipart/mixed; boundary=a\r\n\r\n--a\r\n"
            for _ in 0..<Int.random(in: 1...24, using: &random) { text += pieces.randomElement(using: &random)! }
            // Without its line break, the line before a boundary can have
            // another meaning. The reader cannot know that in time.
            let marked = text.replacing("\r\n", with: "RN").replacing("\r", with: "R").replacing("\n", with: "N")
            if marked.contains("RRN") || marked.contains(/--b[- R]*N--a/) { continue }
            let data = Data(text.utf8)
            let (found, wanted) = (parts(data) { Int.random(in: 1...20, using: &random) }, expected(data))
            guard found == wanted else {
                Issue.record("\(text.debugDescription)\n\(found)\n\(wanted)")
                return
            }
        }
    }

    @Test func largeAttachment() throws {
        let content = Data((0..<6 << 20).map { UInt8(truncatingIfNeeded: $0 &* 31 >> 3) })
        var capture = MailCapture(computesMD5: true)
        capture.append(Data("Subject: large\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: application/zip; name=l.zip\r\nContent-Transfer-Encoding: base64\r\n\r\n".utf8))
        var hasher = FileHasher(computesMD5: true)
        hasher.update(content)
        let text = content.base64EncodedData(options: [.lineLength76Characters, .endLineWithCarriageReturn])
        for start in stride(from: 0, to: text.count, by: 1448) { capture.append(text[start..<min(start + 1448, text.count)]) }
        capture.append(Data("\r\n--b--\r\n".utf8))
        let found = capture.finish(source: "SMTP", fromClient: true)
        #expect(found.files.count == 2)
        let file = try #require(found.files.last)
        #expect(file.name == "l.zip" && file.totalBytes == content.count)
        #expect(file.sha256 == hasher.finalize(source: "", fromClient: true)?.sha256)
    }
}

@Suite("Mail of the generator")
struct GeneratedMailTests {
    @Test("Every attachment is a file with its name", arguments: [0, 3])
    func attachments(workers: Int) async throws {
        let traffic = try GeneratedTraffic("mail")
        let found = try await traffic.run(nil, workers: workers)
        var names: Set<String> = []
        for connection in traffic.connections {
            #expect(found.lines(connection.clientPort) == connection.lines(opened: false), "\(connection.name)")
            let files = (found.transactions[connection.clientPort] ?? []).flatMap(\.files).filter { $0.name != nil }
            let wanted = connection.transactions.compactMap { $0.fields?["attachments"] }.flatMap { $0.components(separatedBy: ", ") }
            #expect(files.map { "\($0.sha256) \($0.totalBytes) \($0.name ?? "")" }.sorted() == wanted.sorted(), "\(connection.name)")
            names.formUnion(files.compactMap(\.name))
        }
        #expect(names == ["report.pdf", "prices.csv", "notes.txt", "original.eml", "photo.png"])
    }
}
