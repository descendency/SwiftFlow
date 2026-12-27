import Foundation
import Testing

@testable import SwiftFlow
import SwiftFlowEVE
import SwiftFlowZeek

#if canImport(CryptoKit)
    import CryptoKit
#else
    import Crypto
#endif

/// F6: the file carver — streaming hashes past the inspect cap, MIME
/// sniffing, and both directions (downloads and uploads).
@Suite("File carver")
struct FilesTests {
    private let id = TCPConnectionID(
        client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 49152),
        server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: 80)
    )

    private func run(_ steps: [(ConnectionStreamEvent, Double)]) -> [Transaction] {
        var analyzer = HTTPConnectionAnalyzer(connection: id)
        var events: [Transaction] = []
        for (event, time) in steps {
            events += analyzer.handle(event, at: .seconds(time))
        }
        return events
    }

    private func sha256Hex(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    @Test("MIME sniffing recognizes common magic numbers")
    func mimeSniff() {
        #expect(MIMESniffer.sniff([0x89, 0x50, 0x4E, 0x47]) == "image/png")
        #expect(MIMESniffer.sniff([0xFF, 0xD8, 0xFF, 0xE0]) == "image/jpeg")
        #expect(MIMESniffer.sniff([0x25, 0x50, 0x44, 0x46]) == "application/pdf")
        #expect(MIMESniffer.sniff([0x4D, 0x5A, 0x90, 0x00]) == "application/x-dosexec")
        #expect(MIMESniffer.sniff(Array("hello world".utf8)) == "text/plain")
        #expect(MIMESniffer.sniff(Array("  \n<!doctype html><html>".utf8)) == "text/html")
        #expect(MIMESniffer.sniff([0xCF, 0xFA, 0xED, 0xFE]) == "application/x-mach-binary")
        #expect(MIMESniffer.sniff([0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00]) == "application/wasm")
        #expect(MIMESniffer.sniff([0x28, 0xB5, 0x2F, 0xFD]) == "application/zstd")
        #expect(MIMESniffer.sniff([0x00, 0x01, 0xFE]) == nil)
    }

    @Test("An HTTP response body is hashed and typed on the transaction")
    func responseFileHashed() throws {
        let body = "%PDF-1.4 fake pdf body contents"
        let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        let events = run([
            (.data(.clientToServer, Data("GET /doc.pdf HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events.count == 1)
        let file = try #require(events[0].files.first)

        // Hashes match a direct digest of the body — proving the full body
        // was hashed, not the inspect-limited buffer.
        #expect(file.sha256 == sha256Hex(body))
        #expect(file.totalBytes == body.utf8.count)
        #expect(file.mimeType == "application/pdf")
        #expect(file.source == "HTTP")
        #expect(file.fromClient == false)  // a download
        #expect(file.fuid.hasPrefix("F"))
    }

    /// Runs one HTTP download through a registry on `port`.
    private func download(_ body: String, computesMD5: Bool, port: UInt16) -> FileObject? {
        let id = TCPConnectionID(
            client: self.id.client, server: FlowEndpoint(address: self.id.server.address, port: port))
        var registry = AnalyzerRegistry(computesMD5: computesMD5)
        registry.register(HTTPConnectionAnalyzer.self)
        let response = "HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        var transactions: [Transaction] = []
        for event: TCPStreamEvent in [
            .opened(id),
            .data(id, .clientToServer, Data("GET / HTTP/1.1\r\nHost: h\r\n\r\n".utf8)),
            .data(id, .serverToClient, Data(response.utf8)),
        ] {
            transactions += registry.observe(event, at: .zero)
        }
        return transactions.first?.files.first
    }

    @Test("MD5 is computed unless the registry turns it off", arguments: [80, 8081] as [UInt16])
    func optionalMD5(port: UInt16) throws {
        let body = "hello world"
        let both = try #require(download(body, computesMD5: true, port: port))
        #expect(both.md5 == "5eb63bbbe01eeed093cb22bb8f5acdc3")
        let shaOnly = try #require(download(body, computesMD5: false, port: port))
        #expect(shaOnly.md5.isEmpty)
        #expect(shaOnly.sha256 == both.sha256)
        #expect(shaOnly.mimeType == both.mimeType)
        #expect(shaOnly.totalBytes == both.totalBytes)
    }

    @Test("Renderers leave a missing MD5 unset")
    func missingMD5Rendering() throws {
        let file = FileObject(
            fuid: "Fabc", source: "HTTP", fromClient: false, mimeType: nil,
            totalBytes: 3, md5: "", sha256: "cafe")
        let event = FileEvent(
            file: file, uid: "C1",
            time: CaptureTime(wallClock: Date(timeIntervalSince1970: 0), offset: .zero),
            client: id.client, server: id.server, transport: .tcp)
        #expect(FilesLogRecord(event: event).logLine.hasSuffix("\t3\t-\tcafe"))
        let json = try JSONEncoder().encode(EveRecord(file: event))
        let object = try #require(JSONSerialization.jsonObject(with: json) as? [String: Any])
        let fileinfo = try #require(object["fileinfo"] as? [String: Any])
        #expect(fileinfo["md5"] == nil)
        #expect(fileinfo["sha256"] as? String == "cafe")
    }

    @Test("The full body is hashed even past the 4 KiB inspect limit")
    func hashesBeyondInspectLimit() throws {
        // 10 KiB body: the detection buffer caps at 4 KiB, but the hash must
        // cover all 10 KiB.
        let body = String(repeating: "A", count: 10_240)
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 10240\r\n\r\n\(body)"
        let events = run([
            (.data(.clientToServer, Data("GET /big HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        let file = try #require(events[0].files.first)
        #expect(file.totalBytes == 10_240)
        #expect(file.sha256 == sha256Hex(body))
        // The detection buffer stayed bounded.
        #expect(events[0].buffers[.httpResponseBody]?.count == 4096)
    }

    @Test("A chunked response body is dechunked before hashing")
    func chunkedHashed() throws {
        let response =
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            + "4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, Data("GET /p HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        let file = try #require(events[0].files.first)
        #expect(file.sha256 == sha256Hex("Wikipedia"))
        #expect(file.totalBytes == 9)
    }

    @Test("An uploaded request body is carved in the client direction")
    func uploadCarved() throws {
        let body = "%PDF-1.4 uploaded document"
        let request =
            "POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        let response = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n"
        let events = run([
            (.data(.clientToServer, Data(request.utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events.count == 1)
        let upload = try #require(events[0].files.first { $0.fromClient })
        #expect(upload.sha256 == sha256Hex(body))
        #expect(upload.mimeType == "application/pdf")
        #expect(upload.totalBytes == body.utf8.count)
    }

    @Test("A transaction with an upload and a download carries both files")
    func bothDirections() throws {
        let uploadBody = "PK\u{03}\u{04}zip-upload"
        let downloadBody = "%PDF-1.4 receipt"
        let request =
            "POST /convert HTTP/1.1\r\nHost: h\r\nContent-Length: \(uploadBody.utf8.count)\r\n\r\n\(uploadBody)"
        let response =
            "HTTP/1.1 200 OK\r\nContent-Length: \(downloadBody.utf8.count)\r\n\r\n\(downloadBody)"
        let events = run([
            (.data(.clientToServer, Data(request.utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events.count == 1)
        #expect(events[0].files.count == 2)
        let upload = try #require(events[0].files.first { $0.fromClient })
        let download = try #require(events[0].files.first { !$0.fromClient })
        #expect(upload.mimeType == "application/zip")
        #expect(download.mimeType == "application/pdf")
        #expect(upload.fuid != download.fuid)
    }

    @Test("A bodiless response carries no file")
    func noBodyNoFile() {
        let response = "HTTP/1.1 204 No Content\r\n\r\n"
        let events = run([
            (.data(.clientToServer, Data("GET / HTTP/1.1\r\nHost: h\r\n\r\n".utf8)), 0),
            (.data(.serverToClient, Data(response.utf8)), 0.01),
        ])
        #expect(events[0].files.isEmpty)
    }

    @Test("An unanswered request still carries its uploaded file at close")
    func unansweredUploadCarved() throws {
        let body = "orphaned upload"
        let request =
            "POST /u HTTP/1.1\r\nHost: h\r\nContent-Length: \(body.utf8.count)\r\n\r\n\(body)"
        let events = run([
            (.data(.clientToServer, Data(request.utf8)), 0),
            (.closed(.captureEnded), 1),
        ])
        #expect(events.count == 1)
        #expect(events[0].status == .unanswered)
        let upload = try #require(events[0].files.first)
        #expect(upload.fromClient)
        #expect(upload.sha256 == sha256Hex(body))
    }

    @Test("File UIDs are 'F' plus 17 base62 characters")
    func fuidFormat() {
        var rng = SeededRNG(seed: 7)
        let fuid = FileUID.generate(using: &rng)
        #expect(fuid.hasPrefix("F"))
        #expect(fuid.count == 18)
    }
}
