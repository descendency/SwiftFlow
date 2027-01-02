import Foundation
import Testing

@testable import SwiftFlowCore
import SwiftPacketCore

/// What files say about themselves. The OCSP messages are from the `cryptography` package of Python, and the
/// program from Microsoft's "PE Format".
@Suite("File contents")
struct FileContentsTests {
    private static let request = Data(
        base64Encoded: "MG8wbTBGMEQwQjAJBgUrDgMCGgUABBS/cFLIucD3YMiRI+CZgV6ywDlCJgQU5VDYSBZFF5nc2aISOtL60wkHX4cCCQCPABEiM0RV"
            + "ZqIjMCEwHwYJKwYBBQUHMAECBBIEEDAxMjM0NTY3ODlhYmNkZWY=")!
    private static let revoked = Data(
        base64Encoded: "MIIBBAoBAKCB/jCB+wYJKwYBBQUHMAEBBIHtMIHqMIGSohYEFOVQ2EgWRReZ3NmiEjrS+tMJB1+HGA8yMDI3MDEwMjA3NTQxN1ow"
            + "ZzBlMDowCQYFKw4DAhoFAAQUv3BSyLnA92DIkSPgmYFessA5QiYEFOVQ2EgWRReZ3NmiEjrS+tMJB1+HAgEFoRYYDzIwMjQwMTAx"
            + "MTIwMDAwWqADCgEBGA8yMDI0MDEwMjEyMDAwMFowCgYIKoZIzj0EAwIDRwAwRAIgVE8dCo2pl3WxpdNlTT0JrdJ8ahZipMVfW9MR"
            + "dETNT/sCIC62Z6Ad+TwmFxkJhOcX+0T4BjjUm0ZkYvukbsFLpVn4")!

    /// A 64-bit program without tables, whose header ends at 168 + 24 + 112 + 40.
    private static let program: Data = {
        func le(_ value: Int, _ count: Int) -> Data { Data((0..<count).map { UInt8(truncatingIfNeeded: value >> (8 * $0)) }) }
        var file = Data("MZ".utf8) + Data(count: 58) + le(168, 4) + Data(count: 104) + Data("PE\0\0".utf8)
        file += le(0x8664, 2) + le(1, 2) + le(1_700_000_000, 4) + Data(count: 8) + le(112, 2) + le(0x0022, 2)
        file += le(0x20B, 2) + Data(count: 38) + le(6, 2) + le(1, 2) + Data(count: 24) + le(2, 2) + le(0x0140, 2) + Data(count: 40)
        return file + Data(".text\0\0\0".utf8) + Data(count: 32)
    }()

    private static func hash(_ content: Data, step: Int = .max, lost: Int? = nil) -> FileObject? {
        var hasher = FileHasher(fileOptions: true)
        for start in stride(from: 0, to: content.count, by: min(step, content.count)) {
            if start == lost { hasher.lose(10) }
            hasher.update(content.dropFirst(start).prefix(step))
        }
        return hasher.finalize(source: "HTTP", fromClient: false)
    }

    private static func run(_ analyzer: some ProtocolAnalyzer, _ steps: [(StreamDirection, Data)]) -> [Transaction] {
        var analyzer = analyzer
        var out: [Transaction] = []
        for (direction, data) in steps { out += analyzer.handle(.data(direction, data), at: .seconds(1)) }
        return out + analyzer.handle(.closed(.finished), at: .seconds(2))
    }

    private static func connection(_ port: UInt16) -> TCPConnectionID {
        TCPConnectionID(
            client: FlowEndpoint(address: IPAddress("10.0.0.2")!, port: 51000),
            server: FlowEndpoint(address: IPAddress("93.184.216.34")!, port: port))
    }

    private static func web(_ head: String, _ body: Data = Data(), _ type: String = "") -> Data {
        Data("\(head)\r\n\(type.isEmpty ? "" : "Content-Type: \(type)\r\n")Content-Length: \(body.count)\r\n\r\n".utf8) + body
    }

    @Test("A file tells the same however it is split", arguments: [1, 2, 3, 64, 100, 168, 191, 192, 344, 10_000])
    func splits(step: Int) throws {
        let file = try #require(Self.hash(Self.program + Data(count: 100_000), step: step))
        #expect(file.contents == PortableExecutable(Self.program).map(FileContents.program))
        #expect(file.mimeType == "application/x-dosexec")
        let request = Self.hash(Self.request, step: step)
        #expect(request?.contents == OCSPRequest(der: Self.request).map(FileContents.ocspRequest))
        #expect(request?.mimeType == "application/ocsp-request")
        let answer = Self.hash(Self.revoked, step: step)
        #expect(answer?.contents == OCSPResponse(der: Self.revoked).map(FileContents.ocspResponse))
        #expect(answer?.mimeType == "application/ocsp-response")
        #expect(try JSONDecoder().decode(FileObject.self, from: JSONEncoder().encode(#require(answer))) == answer)
    }

    @Test("Files with more, less or other bytes")
    func others() {
        for content in [
            Self.revoked + Data([0]), Self.revoked.dropLast(), Data([0x30]), Data([0x30, 0x80, 0x0A]), Data([0x30, 0x83, 1, 0, 0, 0x0A]),
            Data("0 apples".utf8), Data("MZ".utf8), Data("MZ".utf8) + Data(count: 500), Data("M".utf8),
        ] {
            #expect(Self.hash(content)?.contents == nil && Self.hash(content, step: 1)?.contents == nil)
        }
        // More is announced than is kept.
        #expect(Self.hash(Data([0x30, 0x82, 0xFF, 0xF0, 0x0A, 1, 0]) + Data(count: 70_000))?.contents == nil)
    }

    @Test("What follows a missing part is not read")
    func lost() throws {
        #expect(Self.hash(Self.revoked, step: 50, lost: 50)?.contents == nil)
        guard case .program(let program)? = Self.hash(Self.program, step: 200, lost: 200)?.contents else {
            return #expect(Bool(false))
        }
        #expect(program.machineName == "AMD64" && program.optionalHeader == nil && program.sections.isEmpty)
        // The type of a file is not that of its middle.
        let middle = Self.hash(Data("%PDF-1.4 ".utf8), lost: 0)
        #expect(middle?.mimeType == nil && middle?.contents == nil)
    }

    @Test("Headers of a program far into the file, and never more than the limit")
    func bounded() {
        var far = Data("MZ".utf8) + Data(count: 58) + Data([0, 0, 1, 0]) + Data(count: 65_536 - 64)
        far += Self.program.dropFirst(168)
        #expect(PortableExecutable(far) != nil)
        #expect(Self.hash(far)?.contents == nil)
    }

    @Test("A program in a mail")
    func mail() throws {
        let text = (Self.program + Data(count: 50_000))
            .base64EncodedString(options: [.lineLength76Characters, .endLineWithCarriageReturn, .endLineWithLineFeed])
        var reader = MailReader(fileOptions: true)
        let message = Data(
            ("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\ntext\r\n--x\r\n"
                + "Content-Disposition: attachment; filename=a.exe\r\nContent-Transfer-Encoding: base64\r\n\r\n\(text)\r\n--x--\r\n").utf8)
        for start in stride(from: 0, to: message.count, by: 1000) { reader.append(message.dropFirst(start).prefix(1000)) }
        reader.finish()
        let file = reader.parts.first { $0.name == "a.exe" }?.content?.finalize(source: "SMTP", fromClient: true)
        #expect(file?.contents == PortableExecutable(Self.program).map(FileContents.program))
    }

    @Test("A question with POST, and its answer")
    func post() throws {
        let found = Self.run(
            HTTPConnectionAnalyzer(connection: Self.connection(80)),
            [
                (.clientToServer, Self.web("POST /ocsp HTTP/1.1\r\nHost: a", Self.request, "application/ocsp-request")),
                (.serverToClient, Self.web("HTTP/1.1 200 OK", Self.revoked, "application/ocsp-response")),
            ])
        let exchange = try #require(found.first?.ocsp.first)
        #expect(found.count == 1 && found[0].ocsp.count == 1 && exchange.method == "POST")
        #expect(exchange.request?.certificates.first?.serialNumberHex == "8f00112233445566")
        #expect(exchange.answer?.fuid == found[0].responseFile?.fuid)
        // The answer is about another certificate, so the first has none.
        #expect(exchange.results.map(\.certificate?.serialNumberHex) == ["05", "8f00112233445566"])
        #expect(exchange.results.map { $0.answer != nil } == [true, false])
    }

    @Test("A question with GET, and a server that has none of it")
    func get() throws {
        let path = "/" + Self.request.base64EncodedString().replacingOccurrences(of: "/", with: "%2F")
        let analyzer = HTTPConnectionAnalyzer(connection: Self.connection(80))
        let question = Self.web("GET \(path) HTTP/1.1\r\nHost: a")
        let found = Self.run(
            analyzer,
            [
                (.clientToServer, question), (.serverToClient, Self.web("HTTP/1.1 200 OK", Data([0x30, 3, 0x0A, 1, 6]))),
                (.clientToServer, question), (.serverToClient, Self.web("HTTP/1.1 404 Not Found", Data("<html>".utf8))),
                (.clientToServer, question),
            ])
        #expect(found.map(\.ocsp.count) == [1, 1, 1])
        #expect(found.map { $0.ocsp.first?.response?.statusName } == ["unauthorized", nil, nil])
        #expect(found.allSatisfy { $0.ocsp.first?.method == "GET" && $0.ocsp.first?.results.count == 1 })
        #expect(found[1].ocsp.first?.answer == nil && found[1].files.count == 1)
        // An answer alone.
        let alone = Self.run(analyzer, [(.serverToClient, Self.web("HTTP/1.1 200 OK", Self.revoked))])
        #expect(alone.first?.ocsp.first?.method == nil && alone.first?.ocsp.first?.results.count == 1)
    }

    @Test("An answer stapled to a handshake of TLS 1.2")
    func stapled() throws {
        let size = Self.revoked.count
        let message = Data([22, 0, UInt8((size + 4) >> 8), UInt8((size + 4) & 255), 1, 0, UInt8(size >> 8), UInt8(size & 255)]) + Self.revoked
        let record = Data([22, 3, 3, UInt8(message.count >> 8), UInt8(message.count & 255)]) + message
        let keys = Data(TLSFixture.changeCipherSpecRecord())
        let hello = Data(TLSFixture.serverHello(cipher: 0xC02F, negotiatedVersion: 0x0303) + TLSFixture.certificateRecord())
        func handshake(_ status: Data) -> [Transaction] {
            Self.run(
                TLSConnectionAnalyzer(connection: Self.connection(443)),
                [
                    (.clientToServer, Data(TLSFixture.clientHello(serverName: "a.example"))), (.serverToClient, hello + status),
                    (.clientToServer, keys), (.serverToClient, keys),
                ])
        }
        let found = handshake(record)
        let exchange = try #require(found.first?.ocsp.first)
        #expect(found.count == 1 && found[0].files.isEmpty && exchange.method == "stapled")
        #expect(exchange.answer?.source == "SSL" && exchange.answer?.start == .seconds(1) && exchange.answer?.totalBytes == size)
        #expect(exchange.results.first?.certificate?.serialNumberHex == "05")
        #expect(handshake(Data()).first?.ocsp.isEmpty == true)
    }
}
