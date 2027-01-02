import Foundation
import SwiftPacketCore

// The same types as in SwiftPacket, so that who reads the events need not import it.
public typealias PortableExecutable = SwiftPacketCore.PortableExecutable
public typealias OCSPCertificateID = SwiftPacketCore.OCSPCertificateID
public typealias OCSPRequest = SwiftPacketCore.OCSPRequest
public typealias OCSPResponse = SwiftPacketCore.OCSPResponse

/// What a file says about itself, for the kinds that SwiftFlow reads. ``FileObject/contents`` has it.
public indirect enum FileContents: Codable, Sendable, Equatable {
    /// A program, library or driver for Windows. A file with a missing part gives what comes before it.
    case program(PortableExecutable)
    case ocspRequest(OCSPRequest)
    case ocspResponse(OCSPResponse)
}

/// Reads ``FileContents`` while a file streams past. It keeps the headers of a program and a whole OCSP
/// message, and nothing of other files.
struct FileInspector: Sendable {
    /// The most that it keeps. Programs have their headers in the first kilobytes, and messages of OCSP are small.
    static let limit = 32_768

    private var start = Data()
    /// How much of the file is wanted, as far as `start` tells. 0 for no more.
    private var wanted = 2
    private var kind = Kind.undecided
    private enum Kind { case undecided, program, message }

    mutating func update(_ bytes: UnsafeRawBufferPointer) {
        var rest = bytes[...]
        while start.count < wanted, !rest.isEmpty {
            let part = rest.prefix(wanted - start.count)
            start.append(contentsOf: part)
            rest = rest.dropFirst(part.count)
            if start.count == wanted { decide() }
        }
    }

    /// The next bytes of the file are missing.
    mutating func lose() {
        wanted = 0
        if kind != .program { start = Data() }
    }

    private mutating func decide() {
        switch kind {
        case .undecided: if start[0] == 0x30 { decideMessage() } else { decideProgram() }
        case .program: decideProgram()
        case .message: wanted = 0
        }
    }

    private mutating func decideProgram() {
        guard let length = PortableExecutable.headerLength(of: start) else { return lose() }
        kind = .program
        wanted = length > start.count ? min(length, Self.limit) : 0
    }

    /// A SEQUENCE that starts with the status of an answer, or with the SEQUENCE of a request.
    private mutating func decideMessage() {
        let sizeBytes = start[1] < 0x80 ? 0 : Int(start[1] & 0x7F)
        guard sizeBytes <= 2, start[1] != 0x80 else { return lose() }
        guard start.count > 2 + sizeBytes else { return wanted = 3 + sizeBytes }
        let size = sizeBytes == 0 ? Int(start[1]) : start[2..<(2 + sizeBytes)].reduce(0) { $0 << 8 | Int($1) }
        let length = 2 + sizeBytes + size
        guard [0x0A, 0x30].contains(start[2 + sizeBytes]), length > start.count, length <= Self.limit else { return lose() }
        (kind, wanted) = (.message, length)
    }

    /// What the file says. `totalBytes` is the size of all that came.
    func contents(totalBytes: Int, isWhole: Bool) -> FileContents? {
        switch kind {
        case .undecided: return nil
        case .program: return PortableExecutable(start).map(FileContents.program)
        case .message:
            guard isWhole, wanted == 0, totalBytes == start.count else { return nil }
            return OCSPResponse(der: start).map(FileContents.ocspResponse)
                ?? OCSPRequest(der: start).map(FileContents.ocspRequest)
        }
    }
}

extension FileContents {
    /// The MIME type, if the contents tell it better than the first bytes do.
    var mimeType: String? {
        switch self {
        case .program: nil
        case .ocspRequest: "application/ocsp-request"
        case .ocspResponse: "application/ocsp-response"
        }
    }
}

/// A question whether certificates were revoked and its answer (OCSP, RFC 6960), or an answer that a server
/// stapled to its TLS handshake.
public struct OCSPExchange: Codable, Sendable, Equatable {
    /// The HTTP method, or `stapled`. `nil` if the request was not seen.
    public var method: String?
    public var request: OCSPRequest?
    /// The file with the answer. Those of HTTP are in ``Transaction/files`` too. `nil` if there was none, or
    /// something else, such as an error page.
    public var answer: FileObject?

    public init(method: String?, request: OCSPRequest? = nil, answer: FileObject? = nil) {
        (self.method, self.request, self.answer) = (method, request, answer)
    }

    public var response: OCSPResponse? {
        if case .ocspResponse(let response)? = answer?.contents { response } else { nil }
    }

    /// One certificate and what the answer says about it.
    public struct Result: Sendable, Equatable {
        /// `nil` if neither side named a certificate, as in a failure of which the request was not seen.
        public var certificate: OCSPCertificateID?
        public var answer: OCSPResponse.Answer?
    }

    /// The certificates of the answer, and then those that were asked for and got none. At least one result.
    public var results: [Result] {
        let answers = response?.answers ?? []
        let answered = Set(answers.map(\.certificate))
        let others = (request?.certificates ?? []).filter { !answered.contains($0) }
        let all = answers.map { Result(certificate: $0.certificate, answer: $0) } + others.map { Result(certificate: $0) }
        return all.isEmpty ? [Result()] : all
    }
}

extension Transaction {
    /// Finds OCSP in the files of an exchange of HTTP, and in the path of a `GET`.
    mutating func noteOCSP(method: String?, path: String?) {
        var request: OCSPRequest?
        if case .ocspRequest(let sent)? = requestFile?.contents { request = sent }
        if request == nil, method == "GET", let path { request = OCSPRequest(path: path) }
        var exchange = OCSPExchange(method: method, request: request, answer: responseFile)
        if exchange.response == nil { exchange.answer = nil }
        if exchange.request != nil || exchange.answer != nil { ocsp = [exchange] }
    }

    /// Adds the answers that a server stapled to its handshake, and that came at `time`.
    mutating func noteStapled(_ answers: [Data], _ options: FileOptions, at time: Duration) {
        for der in answers {
            // Like certificates, these are not among the files.
            var hasher = FileHasher(fileOptions: FileOptions(computesMD5: options.computesMD5))
            hasher.update(der)
            guard var file = hasher.finalize(source: "SSL", fromClient: false) else { continue }
            (file.start, file.duration) = (time, .zero)
            let exchange = OCSPExchange(method: "stapled", answer: file)
            if exchange.response != nil { ocsp.append(exchange) }
        }
    }
}

/// The OCSP answers that a server sends with its certificates. TLS 1.3 has one for each certificate.
struct StapledAnswers: Sendable {
    private(set) var all: [Data] = []

    mutating func add(_ status: TLSCertificateStatus) {
        if all.count < 16, status.der.count <= FileInspector.limit { all.append(status.der) }
    }

    /// The answers in the message of a certificate chain.
    mutating func add(_ entries: [TLSCertificateEntry]) {
        for case .status(let status) in entries.lazy.flatMap(\.extensions).map(\.content) { add(status) }
    }
}
