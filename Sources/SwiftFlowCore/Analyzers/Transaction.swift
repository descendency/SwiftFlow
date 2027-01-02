import Foundation

/// Named app-layer buffers an analyzer can expose for detection engines. A
/// neutral core type (no dependency on any rule model); consumers map these
/// to their own buffer identities.
public enum TransactionField: String, Sendable, Hashable, Codable {
    case httpUri, httpMethod, httpHost, httpUserAgent, httpHeader
    case httpRequestBody, httpResponseBody, httpStatus, httpCookie
    /// FoxIO JA4H HTTP client fingerprint.
    case httpJa4h
    /// The version in the answer, such as `HTTP/1.0`.
    case httpVersion
    /// Comma-separated RFC 9112 HTTP framing anomalies (e.g. CL.TE smuggling
    /// indicators, conflicting Content-Length, bare LF, obsolete line folding).
    case httpAnomalies
    case dnsQuery
    case tlsSni
    /// JA3 (client) / JA3S (server) fingerprints, as lowercase hex text.
    case tlsJa3, tlsJa3s
    /// JA4 (client) / JA4S (server) fingerprints (FoxIO spec).
    case tlsJa4, tlsJa4s
    /// Handshake facts carried for logging and policy (not rule buffers):
    /// negotiated version and cipher names, and the ALPN protocol the server
    /// selected.
    case tlsVersion, tlsCipher, tlsAlpn
    /// The messages of a TLS handshake in order, a letter for each in Zeek's
    /// way: `C` for a ClientHello, `I` for a change of keys. Those of the
    /// server are lowercase.
    case tlsHistory
    /// Leaf-certificate facts (TLS 1.3 and QUIC need a key log). The fingerprint is the
    /// SHA-1, colon-separated as Suricata renders it; `tlsCertJa4x` is FoxIO JA4X.
    case tlsCertSubject, tlsCertIssuer, tlsCertSerial, tlsCertFingerprint, tlsCertJa4x
    /// SSH banner versions, HASSH fingerprints, cleartext server host key, and JA4SSH.
    case sshClientVersion, sshServerVersion, sshHassh, sshHasshServer
    case sshHostKeyAlgorithm, sshHostKeyFingerprint, sshJa4ssh
    /// QUIC CYU client fingerprint (derived from version + transport parameters).
    case quicCyu
    /// Connection IDs as hex: the one that the client first sent to, its own, and that of the server.
    case quicInitialID, quicClientID, quicServerID
    /// Mail & FTP metadata (`STARTTLS`, credentials/identities, passive data endpoints).
    case mailFrom, mailTo, mailHelo
    case ftpUser, ftpCommand, ftpFilename, ftpDataEndpoint, ftpControlUID
    /// Enterprise protocol metadata (SMB2, NTLM, Kerberos, LDAP).
    case smbDialect, smbShare, smbFilename, smbCommand, smbStatus
    case ntlmDomain, ntlmUser, ntlmWorkstation, ntlmTargetName
    case krbRealm, krbClient, krbService, krbErrorCode, krbCipher
    case ldapBindDN, ldapBaseDN, ldapOperation, ldapResultCode
    /// Database & cache protocol metadata (PostgreSQL, MySQL, Redis RESP).
    case dbUser, dbName, dbServerVersion, dbQuery, dbError
    /// Calls and registrations. Passwords in addresses are left out. `sipUser`
    /// is the name in the credentials of a request.
    case sipCallID, sipFrom, sipTo, sipUserAgent, sipServer, sipUser
    /// Address leases, clocks and log messages.
    case dhcpClientHardware, dhcpHostName, dhcpVendorClass, dhcpAddress, dhcpServer, dhcpLeaseSeconds
    case ntpStratum, ntpReference
    case syslogFacility, syslogSeverity, syslogHost, syslogProgram, syslogMessage
    /// Routers and devices.
    case bgpAS, bgpPeerAS, bgpReason
    case modbusFunction, modbusUnit
    /// The function, and the addresses of both stations.
    case dnp3Function, dnp3Master, dnp3Outstation
    case coapHost, coapContentFormat
    /// Remote desktops. The cookie is often the start of the user's name.
    case rdpCookie, rdpSecurity, rdpClientName, rdpClientBuild, rdpEncryption, rdpUser
    case tacacsUser, tacacsPort, tacacsRemoteAddress, tacacsCommand, tacacsMessage
    /// The DNS or NetBIOS name of the server of an NTLM login.
    case ntlmServer
    /// Access to networks. `radiusStation` is the MAC address or the number of the client, and
    /// `radiusNAS` the device that asks for it.
    case radiusUser, radiusStation, radiusAddress, radiusTunnel, radiusConnectInfo, radiusMessage, radiusNAS, radiusSession
    /// The management of devices. A community is `<hidden>` unless it is `public` or `private`.
    case snmpVersion, snmpCommunity, snmpUser, snmpOperation, snmpObject, snmpDescription
    /// Messages and desktops. The payload is the start of a message, or of a will.
    case mqttClientID, mqttUser, mqttVersion, mqttTopic, mqttPayload
    case rfbClientVersion, rfbServerVersion, rfbSecurity, rfbDesktop
    case ircCommand, ircNick, ircUser, ircTarget, ircFilename, ircDataEndpoint, ircControlUID
    case xmppFrom, xmppTo
    /// Telnet, rlogin and rsh: the user on the server, the user on the client, the terminal, and the command of rsh.
    case loginUser, loginClientUser, loginTerminal, loginCommand
    /// ONC RPC: the version of the program, the number of the user and the name of the host in the credential,
    /// the file or directory, and the program that the port mapper is asked for.
    case rpcVersion, rpcUser, rpcHost, rpcPath, rpcProgram
    /// The names of both sides of a NetBIOS session or datagram.
    case netbiosSource, netbiosDestination
    /// The user of a connection and the system, and the user and the hosts that Finger is asked for.
    case identUser, identSystem, fingerUser, fingerHost
    /// The hash of a torrent, and the ID and the program of the peer that asks.
    case bitTorrentHash, bitTorrentPeer, bitTorrentClient
    case gnutellaAgent, gnutellaQuery
    /// The number of a function of NetWare, and the user that logs in.
    case ncpFunction, ncpUser
    /// `SMB1` or `SMB2`. The latter is version 3 as well, as the dialect tells.
    case smbVersion
    /// DCE-RPC: the interface and the operation by name, and the pipe or the port that the server gives.
    case dcerpcInterface, dcerpcOperation, dcerpcPipe
    /// What the client of a proxy asks for, and the address that the proxy uses for it.
    case socksVersion, socksCommand, socksMethod, socksUser, socksHost, socksPort, socksBoundHost, socksBoundPort

    // An enum with a raw value hashes and compares by it unless told otherwise.
    // Here that would mean a string for each of a transaction's buffers.
    public static func == (lhs: Self, rhs: Self) -> Bool { lhs.ordinal == rhs.ordinal }
    public func hash(into hasher: inout Hasher) { hasher.combine(ordinal) }
    private var ordinal: UInt8 { unsafeBitCast(self, to: UInt8.self) }
}

/// The header and question of a DNS exchange as numbers, from the query and
/// its response.
public struct DNSHeader: Codable, Sendable, Equatable {
    public var id: UInt16
    public var opcode: UInt8
    /// Those of the first question. `nil` without one.
    public var queryType: UInt16?, queryClass: UInt16?
    /// `nil` without a response.
    public var responseCode: UInt16?
    public var isAuthoritative = false, isTruncated = false
    public var isRecursionDesired = false, isRecursionAvailable = false
    /// The three bits after those, the last two of which are AD and CD.
    public var reserved: UInt8 = 0
    /// The records in all sections of the response.
    public var recordCount = 0

    public init(
        id: UInt16, opcode: UInt8 = 0, queryType: UInt16? = nil, queryClass: UInt16? = nil,
        responseCode: UInt16? = nil, isAuthoritative: Bool = false, isTruncated: Bool = false,
        isRecursionDesired: Bool = false, isRecursionAvailable: Bool = false, reserved: UInt8 = 0, recordCount: Int = 0
    ) {
        (self.id, self.opcode, self.queryType, self.queryClass) = (id, opcode, queryType, queryClass)
        (self.responseCode, self.isAuthoritative, self.isTruncated) = (responseCode, isAuthoritative, isTruncated)
        (self.isRecursionDesired, self.isRecursionAvailable) = (isRecursionDesired, isRecursionAvailable)
        (self.reserved, self.recordCount) = (reserved, recordCount)
    }
}

/// One structured DNS answer record, carried on a `dns` transaction.
public struct DNSAnswer: Codable, Sendable, Equatable {
    public let name: String
    public let typeName: String
    public let rdata: String
    public let ttl: UInt32
    /// The content as sent, for types that `rdata` has only the size of.
    public var bytes: [UInt8] = []

    public init(name: String, typeName: String, rdata: String, ttl: UInt32) {
        self.name = name
        self.typeName = typeName
        self.rdata = rdata
        self.ttl = ttl
    }
}

/// The plain-value view of a parsed X.509 certificate — what a TLS
/// transaction carries so consumers (x509 logs, policy) never touch the
/// capture stack's certificate type.
public struct CertificateInfo: Codable, Sendable, Equatable {
    /// Distinguished names rendered Zeek-style ("CN=example.com, O=…").
    public let subject: String
    public let issuer: String
    /// The serial number as lowercase hex.
    public let serial: String
    /// X.509 version (3 for v3).
    public let version: Int
    /// Validity window, as Unix timestamps.
    public let notBeforeSeconds: Double
    public let notAfterSeconds: Double
    public let keyAlgorithm: String
    public let signatureAlgorithm: String
    public let keyBits: Int?
    /// DNS entries from the subject-alternative-name extension.
    public let sanDNS: [String]
    /// SHA-1 / SHA-256 digests of the DER encoding, lowercase hex.
    public let sha1: String
    public let sha256: String
    /// FoxIO JA4X X.509 certificate fingerprint, when computed.
    public let ja4x: String?
    public let isCA: Bool?
    /// Issuer == subject — self-signed or a root.
    public let isSelfIssued: Bool
    /// What else the certificate says, if it was read from one.
    public var extras: Extras?

    /// Facts that only some logs have.
    public struct Extras: Codable, Sendable, Equatable {
        /// The names as RFC 2253 writes them: last part first, without spaces.
        public var subject = "", issuer = ""
        /// `rsa`, `dsa`, `ecdsa` or another name of a kind of key.
        public var keyType: String?
        /// The public exponent of an RSA key, and the curve of an elliptic key.
        public var exponent: String?, curve: String?
        public var uris: [String] = [], emails: [String] = [], addresses: [String] = []
        public var pathLength: Int?
        /// The MD5 of the whole certificate, and its size in bytes.
        public var md5 = "", byteCount = 0

        public init() {}
    }

    public init(
        subject: String,
        issuer: String,
        serial: String,
        version: Int,
        notBeforeSeconds: Double,
        notAfterSeconds: Double,
        keyAlgorithm: String,
        signatureAlgorithm: String,
        keyBits: Int?,
        sanDNS: [String],
        sha1: String,
        sha256: String,
        isCA: Bool?,
        isSelfIssued: Bool,
        ja4x: String? = nil
    ) {
        self.subject = subject
        self.issuer = issuer
        self.serial = serial
        self.version = version
        self.notBeforeSeconds = notBeforeSeconds
        self.notAfterSeconds = notAfterSeconds
        self.keyAlgorithm = keyAlgorithm
        self.signatureAlgorithm = signatureAlgorithm
        self.keyBits = keyBits
        self.sanDNS = sanDNS
        self.sha1 = sha1
        self.sha256 = sha256
        self.ja4x = ja4x
        self.isCA = isCA
        self.isSelfIssued = isSelfIssued
    }

    /// The SHA-1 fingerprint colon-separated, as Suricata renders it.
    public var colonSeparatedSHA1: String {
        stride(from: 0, to: sha1.count, by: 2).map { offset in
            let start = sha1.index(sha1.startIndex, offsetBy: offset)
            let end = sha1.index(start, offsetBy: 2, limitedBy: sha1.endIndex) ?? sha1.endIndex
            return String(sha1[start..<end])
        }.joined(separator: ":")
    }
}

/// One request/response transaction observed on the wire — the core output
/// of SwiftFlow's app-layer analyzers, on the shared schema every protocol
/// reuses with its own `type`, `query`, and `response` conventions.
///
/// Carries no capture-stack types, so a detection engine or log renderer
/// consuming transactions never imports SwiftPacket (design principle:
/// neutral value types at the boundary).
public struct Transaction: Codable, Sendable {
    public enum Status: String, Codable, Sendable {
        /// Request and response were matched; the response was healthy.
        case ok
        /// Request and response were matched; the response indicates a
        /// protocol-level error (e.g. DNS NXDOMAIN, HTTP 4xx/5xx).
        case error
        /// A request that never received a response within the timeout.
        case unanswered
        /// A response with no matching request (missed the start of the
        /// conversation, or spoofed traffic).
        case unmatched
    }

    /// The analyzer that produced the event ("http", "dns", "tls", "ssh").
    public let type: String
    public let transport: TransportProtocol
    /// The requester.
    public let client: FlowEndpoint
    public let server: FlowEndpoint
    /// Offset from the start of the capture when the transaction began
    /// (request seen; for `.unmatched`, when the response was seen).
    public let start: Duration
    /// Request → response latency; nil when there was no pairing.
    public let latency: Duration?
    public let status: Status
    /// Analyzer-specific request rendering ("GET /", "A example.com").
    public let query: String?
    /// Analyzer-specific response rendering ("200 OK", "NOERROR, 1 answer(s)").
    public let response: String?
    /// Bytes client → server (includes retransmitted requests).
    public let bytesOut: Int
    /// Bytes server → client.
    public let bytesIn: Int

    /// The flow UID this transaction belongs to, linking it to the flow
    /// record. Nil until a consumer stamps it from a `FlowTable`.
    public var uid: String?

    /// The Community ID v1 hash of this transaction's 5-tuple, matching the
    /// owning flow's — stamped by `FlowEngine` alongside ``uid`` so
    /// renderers and detection layers never recompute it. Nil until
    /// stamped.
    public var communityID: String?

    /// App-layer buffers for detection (e.g. `.httpUri`). Excluded from
    /// Codable, so it never appears in monitoring output; populated only by
    /// analyzers that expose buffers, empty otherwise.
    public var buffers: [TransactionField: [UInt8]] = [:]

    /// More facts, by name. Excluded from Codable like `buffers`.
    public var details = ProtocolDetails()

    /// The values of single fields, for each message of SIP, DHCP, NTP and
    /// Modbus and DNP3, and together for other protocols. Excluded from Codable too.
    public var facts: [ProtocolFacts] = []

    /// Nothing answers this message, and it only ends or confirms something, as
    /// the ACK of SIP and the UNBIND of LDAP do. ``FlowEngine`` leaves it out
    /// unless ``FlowEngine/Configuration/minorTransactions`` is set.
    public var isMinor = false

    /// The server's certificate chain, leaf first. TLS 1.3 and QUIC
    /// encrypt it, so they need a key log. Excluded from Codable like `buffers`.
    public var certificates: [CertificateInfo] = []

    /// Structured DNS answers, for `dns` events with a response. Excluded
    /// from Codable like the fields above.
    public var dnsAnswers: [DNSAnswer] = []

    /// The numbers of a `dns` event. Excluded from Codable too.
    public var dnsHeader: DNSHeader?

    /// Files carried by this transaction (HTTP request/response bodies),
    /// hashed and type-sniffed by the file carver. Excluded from Codable.
    public var files: [FileObject] = []

    /// Questions and answers about revoked certificates, in HTTP or stapled to a handshake. Excluded from
    /// Codable.
    public var ocsp: [OCSPExchange] = []

    private enum CodingKeys: String, CodingKey {
        case type, transport, client, server, start
        case latency, status, query, response, bytesOut, bytesIn, uid
        case communityID = "community_id"
    }

    public init(
        type: String,
        transport: TransportProtocol,
        client: FlowEndpoint,
        server: FlowEndpoint,
        start: Duration,
        latency: Duration?,
        status: Status,
        query: String?,
        response: String?,
        bytesOut: Int,
        bytesIn: Int,
        uid: String? = nil,
        buffers: [TransactionField: [UInt8]] = [:],
        details: ProtocolDetails = ProtocolDetails(),
        files: [FileObject] = [],
        facts: [ProtocolFacts] = []
    ) {
        self.facts = facts
        self.files = files
        self.type = type
        self.transport = transport
        self.client = client
        self.server = server
        self.start = start
        self.latency = latency
        self.status = status
        self.query = query
        self.response = response
        self.bytesOut = bytesOut
        self.bytesIn = bytesIn
        self.uid = uid
        self.buffers = buffers
        self.details = details
    }

    /// A buffer decoded as UTF-8 text (for logging), or nil if the analyzer
    /// never populated it.
    public func bufferText(_ field: TransactionField) -> String? {
        buffers[field].map { String(decoding: $0, as: UTF8.self) }
    }

    /// The file the client sent (an upload / request body), if one was
    /// carved.
    public var requestFile: FileObject? {
        files.first { $0.fromClient }
    }

    /// The file the server sent (a download / response body), if one was
    /// carved.
    public var responseFile: FileObject? {
        files.first { !$0.fromClient }
    }
}
