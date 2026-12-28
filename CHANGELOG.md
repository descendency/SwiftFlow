# Changelog

Notable changes to SwiftFlow. Versions follow [Semantic Versioning](https://semver.org);
before 1.0, a minor version can change the API.

## 0.4.0

### Changed
- A QUIC ClientHello that nobody answered is `.unanswered`; it was `.ok`.
- QUIC and DTLS report every connection made on the same ports, not only the
  first.
- `DTLSMessageView` has a `clientHelloRandom`, and its
  `fatalAlertDescription` no longer includes warnings.

### Performance
- TLS handshakes: about 10% less time per packet. The engine no longer parses
  each TLS segment on its own as well as in the reassembled stream.
- Finding the protocol of a connection on an unknown port takes about half the
  time.
- A TLS handshake or DTLS/QUIC message split into many small pieces no longer
  costs time or memory far beyond its size.

### Fixed
- DNS: the second answer to a retransmitted query is part of the same
  transaction, not an `.unmatched` one.
- DNS: queries that share a transaction ID, as in mDNS, are told apart by their
  question.
- DNS over TCP: a message that does not parse no longer loses the ones after it,
  and a zone transfer is one transaction.
- TLS: a warning alert no longer fails a handshake that goes on.
- TLS: decryption continues after a KeyUpdate.
- TLS: a gap after the ServerHello no longer turns the connection's lifetime
  into the handshake latency.
- DTLS: the encrypted alert that ends every session is not a failure.
- HTTP/2: pushed requests are decoded; skipping them corrupted every later
  header.
- HTTP/2: a cancelled stream no longer produces a second transaction, a stream
  over the limit is still reported, unfinished bodies are not reported as files,
  and one header block cannot expand without limit.
- JA4SSH keeps client and server apart when the capture starts midway.

## 0.3.0

### Changed
- `IPAddress` is a struct that stores the address inline instead of an enum
  around a byte array. `IPAddress.v4(_:)`, `.v6(_:)`, `bytes` and
  `init(bytes:)` work as before; code that matched on `case .v4` should use
  `isIPv6`.

### Performance
- 10–30% less time per packet in the whole engine, most on short packets: no
  allocation for addresses, a one-block SHA-1 for Community IDs, and no search
  for DNS, QUIC and DTLS layers in packets that have none.

### Fixed
- HTTP: a gap no longer pairs later responses with the wrong requests. Inside a
  body of known length the connection stays aligned.
- HTTP: a response sent before its request is complete (413, 417) answers that
  request.
- HTTP: a response or request cut off by the end of the connection is reported.
- HTTP: a request whose head uses bare line feeds, or follows an empty line, is
  no longer missed.
- A response stamped before its request reports zero latency, not a negative one.

## 0.2.0

### Added
- `swiftflow-bench stages` times each pipeline stage alone, on eleven kinds of
  synthetic traffic, with `--json` output for comparing builds. `swiftflow-bench
  fingerprint` hashes everything the pipeline reports, to show two builds agree.
- `SwiftFlowVersion.current`.
- `TCPSegmentView.truncatedBytes`, and `uid` on the DNS, QUIC and DTLS samples.

### Changed
- Requires SwiftPacket 0.5.0.

### Performance
- Many connections timing out on one packet no longer takes time quadratic in
  their number.

### Fixed
- Security: a Kerberos or LDAP message with an oversized version number, or a
  negative SMTP `BDAT` size followed by a gap, stopped the process.
- A FIN with an old sequence number no longer hides the rest of its stream.
- When a server answers a repeated SYN with a new sequence number, its data is
  delivered instead of waiting behind a false gap.
- Payload cut off by a snapshot length counts toward flow byte counts and is
  reported as a gap at once. It used to stall the stream.
- Truncated packets and IP fragments are no longer reported as bad checksums.
- DNS, QUIC and DTLS transactions that outlive their flow record keep its UID.
- Traffic after a reset that did not end the connection keeps its originator.
- `conn_state` no longer reads as unanswered when the capture missed the
  SYN-ACK, or as still open when it missed the SYN.
- TCP and UDP inside an IPv4 authentication header are tracked as TCP and UDP.
- A filter that has no meaning for a later packet's link type skips the packet
  instead of ending the run.
- One packet stamped far in the future no longer sets the end of the capture.
