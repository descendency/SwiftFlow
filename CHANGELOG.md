# Changelog

Notable changes to SwiftFlow. Versions follow [Semantic Versioning](https://semver.org);
before 1.0, a minor version can change the API.

## Unreleased

- Report an incremental zone transfer in several messages as one transaction. Its
  later messages were reported as unmatched.
- Use the IANA names of all common DNS types and response codes in summaries and
  answers, such as `IXFR` instead of `TYPE251` and `YXDOMAIN` instead of `RCODE-6`.
- Add `originatorDatagramBytes` and `responderDatagramBytes` to `Flow`, which count
  IP packets without link-layer headers. The `IPBytes` fields still count frames.

## 0.12.0

- Preserve previously buffered TCP bytes when a gap filler overlaps them under firstWins.
- Remove the deprecated SwiftFlowZeek and SwiftFlowEVE products and their
  output timings. Use SwiftBeatZeek and SwiftBeatEVE for reporting.
- Require SwiftPacket 0.7 for shared worker routing, including IPv6 prefixes,
  incremental HTTP head parsing, and shared validation of chunk size lines.

## 0.11.0

- Deprecate SwiftFlowZeek and SwiftFlowEVE ahead of removal in 0.12.
  See the README for compatible SwiftBeat products and versions.

- The fingerprint and compare commands now check neutral observations,
  including buffers, certificates, answers and files. Recreate old fingerprint
  baselines. Renderer stage timings and both public renderer products remain
  available during the SwiftBeat migration.

## 0.10.0

### Added
- Opt-in `FlowEngine.runParallel` for packet sequences and SwiftPacket sources,
  with ordered packet delivery and worker-local state. See the
  [performance report](Docs/ParallelFlowEngine.md).

### Changed
- Raised the minimum SwiftPacket version to 0.6.0. See the [performance comparison](Docs/SwiftPacket-0.6.0.md) against 0.5.6.

## 0.9.0

### Changed
- Requires SwiftPacket 0.5.6. Two fingerprints follow their specifications more
  closely, so stored values can differ: JA4 and JA4S of DTLS write the version as
  `d1`, `d2` or `d3` (`dd2d…`, not `d12d…`), and JA4T and JA4TS list the End of
  Option List.

### Performance
- 7% less time per packet on average: 20% less for SSH and for many connections
  expiring at once, 11% for TLS, 6% for HTTP. SYN floods and Redis take about 2%
  more. `DecodedSession` no longer keeps the decoded packet behind a pointer of
  its own, as SwiftPacket now does so itself.

### Fixed
- One TLS or DTLS certificate with an absurd version number stopped the process.

## 0.8.1

### Fixed
- `AnalyzerRegistry.observe(_:at:)` copied its table of connections for every
  event since 0.7.0. This affected only code that feeds a registry itself, and
  not the engine.

## 0.8.0

### Performance
- The decoded packet is kept behind a reference. It is over a kilobyte, and the
  engine copied it about a dozen times for each packet to read single fields.
  Copies of a `DecodedSession` are still independent of each other.
- New entries are moved into the connection tables and not copied.
- Together 4 to 15% less time per packet, most on DNS.

## 0.7.0

### Added
- `swiftflow-bench engine` times whole-engine runs in a few seconds, to compare
  two builds.

### Performance
- The reassembler numbers each open connection, and the engine keeps a
  connection's analyzer, flow UID, and key together under that number. They
  were in separate dictionaries that hashed the connection for every event.
  18 to 19% less time where new connections dominate, 4 to 9% on other TCP
  traffic.

## 0.6.0

### Changed
- A Zeek line's `ts` is when its transaction began, as in Zeek. It was when the
  transaction was complete. `x509.log` and `files.log` keep the time the
  certificate or file was seen.
- Zeek `TTLs` are intervals with six decimals (`60.000000`).
- ICMPv6 is `icmp` in `conn.log` and `IPv6-ICMP` in EVE, the names that Zeek
  and Suricata use.

### Performance
- EVE lines are written directly and not by a new `JSONEncoder` for each: 8 to 9
  times faster, with the same bytes.
- Zeek lines are written in one pass without `String(format:)`: 2 to 3 times
  faster.

### Fixed
- A comma within an element of a Zeek vector is escaped, so it no longer reads
  as two elements.
- A value that is literally `(empty)` is told apart from an empty one, and an
  empty certificate subject is `(empty)` and not a blank column.
- A DNS query for the root is named `.`; it had no name.
- EVE timestamps before year 1 or after 9999 no longer break the format.

## 0.5.0

### Added
- `MySQLConnectionAnalyzer.init(connection:keyLog:)`, for decrypting MySQL
  connections that switch to TLS.
- FTP on unusual ports is recognized by its greeting.
- Redis RESP3 replies, inline commands, and PostgreSQL protocol 3.2 are read.

### Changed
- LDAP writes are named (`MODIFY`, `ADD`, `DELETE`, `MODIFY_DN`, `COMPARE`)
  and show their entry; they were `OP_6` and so on, without it.
- A Redis argument over 8 KB is cut short in the transaction.

### Performance
- The LRU map behind the flow table, the reassembler, and the trackers is a
  hash table of its own, and a packet's connection key is hashed once for all
  of them. Together with the next item: 4 to 15% less time per packet.
- A flow's Community ID is computed once, not again for every transaction.
- Redis values are read once, however many segments they span, and large ones
  are not buffered. PostgreSQL and MySQL rows are skipped without a copy.

### Fixed
- **Passwords:** Redis `HELLO ... AUTH`, `CONFIG SET requirepass` and
  `masterauth`, `ACL SETUSER`, and `MIGRATE ... AUTH` put the password in the
  transaction. So could SMTP and POP3 logins when a server reply was lost.
- A lost server reply no longer shifts every later reply to the wrong command
  (SMTP, POP3, FTP, PostgreSQL, MySQL, Redis, Kerberos). Neither do more
  pipelined commands than are tracked.
- PostgreSQL and MySQL resume after a gap, and messages over 1 MiB no longer
  stop them.
- PostgreSQL: statements skipped after an error are `.unanswered`, not paired
  with later replies. GSSAPI requests no longer stop the analyzer.
- MySQL: login packets are not taken for queries, query attributes are not part
  of the statement, `LOAD DATA LOCAL` is answered by its outcome, and TLS and
  compression are recognized.
- SMTP: each command shows its own envelope when messages are pipelined.
- IMAP: a literal the server refuses no longer swallows the next commands.
- FTP: a file is named even when its data connection opens first, and a port
  announced long ago no longer claims an unrelated connection.
- SMB: users and shares are kept per session, warnings such as "no more files"
  are not errors, reads and writes up to 8 MiB are carved, and larger messages
  are skipped.
- LDAP: failed writes and extended operations are errors, with the server's
  message. A bind counts only once it succeeds, a SASL step is not an error,
  and abandoned operations are reported.
- Kerberos over UDP: a retransmitted request keeps its start time and does not
  produce an `.unmatched` reply.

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
