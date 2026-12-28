# Changelog

Notable changes to SwiftFlow. Versions follow [Semantic Versioning](https://semver.org);
before 1.0, a minor version can change the API.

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
