# Changelog

Notable changes to SwiftFlow. Versions follow [Semantic Versioning](https://semver.org);
before 1.0, a minor version can change the API.

## Unreleased

### Added
- `DCERPCConnectionAnalyzer` (port 135, and every port by content) reports the calls of DCE-RPC as `dcerpc`, with the
  names of interface and operation, and each bind with what the server accepts or refuses. Fragments are joined. The
  calls in named pipes of SMB are reported too, by writes and reads and by transactions.
- The commands of SMB 1, on ports 445 and 139: logins (old ones, NTLM and Kerberos), shares, files with their contents,
  transactions and pipes. `TransactionField.smbVersion` tells `SMB1` from `SMB2`. SMB 2 and 3 have `SMB2`.
- Logins with NTLM inside DCE-RPC, SMTP, IMAP and POP3 are `ntlm` transactions. The login command of mail has the
  detail `auth` with `ntlm`.
- `RADIUSConnectionAnalyzer` (TCP 1812, 1813 and 3799) and `SNMPConnectionAnalyzer` (TCP 161 and 162).
- `SOCKSConnectionAnalyzer` (port 1080, and every port by content) reports the handshake of SOCKS 4, 4a and 5 as
  `socks`: the command, the target, the user, the result and the address that the proxy uses. It never reports a password.
- After a SOCKS handshake or an HTTP `CONNECT` worked, `AnalyzerRegistry` reads the rest as a new connection. The port
  of the target and the first bytes choose its analyzer, and the flow names both services. Proxies behind proxies are
  followed up to `AnalyzerRegistry.maxProxies`, which is 4.
- Tunnels: a UDP connection that is a tunnel (VXLAN, Geneve, GTP, Teredo, L2TP) is a flow with its own UID and service,
  and `Flow.tunnelParents` lists the UIDs of the tunnels that a flow was directly in. Two hosts that talk GRE, EtherIP or
  IP in IP are one tunnel with a UID and no flow. `FlowEvent.tunnel` reports when a tunnel is found, closed or expired,
  also for the clients of SOCKS and HTTP proxies. `Configuration.maxTunnelDepth` (4), `maxTunnels` (50,000) and
  `tunnelTimeout` (1 hour) limit it, and a packet in too many tunnels is the anomaly `exceeded_tunnel_max_depth`.
- `openFileSource(path:filter:skipping:)` and `openLiveSource(interface:filter:skipping:)` leave out a fixed number of bytes
  before the first header of each packet. Filters apply to what follows.

### Changed
- An SMB connection that negotiates version 1 and stays there has commands such as `SESSION_SETUP_ANDX`. Before, only the
  negotiation was reported.
- A connection of SMB can have `dcerpc` beside `smb` among its services.
- **Breaking:** `FlowEvent` has the new case `tunnel`.
- Captures with tunnels over UDP have more flows than before: the tunnels. `TunnelInfo.encapsulation` names the outermost
  tunnel, to which its addresses belong. It named VXLAN before any other.
- An IPv6 header without content makes no flow.
- **Breaking:** `TransactionField` has new cases for SOCKS, DCE-RPC and the version of SMB.

### Fixed
- What a client sends behind a `CONNECT` before its answer is not read as a further request if the tunnel opens.
- ONC RPC, NetBIOS and BitTorrent over UDP are read inside tunnels too, and behind extension headers of IPv6.

## 0.22.0

### Added
- `TelnetConnectionAnalyzer` (port 23) and `RloginConnectionAnalyzer` (513) report each login with its
  result, and never a password. Telnet connections without a login are one `SESSION`. Their details
  have the options of both sides. Kerberos and NTLM proofs in options are read, and with a key log
  the TLS behind the option for it. `RSHConnectionAnalyzer` (514) reports the command of rsh with the
  answer, and the syslog messages on the same port.
- `RPCConnectionAnalyzer` (ports 111 and 2049, and every port by content) and `FlowEngine` for UDP
  report the calls of ONC RPC: `portmapper` (versions 2 to 4), `mount` (1 to 3), `nfs` (2 to 4) and
  `rpc` for other programs. NFS 3 is read in full, and a handle keeps the name of its file. Of NFS 4
  the operations, names and the result of each call are read, and of NFS 2 the names and results.
- The name service of NetBIOS (UDP 137) is reported as `dns`, with names such as `FILES<20>`. An answer
  to a broadcast belongs to its question, also if it comes from another address. `netbios` has the
  datagrams of UDP 138 with the announcements of Windows, and the sessions of TCP 139
  (`NetBIOSSessionAnalyzer`), in which SMB 2 and 3 are read as on port 445.
- `IdentConnectionAnalyzer` (113), `FingerConnectionAnalyzer` (79) and `NCPConnectionAnalyzer` (524).
- `BitTorrentConnectionAnalyzer` reports the handshake of peers on every port, and the flow record the
  kinds of their messages. `FlowEngine` reports the distributed hash table as well, and
  `HTTPConnectionAnalyzer` the requests to trackers as `bittorrent-tracker`.
- `GnutellaConnectionAnalyzer` (6346, 6347, and every port by content) reports connections and searches.
- `RDPConnectionAnalyzer` reads Remote Desktop on port 3389, and elsewhere by its first message:
  who asks, the protection that the server picks or why it refuses, and with RDP's own encryption
  the settings of both sides and the certificates. After a switch to TLS or CredSSP the connection
  goes on as `tls`. With a key log, the record also has what is inside: the settings, the user, and
  why a login failed. `registerUpgrades` and `register(secrets:)` register it with the secrets.
- RDP over UDP is recognized by its handshake, as the service and the transaction type `rdpeudp`.
- The fields `rdpCookie`, `rdpSecurity`, `rdpClientName`, `rdpClientBuild`, `rdpEncryption` and `rdpUser`.
- MQTT 3.1, 3.1.1 and 5 (`mqtt`): each message is a transaction with the whole flow of its quality of service.
- RFB (`rfb`): a session of VNC from its versions to its desktop, or to the refusal. The pixels are not read.
- IRC (`irc`) and XMPP (`xmpp`), with STARTTLS. `AnalyzerRegistry.registerUpgrades(keyLog:)` has them too.
- The files that IRC clients send to each other (DCC) are `irc-dcc-data` transactions with a file. With several
  workers, `FlowEngine.runParallel` finds the offers on the ports 6665 to 6669.
- `FileObject.contents`: the headers of a Windows program, and the fields of an OCSP request or answer,
  in files of every protocol. They are read while the file streams past, from its first 32 KB at most.
- `Transaction.ocsp`: questions whether certificates were revoked with their answers, from HTTP/1, HTTP/2
  and HTTP/3 with `GET` or `POST`, and the answers that servers staple to TLS and QUIC handshakes.
- `DNP3ConnectionAnalyzer` and `DNP3Tracker` read DNP3 over TCP and UDP, on port 20000 and, by the
  checksum of the first header, on every other: requests with their answers in several parts,
  confirmations (`isMinor`), unsolicited responses, refusals, and challenges of the secure
  authentication. `Transaction.details` has the objects, indications, commands and files.
- A Modbus transaction that reads holding registers has their first number and values in
  `Transaction.facts`.
- RADIUS as `radius` transactions: access, accounting and changes of a session, with the user, the
  station, the address and the result. Copies of a request do not count again.
- SNMP, versions 1, 2c and 3, as `snmp` transactions on any UDP port. A community is `<hidden>`
  unless it is `public` or `private`. `Transaction.facts` has it.
- NTLM logins as `ntlm` transactions beside those of SMB, HTTP and LDAP, with the user, the names of
  the server and the result. `Flow.service` names them too. LDAP is also read where it logs in Microsoft's own way.

### Changed
- **Breaking:** `TransactionField` has more cases, one or more for each new protocol. An exhaustive
  `switch` needs them.
- `Flow.service` has `ntlm` besides the protocol with the login, such as `smb,ntlm`.
- Needs SwiftPacket 0.12.

### Fixed
- The MIME type of a file with a missing part came from bytes behind the gap if the part was among the
  first 512 bytes.

## 0.21.0

### Changed
- A TCP connection in which both sides have sent something stays open for 5 silent minutes, as in
  Zeek, and no longer ends after one. Long transfers over lossy links, and the control connection of
  an FTP transfer, were cut into two flows, and lost the records in between.
  `FlowTable.Configuration.establishedTimeout` and `TCPReassembler.Configuration.establishedTimeout`
  set it.
- **Breaking:** `ConnState` has four more cases, with Zeek's meaning: `S2` and `S3` for a connection
  that only one side closed, which was `S1`, and `SHR` and `RSTRH` for one of which only the
  responder's packets were captured.
- The history of a connection starts with `^` if its first packet was a SYN-ACK, and a UDP packet
  without content is `D` too, as in Zeek.
- A TLS handshake is reported once both sides have changed keys, not when the server has sent its
  certificate. Its time and latency are as before.
- **Breaking:** the analyzers of files take `fileOptions:` in place of `computesMD5:`.
  `AnalyzerRegistry(computesMD5:)` still works.
- A body of HTTP or a transfer of FTP with a gap, or cut off by the end of the connection, is
  reported as a file with `missingBytes` and without hashes. Before, it was not reported.
- A DHCP request for another address, after the server refused the first, is a transaction of its own.
  Before, it was lost.

### Added
- `Transaction.dnsHeader` with the numbers of a DNS exchange: ID, flags, operation, class and codes.
  `DNSAnswer.bytes` has the content of records that `rdata` only has the size of.
- `CertificateInfo.extras`: names as in RFC 2253, kind of key, exponent, curve, other alternative
  names and path length.
- `FileObject.sha1`. `AnalyzerRegistry.computesMD5` turns it off together with MD5.
- `FileStore` saves files to a folder as they pass, with limits for each file and for all of them.
  `FileObject` has `saved`, `start` and `duration`.
- `Transaction.facts`: the values of the protocol by name, such as the headers of a mail, the options of
  DHCP or the numbers of an NTP packet. They cover SMTP, FTP, SMB, SIP, DHCP, NTP, Modbus, syslog,
  WebSocket, Kerberos, LDAP, MySQL, PostgreSQL and Redis.
- `FlowEngine.Configuration.minorTransactions` reports messages that have no answer and end something,
  such as the ACK of SIP, the unbind of LDAP or the quit of MySQL. `Transaction.isMinor` marks them.
- Redis is recognized on every port. LDAP is read on port 3268, the global catalog, too.
- `CertificateInfo.Extras.md5` and `byteCount`.
- The fields `tlsHistory`, `httpVersion`, `quicInitialID`, `quicClientID` and `quicServerID`.

### Fixed
- The acknowledgment of the last FIN is part of the connection. Packet and byte counts left it out,
  so most closed connections had one packet too few. The duration still ends with the last FIN.
- Bytes that the receiver acknowledged, but that the capture missed, are a gap at once. Before, all
  that followed waited for the end of the connection or for a full buffer, and records were lost.
- A Redis password with spaces, typed in quotes, is hidden completely. Its second word was shown.

## 0.20.0

### Changed
- **Breaking:** `Flow.service` has every protocol of a connection, in the order in which they were
  recognized: `smtp,ssl` after STARTTLS, `http,websocket`, or `ssl,http2` with the secrets. Before,
  the last one replaced the others. `Flow.services` is the list. MySQL and PostgreSQL connections
  that switch to TLS at once have `mysql,ssl` and `pgsql,ssl`.
- The parts of an SSH connection that secrets open have the service `ssh`, no longer `ssh-channel`
  or similar.

### Fixed
- Packets that a switch mirrors with ERSPAN type I have flows.

## 0.19.0

### Added
- Secrets open SSL 3.0, TLS 1.0 and TLS 1.1, and the suites of TLS 1.2 with AES-CBC, AES-CCM,
  Triple DES, DES and RC4.
- Secrets open LDAP that a Kerberos or NTLM version 2 login seals. `SessionSecrets` reads
  `KERBEROS_KEY` and `NTLM_HASH` lines, and `add(keytab:)` reads a keytab file.
- A QUIC connection whose client takes another port is followed: the new flow has the service
  `quic`, and `quic.connection` in its details names the first flow. If the client changes its
  connection ID too, this needs the secrets.
- Files of SMB and SFTP that are moved in part, out of order or more than once.
  `FileObject.missingBytes` says how much was not seen.
- `FlowEvent.exportedCounters` for the counters that a switch sends with sFlow 5. The packets that
  it samples are `exportedFlow` events with the format `sflow`. Port 6343 is on by default.
- Captures with the link types IPv4, IPv6, PPP, FDDI and NFLOG have flows, and so do frames with
  VN-Tag and PBB headers.
- `FlowEngine.Summary.unread` counts the frames that nothing could be read from, by link type or
  EtherType. Without it, a capture of an unknown kind looked like one without traffic.
- QUIC is recognized on every UDP port, not only 443.
- `PacketSummary.isFromInitiator` tells which side of the flow sent a packet.

### Changed
- **Breaking:** `FlowEvent` has the case `exportedCounters`. An exhaustive `switch` needs it.
- **Breaking:** the hashes of a `FileObject` are empty if a part of the file was not seen. Before,
  such files were not reported.
- Attachments are found in mail of any size, and the mail is no longer kept in memory.
- Needs SwiftPacket 0.11.

## 0.18.0

### Added
- `Transaction.details` and `Flow.details` hold what else the messages say, as lists of text
  under short names: header facts of HTTP, flags and options of DNS, offered cipher suites
  and groups of TLS, types and row counts of databases, and more for every protocol.
  `FlowEngine` adds what becomes known later in a connection to the flow record.
- Secrets open encrypted traffic. `SessionSecrets` reads a key log for TLS, QUIC, SSH and SMB
  and the secret of a TACACS+ server, and `AnalyzerRegistry.register(secrets:)` uses them:
  - TLS 1.2, TLS 1.3 and QUIC: HTTP/1.1, HTTP/2, HTTP/3, DNS, mail, FTP, LDAP, databases and
    the other protocols that SwiftFlow knows, also after STARTTLS. HTTP/3 requests are `http3`
    transactions. Set `QUICConnectionTracker.Configuration.keyLog` for QUIC. The records also get the
    certificate, the chosen application protocol, and the alert of a client that refuses the
    certificate.
  - SSH: `ssh-auth`, `ssh-channel`, `ssh-forward` and `sftp` transactions, and the files of SFTP.
  - SMB: the calls and files of encrypted sessions.
- Files of SMB and FTP with their names, mail messages as `message/rfc822`, and their
  attachments. A file of SMB or SFTP is reported if it is read or written whole and in order.
- `ftp-data` transactions for the data connections of FTP (`Configuration.ftpData`).
- `websocket` transactions with the counts of messages and bytes in each direction.
- `FlowEvent.exportedFlow` for each flow record of NetFlow 5, NetFlow 9 and IPFIX that a router
  sends over UDP or TCP (`Configuration.flowExports`, on by default for ports 2055, 4739, 9995
  and 9996). `FlowExportReader.read(file:from:to:)` reads IPFIX files. A lost or unreadable
  message is a `weird`.
- Logins, prepared statements and commands of MySQL and PostgreSQL, and signed LDAP messages.

### Changed
- **Breaking:** `FlowEvent` has the case `exportedFlow`. An exhaustive `switch` needs it.
- MySQL and PostgreSQL report a `LOGIN` and other commands, where there were only queries.
- A connection that secrets open is named after the protocol inside, such as `http`, not `ssl`.
- A file of SMB is reported when it is closed, with the hash of the whole file.
- Registering an analyzer again also replaces its content detection on other ports.
- Reading the details takes time. Per packet, the engine needs 1 to 4% more for HTTP, 12% more
  for DNS, 16% more for SSH, and 28% more for connections that are only a TLS handshake.

### Fixed
- The `dhcp` record has the vendor class of the client, not that of the server.
- With several workers, both directions of a DHCP exchange reach the same one.
- IMAP commands that share a packet get their own answers.

## 0.17.0

### Added
- `FlowEngine` reports SIP, DHCP, NTP, CoAP and syslog over UDP as `sip`, `dhcp`, `ntp`,
  `coap` and `syslog` transactions, and names these services in flow records.
  `DatagramTracker` does this outside the engine.
- `SIPConnectionAnalyzer`, `SyslogConnectionAnalyzer`, `ModbusConnectionAnalyzer`,
  `BGPConnectionAnalyzer` and `TACACSConnectionAnalyzer` for TCP. Register those you need.
  TACACS+ hides its contents, so give the shared secret to
  `AnalyzerRegistry.registerTACACS(secret:)` to see users and commands.
- `MySQLConnectionAnalyzer` reads sessions with zlib compression.
- `TransactionField` has cases for these protocols. An exhaustive `switch` over it needs them.

### Changed
- Use SwiftPacket 0.10.1. Encrypted QUIC and TLS decode faster, and valid NTP control
  messages and SIP keep-alives are no longer reported as `weird`.

## 0.16.0

### Added
- `FlowEngine` reports Kerberos over UDP as `krb5` transactions. Before, only Kerberos over
  TCP was reported, although `KerberosUDPTracker` existed.

### Fixed
- A QUIC flow has the service `quic` even if nobody answers and its record appears before
  the handshake times out.
- `TCPReassembler` reports a gap when the last bytes before a FIN are missing. Before, it
  reported a gap only when later data followed.
- After a QUIC Retry or HelloRetryRequest, the server has the whole `handshakeTimeout`
  again. Such a handshake on a slow path was reported without the server's answer.

## 0.15.0

### Added
- `Flow.originatorStreamBytes` and `responderStreamBytes` count TCP payload by sequence
  number, so a retransmitted byte counts once. `missedBytes` counts the bytes that were sent
  but never captured. They match Zeek's `orig_bytes`, `resp_bytes` and `missed_bytes`.
- `FlowPacket.acknowledgment`.
- `ProtocolAnalyzer.claims`, for openings that can only be one protocol.

### Fixed
- Analyze SSH, TLS, HTTP and SMB on a port that belongs to another protocol, such as SSH on
  443. The analyzer of the port saw such a connection before, and reported nothing.
- A flow of mDNS or LLMNR has the service `dns` even if nobody answers and its record
  appears before the query times out.

## 0.14.0

Traffic generated by SwiftPacketBench showed these mistakes.

### Changed
- Report an FTP transfer at its last reply, not at its first. Its status, response and
  latency now describe the whole transfer. Without a last reply it is `unanswered`.
- `FTPDataChannelTracker` holds a data connection that closes before its command is
  reported. `noteControlTransaction` returns it, and the new `flush()` returns the rest.
- Report a TLS handshake up to version 1.2 with a certificate once the client has answered.
  Its latency still ends with the server's part.
- Report an SSH handshake once the host key has arrived. `sshHostKeyAlgorithm` is the
  negotiated algorithm, such as `rsa-sha2-256`, and no longer the type of the key.
- `HTTPConnectionAnalyzer` hands a connection with the HTTP/2 preface to
  `HTTP2ConnectionAnalyzer`, so HTTP ports such as 8080 can give `http2` transactions.

### Fixed
- Report Kerberos over TCP. The length before each message was read as a part of it.
- A TLS certificate that the client rejects makes the handshake an error.
- A QUIC handshake that the server refuses is an error, with the name of the alert or
  transport error as its response.
- Read the QUIC cipher, JA3S and JA4S after a HelloRetryRequest.
- Read the SSH host key when it arrives after the server's KEXINIT, also from a group exchange.
- Read the endpoint in the FTP command `EPRT`, and name the data endpoint for `LIST`, `NLST`,
  `MLSD` and `STOU` too.
- Report the POP3 command `UTF8`.
- An SMB oplock or lease break from the server is no longer an unmatched reply. The same
  holds for the SMB2 answer to an SMB1 negotiation.
- Messages to Redis subscribers and reports of `MONITOR` are no longer unmatched replies. With
  RESP3, a subscription no longer takes the reply to the next command.
- A PostgreSQL statement that fails to parse after another one ran in the same pipeline is
  reported with its error. A failed `Bind` no longer counts as a failure of the next statement.

## 0.13.0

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
