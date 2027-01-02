# SwiftFlow

The **stateful network-monitoring layer** between
[SwiftPacket](https://github.com/descendency/SwiftPacket) (capture I/O +
stateless decode) and applications like SwiftBeat (detection rules, policy,
logs). SwiftFlow owns the machinery every passive monitor re-invents: flows,
streams, transactions, and files.

## Migrating Zeek and EVE output

SwiftFlow 0.11 was the last version with `SwiftFlowZeek` and `SwiftFlowEVE`.
Add [SwiftBeat](https://github.com/descendency/SwiftBeat) to your package,
replace the product dependencies and imports with `SwiftBeatZeek` and
`SwiftBeatEVE`, and keep the same renderer type names. SwiftBeat 0.37.x
pairs with SwiftFlow 0.10.x. Upgrade SwiftBeat to 0.38.x when moving
to SwiftFlow 0.12. Native event consumers need no renderer dependency.

| Layer | Responsibility | Statefulness |
| --- | --- | --- |
| SwiftPacket | Capture I/O + stateless per-packet decode | none |
| **SwiftFlow** | Reassembly, flow tracking, transaction correlation, file carving | in-flight connection/flow state |
| SwiftBeat (etc.) | Detection rules, policy language, log schemas, CLI | rule/policy state |

The full design rationale — grounded in what SwiftBeat's 33 phases had to
hand-roll — lives in [SwiftFlowPlan.md](SwiftFlowPlan.md).

## Status

| Phase | Deliverable | State |
| --- | --- | --- |
| F0 | Package, Swift 6 mode, bridge module, pcap-fixture harness, CI | ✅ |
| F1 | `DecodedSession` decode-once core + in-session `Weird`s | ✅ |
| F2 | IP defrag adapter + `TCPReassembler` event model | ✅ |
| F3 | `FlowTable`: `conn_state`, history, accounting, expiry, Community ID, ICMP folding | ✅ |
| F4 | Analyzer framework: `ProtocolAnalyzer`, `AnalyzerRegistry`, content-based DPD | ✅ |
| F5 | HTTP/1.x, DNS, TLS, and SSH analyzers on the shared `Transaction` schema | ✅ |
| F6 | File carver: streaming hashes, MIME sniffing, uploads + downloads | ✅ |
| F7 | `FlowEvent` facade + one-pass `FlowEngine` publishing to a bus | ✅ |
| F8 | `CaptureClock`, userspace-BPF stage, live capture + loss stats, pcapng/SLL input | ✅ |
| F9 | `SwiftBeatZeek` (TSV) and `SwiftBeatEVE` (JSON) in SwiftBeat | ✅ |

## What's here

- **`DecodedSession`** — decodes a `CapturedPacket` or zero-copy
  `BorrowedPacketView` **once** (via SwiftPacket 0.4's `StackDecoder`) and
  hands out every view the pipeline needs: typed layers (including VLAN /
  Q-in-Q, Linux SLL/SLL2, and outer tunnel IPv4/IPv6 fast slots), TTL,
  transport ports/flags/payload, TCP `JA4T`/`JA4TS`, the canonical `FlowKey`,
  a `FlowPacket` accounting sample, a `TCPSegmentView` for reassembly, exact
  nanosecond timestamps, and protocol anomalies (`Weird`s: `failedLayerType`-tagged
  decode failures, bad inner/outer IPv4, TCP, UDP, UDP-Lite, ICMP, SCTP, and
  VRRP checksums) — all from one decode. Replaces the 4–5× per-packet decoding
  SwiftBeat's loop paid for.
- **`defragmented()`** — an IPv4/IPv6 defragmentation stage backed by
  SwiftPacket 0.4's synchronous `IPDefragmenter.Engine` (no actor hops, O(1)
  LRU eviction, `mayBeFragment` fast path), preserving `CapturedPacket` so
  pipeline stages compose without re-framing.
- **`TCPReassembler`** — the stateful stream layer, keyed by canonical
  5-tuple, emitting the analyzer-friendly event model
  (`opened` / `data(direction:)` / `gap` / `closed(reason:)`): out-of-order
  buffering, retransmission/overlap trimming, 2³² sequence wraparound,
  FIN/RST teardown, idle expiry, and a per-direction byte cap that reports
  abandoned gaps.
- **`FlowTable`** — bidirectional flow tracking with Zeek semantics: TCP
  state machine → `ConnState` (`S0`, `SF`, `REJ`, `RSTO`, …), history
  strings, `JA4T`/`JA4TS` SYN/SYN-ACK fingerprints, per-direction
  byte/packet/IP-byte accounting, port-heuristic + analyzer-overridable
  service, idle expiry, and ICMP folded to one flow with type/code reported in
  the port slots. `snapshot()` / `snapshotIfDue(at:every:)` report cumulative
  records for *live* flows on a packet-driven cadence — the primitive behind
  periodic "active flows" output — without disturbing the flows' identity or
  final records. The engine exposes the same thing on the bus: set
  `Configuration.activeFlowInterval` and it publishes `.activeFlows` events
  every N seconds of capture time.
- **`TCPStreamTap`** — the raw-bytes counterpart of the analyzer registry:
  consumes the reassembler's events into per-connection digests (a bounded
  ordered-byte preview per direction, full byte/gap accounting, close
  reason), for stream previews and dumps. With `Configuration.streamEvents`
  on, the engine republishes every reassembler delivery as a `.stream` bus
  event, so any subscriber can consume raw stream bytes — pipe them into a
  tap — without running its own reassembler loop.
- **`CommunityID`** — Community ID v1 with the spec's ICMP/ICMPv6 type/code
  folding and the portless form, delegating to `SwiftPacketCore.CommunityID`
  behind SwiftFlow's neutral address types.
- **`AnalyzerRegistry` + `ProtocolAnalyzer`** — one analyzer instance per
  connection, dispatched by server port with **content-based dynamic
  protocol detection** built in: connections on unregistered ports are held
  until their first client bytes arrive, then matched by content, so HTTP on
  8081 or TLS on 9443 is still analyzed.
- **App-layer analyzers** — HTTP/1.x (RFC 9112 body framing & `HTTPChunkFramer`,
  multi-Cookie joining, `JA4H`, CL.TE / conflicting-CL framing anomalies
  surfaced as `Weird`s, FIFO pipelining correlation, bounded inspect buffers),
  DNS (UDP + RFC 1035 DNS-over-TCP via `DNSTCPConnectionAnalyzer`, EDNS0
  extended rcodes, query↔response correlation by 5-tuple + txid, latency,
  unanswered/unmatched), TLS (SNI, ALPN, JA3/JA3S, JA4/JA4S, IANA cipher names,
  HelloRetryRequest + structured alert handling, TLS ≤ 1.2 certificate chains
  with `JA4X`), **DTLS 1.0/1.2/1.3** (stateful UDP handshake correlation,
  multi-datagram fragmented handshake/certificate reassembly, `d12`/`d13`
  JA4/JA4S, `JA4X`, alerts), **QUIC** (v1/v2 multi-datagram Client Initial
  `CRYPTO` fragment reassembly + Server Initial decryption via client DCID,
  recovering SNI, ALPN, cipher, `q13d` JA4, `q13` JA4S, and `CYU`), and SSH
  (banners, ignorable pre-KEXINIT packet skipping, HASSH/HASSHServer, and
  `SSH_MSG_KEXDH_REPLY` server host-key fingerprints), SIP, syslog, DHCP, NTP,
  CoAP, RADIUS, SNMP, Modbus, DNP3, RDP, BGP, TACACS+, MQTT, RFB (VNC), IRC with its
  file transfers, XMPP, Telnet, rlogin, rsh, ONC RPC with
  the port mapper, MOUNT and NFS, NetBIOS, Ident, Finger, BitTorrent with its
  trackers, Gnutella, NCP, DCE-RPC over TCP and SMB, SOCKS 4 to 5 with the connections inside it and
  inside HTTP `CONNECT`, and the NTLM logins in SMB, HTTP, LDAP, DCE-RPC and mail — all emitting the
  shared neutral `Transaction` schema with named detection buffers.
- **Contents of encrypted connections** — `SessionSecrets` reads an
  `SSLKEYLOGFILE` key log with extra lines for SSH, SMB and LDAP, and a keytab
  file. SSL 3.0 to TLS 1.3 and QUIC open, including STARTTLS, early data, resumption and key updates, and so
  do SSH with AES-GCM, SMB 3, and LDAP that Kerberos or NTLM version 2 seals. What is inside goes to the same analyzers.
  TLS with Camellia, ARIA, SEED, IDEA or export ciphers, and the contents of
  DTLS, stay closed.
- **Details** — `Transaction.details` has what else a message says, such as the
  flags of a DNS answer or the groups that a TLS client offers.
- **Flow records of routers** — NetFlow 5, NetFlow 9 and IPFIX messages arrive as
  `exportedFlow` events, with sampling and the names of interfaces and
  applications. So do the packets that a switch samples with sFlow 5, and its
  counters are `exportedCounters` events. The statistics of exporters are not read.
- **File carver** — request *and* response bodies stream through SHA-256/MD5
  with a bounded MIME-sniff prefix (re-exporting `SwiftPacketCore.MIMESniffer`),
  so files are hashed in full past the 4 KiB inspect cap without ever being
  buffered whole, and so are the attachments of mail; carried as `FileObject`s (uploads and downloads) on the
  transaction. MD5 is the larger part of the hashing cost:
  `AnalyzerRegistry(computesMD5: false)` turns it off. A `FileStore` saves the
  files to a folder, with limits. `FileObject.contents` has the headers of a Windows program and the
  fields of an OCSP message, and `Transaction.ocsp` joins each question about revoked
  certificates with its answer, or has the answer that a TLS or QUIC server stapled.
- **`FlowEngine` + `FlowEventBus`** — the one-pass loop supporting both
  composable `AsyncSequence<CapturedPacket>` pipelines (`run(_:bus:)`) and
  SwiftPacket 0.4's zero-copy `PacketSource` borrow loop
  (`run(source:bus:batchSize:)`): a single decode of each packet drives flow
  tracking, packet summaries, anomaly detection, correlation of DNS, QUIC, DTLS
  and other UDP protocols, and stream analysis, publishing typed `FlowEvent`s (`packet` / `flow` /
  `transaction` / `file` / `weird` / `exportedFlow` / `exportedCounters` / `tunnel`) to a bus. Every transaction is stamped with
  its flow UID and feeds its service back to the flow table, so all logs share
  one connection identity.
- **Capture pipeline** — `CaptureClock` makes the two clocks (wall time +
  exact integer-nanosecond capture offset) one explicit value;
  `filtered(_:linkType:)` runs tcpdump-syntax BPF in userspace across mixed
  link types via `MultiLinkBPFProgram`; the bridge opens pcap, pcapng (incl.
  Linux SLL and multi-interface captures), and live interfaces, with kernel
  drop-count reporting.
- **Neutral value types** — `Flow`, `Transaction`, `FileObject`, `Weird`,
  `FlowEvent`, `FlowKey`, `FlowEndpoint`, `IPAddress` carry no SwiftPacket
  types, so downstream consumers never inherit the capture stack.

Everything stateful is a **value type driven by injected packet timestamps**
(deterministic, replay-correct, no wall-clock flakiness), and every stateful
structure is **bounded** (idle timeouts, byte caps, datagram caps).

## TCP and packet processing

SwiftPacket supplies worker routing and HTTP head parsing. SwiftFlow keeps
connection state, pairs requests and responses, and chooses when to report
gaps. Its TCP stream tracks disjoint buffered bytes, capture truncation and
SYN changes. SwiftPacket tracks segment arrivals and handles stream eviction
and resets separately. The two engines share conformance tests for overlap
policy, retransmissions, sequence wraparound and FIN delivery. Their buffer
limits and connection lifecycle policies are independent.

## Usage

```swift
import SwiftFlow

var analyzers = AnalyzerRegistry()
analyzers.register(HTTPConnectionAnalyzer.self)   // 80, 8080, … + DPD
analyzers.register(TLSConnectionAnalyzer.self)    // 443, 8443, … + DPD
analyzers.register(SSHConnectionAnalyzer.self)    // 22 + banner DPD

var bus = FlowEventBus()
bus.subscribe { event in
    if case .transaction(let tx, _) = event {
        print(tx.type, tx.client, tx.server, tx.status)
    }
}

let source = try openFileSource(path: "capture.pcap", filter: "tcp or udp")
let engine = FlowEngine(analyzers: analyzers, configuration: .init(weirdDetection: true))
let summary = try await engine.run(source.packets().defragmented(), bus: bus)
```

Every stage the engine composes — `DecodedSession` (decode once, many
views), `defragmented()`, `filtered(_:linkType:)`, `TCPReassembler`,
`FlowTable`, `DNSTransactionTracker`, `AnalyzerRegistry` — is also public,
so a consumer that wants a custom loop can chain them directly; the F0–F6
test suites show that shape.

## Parallel analysis

For independent conversations, replace the serial call above with

```swift
let summary = try await engine.runParallel(
    source.packets().defragmented(), bus: bus, workers: 4, batchSize: 2048)
```

For a SwiftPacket `PacketSource` that needs no upstream filtering or defragmentation,
use `engine.runParallel(source: reader, bus: bus)`. It uses owned SwiftPacket
batches and can deliver partial batches during live capture. The generic sequence
overload waits for a full batch, EOF, cancellation or an input error.

A run keeps one batch in flight. Both directions of each host pair stay on one
worker. Packet-triggered events reach subscribers serially in input order.
Each worker has its own share of the limits for flows, TCP and UDP protocols, and
runs its own idle sweeps. A busy worker can evict earlier, and a quiet worker
can emit timeouts later. EOF drains in worker order. Keep using `run` for
global eviction and timeout behavior or active flow snapshots. A DHCP broadcast and
its answer have different addresses, so parallel workers can report them apart.

See the [benchmark comparison](Docs/ParallelFlowEngine.md) for the tradeoffs.

## Building

Requires Swift 6. SwiftPM resolves SwiftPacket from GitHub with a minimum version of 0.7.0.

```sh
swift build
swift test                                    # no privileges needed
swift run -c release swiftflow-bench stages   # cost of each pipeline stage
swift run -c release swiftflow-bench decode   # decode-once throughput evidence
swift run -c release swiftflow-bench fingerprint  # ordered observation hashes
swift run -c release swiftflow-bench compare 4    # serial vs four engine workers
```

Verification encodes up to eight batches concurrently after the engine finishes.
Each batch holds at most 512 observations. Fingerprints preserve input order and
cross-event IDs. The comparison normalizes IDs within each event and sorts
the records to allow for different worker drain orders. Use `stages` or
`engine` to time processing independently of verification.

Linux needs `libpcap-dev`; hashing uses CryptoKit on Apple platforms and
swift-crypto on Linux.

## License

BSD 3-Clause, matching SwiftPacket and SwiftBeat.
