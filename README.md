# SwiftFlow

The **stateful network-monitoring layer** between
[SwiftPacket](https://github.com/descendency/SwiftPacket) (capture I/O +
stateless decode) and applications like SwiftBeat (detection rules, policy,
logs). SwiftFlow owns the machinery every passive monitor re-invents: flows,
streams, transactions, and files.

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
| F9 | `SwiftFlowZeek` (TSV) and `SwiftFlowEVE` (JSON) renderer companions | ✅ |

## What's here

- **`DecodedSession`** — decodes a `CapturedPacket` **once** (via
  SwiftPacket's `StackDecoder`) and hands out every view the pipeline needs:
  typed layers, TTL, transport ports/flags/payload, the canonical `FlowKey`,
  a `FlowPacket` accounting sample, a `TCPSegmentView` for reassembly, and
  protocol anomalies (`Weird`s: decode failures, bad IPv4/TCP/UDP checksums)
  — all from one decode. Replaces the 4–5× per-packet decoding SwiftBeat's
  loop paid for.
- **`defragmented()`** — an IPv4/IPv6 defragmentation stage that is a
  `CapturedPacket → CapturedPacket` async-sequence adapter, so pipeline
  stages compose without re-framing. Bounded buffering; incomplete datagrams
  are held back, never delivered broken.
- **`TCPReassembler`** — the stateful stream layer, keyed by canonical
  5-tuple, emitting the analyzer-friendly event model
  (`opened` / `data(direction:)` / `gap` / `closed(reason:)`): out-of-order
  buffering, retransmission/overlap trimming, 2³² sequence wraparound,
  FIN/RST teardown, idle expiry, and a per-direction byte cap that reports
  abandoned gaps.
- **`FlowTable`** — bidirectional flow tracking with Zeek semantics: TCP
  state machine → `ConnState` (`S0`, `SF`, `REJ`, `RSTO`, …), history
  strings, per-direction byte/packet/IP-byte accounting, port-heuristic +
  analyzer-overridable service, idle expiry, and ICMP folded to one flow with
  type/code reported in the port slots. `snapshot()` /
  `snapshotIfDue(at:every:)` report cumulative records for *live* flows on a
  packet-driven cadence — the primitive behind periodic "active flows"
  output — without disturbing the flows' identity or final records. The
  engine exposes the same thing on the bus: set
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
  folding and the portless form, verified against the canonical vector and an
  independent reference implementation.
- **`AnalyzerRegistry` + `ProtocolAnalyzer`** — one analyzer instance per
  connection, dispatched by server port with **content-based dynamic
  protocol detection** built in: connections on unregistered ports are held
  until their first client bytes arrive, then matched by content, so HTTP on
  8081 or TLS on 9443 is still analyzed.
- **App-layer analyzers** — HTTP/1.x (RFC 7230 body framing, chunked
  transfer, FIFO pipelining correlation, bounded inspect buffers), DNS
  (UDP + RFC 1035 DNS-over-TCP via `DNSTCPConnectionAnalyzer`, EDNS0 extended
  rcodes, query↔response correlation by 5-tuple + txid, latency,
  unanswered/unmatched), TLS (SNI, ALPN, JA3/JA3S, JA4/JA4S, negotiated
  version/cipher, HelloRetryRequest + structured alert handling, TLS ≤ 1.2
  certificate chains), QUIC (v1/v2 Initial packet decryption via SwiftPacket
  recovering SNI, ALPN, and `q13d` JA4), and SSH (banners, HASSH/HASSHServer)
  — all emitting the shared neutral `Transaction` schema with named detection
  buffers. The stateless framers (HTTP heads, DNS-over-TCP, SSH banner/KEXINIT,
  TLS hellos, QUIC Initial decryption, fingerprints) come from SwiftPacket;
  SwiftFlow owns only the stateful correlation.
- **File carver** — request *and* response bodies stream through SHA-256/MD5
  with a bounded MIME-sniff prefix, so files are hashed in full past the
  4 KiB inspect cap without ever being buffered whole; carried as
  `FileObject`s (uploads and downloads) on the transaction.
- **`FlowEngine` + `FlowEventBus`** — the one-pass loop: a single decode of
  each packet drives flow tracking, packet summaries, anomaly detection, DNS
  correlation, and stream analysis, publishing typed `FlowEvent`s
  (`packet` / `flow` / `transaction` / `file` / `weird`) to a bus. Every
  transaction is stamped with its flow UID and feeds its service back to the
  flow table, so all logs share one connection identity.
- **Capture pipeline** — `CaptureClock` makes the two clocks (wall time +
  monotonic capture offset) one explicit value; `filtered(_:linkType:)` runs
  tcpdump-syntax BPF in userspace as a composable stage; the bridge opens
  pcap, pcapng (incl. Linux SLL), and live interfaces, with kernel
  drop-count reporting.
- **Renderer companions** — `SwiftFlowZeek` emits Zeek-style TSV
  (`conn` / `http` / `dns` / `ssl` / `x509` / `ssh` / `files` / `weird`) and
  `SwiftFlowEVE` emits Suricata EVE JSON (`flow` / `http` / `dns` / `tls` /
  `ssh` / `fileinfo`), each as one bus subscription. `SwiftFlowEVE` also
  renders externally-supplied detection `alert` records (`EveAlert` +
  a transaction or explicit 5-tuple envelope), so a rule engine's alerts
  share the same renderer — and the same `eve.json` — as everything else. They live outside the
  core, which stays schema-agnostic — and they import only SwiftFlow's
  neutral types, proving the boundary holds.
- **Neutral value types** — `Flow`, `Transaction`, `FileObject`, `Weird`,
  `FlowEvent`, `FlowKey`, `FlowEndpoint`, `IPAddress` carry no SwiftPacket
  types, so downstream consumers never inherit the capture stack.

Everything stateful is a **value type driven by injected packet timestamps**
(deterministic, replay-correct, no wall-clock flakiness), and every stateful
structure is **bounded** (idle timeouts, byte caps, datagram caps).

## Usage

The engine runs the whole pipeline in one pass; renderers subscribe to the
bus:

```swift
import SwiftFlow
import SwiftFlowZeek

var analyzers = AnalyzerRegistry()
analyzers.register(HTTPConnectionAnalyzer.self)   // 80, 8080, … + DPD
analyzers.register(TLSConnectionAnalyzer.self)    // 443, 8443, … + DPD
analyzers.register(SSHConnectionAnalyzer.self)    // 22 + banner DPD

let renderer = ZeekEventRenderer()
var bus = FlowEventBus()
bus.subscribe { event in
    for line in renderer.lines(for: event) {
        append(line.line, to: "\(line.log).log")   // conn/http/dns/ssl/…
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

## Building

Requires Swift 6. SwiftPacket resolves from GitHub, pinned `from: "0.2.0"`:

```sh
swift build
swift test                          # 212 tests, no privileges needed
swift run -c release swiftflow-bench   # decode-once throughput evidence
```

Linux needs `libpcap-dev`; hashing uses CryptoKit on Apple platforms and
swift-crypto on Linux.

## License

BSD 3-Clause, matching SwiftPacket and SwiftBeat.
