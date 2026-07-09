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
| F7+ | Event facade (`FlowEvent` bus), capture pipeline/clock, renderers | planned |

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
  type/code reported in the port slots.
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
  (query↔response correlation by 5-tuple + txid, latency,
  unanswered/unmatched), TLS (SNI, ALPN, JA3/JA3S, negotiated
  version/cipher, TLS ≤ 1.2 certificate chains), and SSH (banners,
  HASSH/HASSHServer) — all emitting the shared neutral `Transaction` schema
  with named detection buffers. The stateless framers (HTTP heads, SSH
  banner/KEXINIT, TLS hellos, fingerprints) come from SwiftPacket; SwiftFlow
  owns only the stateful correlation.
- **File carver** — request *and* response bodies stream through SHA-256/MD5
  with a bounded MIME-sniff prefix, so files are hashed in full past the
  4 KiB inspect cap without ever being buffered whole; carried as
  `FileObject`s (uploads and downloads) on the transaction.
- **Neutral value types** — `Flow`, `Transaction`, `FileObject`, `Weird`,
  `FlowKey`, `FlowEndpoint`, `IPAddress` carry no SwiftPacket types, so
  downstream consumers never inherit the capture stack.

Everything stateful is a **value type driven by injected packet timestamps**
(deterministic, replay-correct, no wall-clock flakiness), and every stateful
structure is **bounded** (idle timeouts, byte caps, datagram caps).

## Usage

```swift
import SwiftFlow

let source = try openFileSource(path: "capture.pcap", filter: "tcp or udp")

var session = DecodedSession()
var flows = FlowTable()
var reassembler = TCPReassembler()
var dns = DNSTransactionTracker()
var analyzers = AnalyzerRegistry()
analyzers.register(HTTPConnectionAnalyzer.self)   // 80, 8080, … + DPD
analyzers.register(TLSConnectionAnalyzer.self)    // 443, 8443, … + DPD
analyzers.register(SSHConnectionAnalyzer.self)    // 22 + banner DPD

var origin: Date?
for try await captured in source.packets().defragmented() {
    session.decode(captured)                       // the ONE decode
    guard let ts = session.timestamp else { continue }
    origin = origin ?? ts
    let offset = Duration.seconds(ts.timeIntervalSince(origin!))

    for weird in session.weirds { log(weird) }     // anomalies, free
    if let sample = session.flowPacket {
        for flow in flows.observe(sample) { log(flow) }   // closed/expired
    }
    if let sample = session.dnsSample {
        for txn in dns.observe(sample, at: offset) { log(txn) }
    }
    if let segment = session.tcpSegment {
        for event in reassembler.observe(segment, at: ts) {
            for txn in analyzers.observe(event, at: offset) {
                log(txn)                           // http/tls/ssh + files
            }
        }
    }
}
for flow in flows.flush() { log(flow) }
```

## Building

Requires Swift 6. SwiftPacket resolves from GitHub (tracking `main` until it
tags 0.2.0):

```sh
swift build
swift test                          # 67 tests, no privileges needed
swift run -c release swiftflow-bench   # decode-once throughput evidence
```

Linux needs `libpcap-dev`; hashing uses CryptoKit on Apple platforms and
swift-crypto on Linux.

## License

BSD 3-Clause, matching SwiftPacket and SwiftBeat.
