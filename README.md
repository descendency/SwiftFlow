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
| F4+ | Analyzer framework/DPD, app-layer analyzers, file carver, event facade, capture pipeline, renderers | planned |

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
- **Neutral value types** — `Flow`, `Weird`, `FlowKey`, `FlowEndpoint`,
  `IPAddress` carry no SwiftPacket types, so downstream consumers never
  inherit the capture stack.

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

for try await captured in source.packets().defragmented() {
    session.decode(captured)                       // the ONE decode

    for weird in session.weirds { log(weird) }     // anomalies, free
    if let sample = session.flowPacket {
        for flow in flows.observe(sample) { log(flow) }   // closed/expired
    }
    if let segment = session.tcpSegment, let ts = session.timestamp {
        for event in reassembler.observe(segment, at: ts) {
            // .opened / .data(direction:) / .gap / .closed(reason:)
        }
    }
}
for flow in flows.flush() { log(flow) }
```

## Building

Requires Swift 6 and a sibling checkout of SwiftPacket (SwiftFlow tracks
unreleased 0.2.0-dev APIs via a path dependency until SwiftPacket tags
0.2.0):

```
Downloads/
├── SwiftPacket/   # sibling checkout
└── SwiftFlow/
```

```sh
swift build
swift test                          # 67 tests, no privileges needed
swift run -c release swiftflow-bench   # decode-once throughput evidence
```

Linux needs `libpcap-dev`; hashing uses CryptoKit on Apple platforms and
swift-crypto on Linux.

## License

BSD 3-Clause, matching SwiftPacket and SwiftBeat.
