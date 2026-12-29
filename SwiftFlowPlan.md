# SwiftFlow — plan of action for the middle library

> **Reporting ownership update.** This is a historical plan. SwiftFlow owns
> neutral observations. SwiftBeat owns Zeek and EVE schemas and delivery.
> The original SwiftFlow renderer products remain available during migration.


*Working name: **SwiftFlow** (alternatives: SwiftMonitor, SwiftStream).
Drafted 2026-07-09 after building SwiftBeat phases 0–33 on SwiftPacket
0.1.0 → 0.2.0-dev. This document is grounded in what SwiftBeat actually
had to hand-roll, deliberately defer, or work around — those are the
requirements.*

---

## 1. Why this library exists

Building SwiftBeat surfaced a clean three-layer separation that the
current two-package split blurs:

| Layer | Responsibility | Statefulness | Today |
| --- | --- | --- | --- |
| **SwiftPacket** | Capture I/O + **stateless** per-packet/handshake decode | none (pure functions of bytes) | exists |
| **SwiftFlow** *(new)* | **Stateful** monitoring: reassembly, flow tracking, transaction correlation, file carving | in-flight connection/flow state | **missing — SwiftBeat owns it** |
| **SwiftBeat** | Detection rules, policy language, log schemas, CLI | rule/policy state | exists |

SwiftBeat currently implements the entire middle layer, and none of it is
application-specific. Two independent signs the layer is real:

1. **SwiftPacket 0.2.0 grew its own `TCPReassembler` + `TLSStreamAssembler`**
   that overlap SwiftBeat's `TCPReassembler`/`TCPStream`/`AnalyzerRegistry`.
   They differ only in API shape (SwiftPacket returns `[TCPSegmentDelivery]`;
   SwiftBeat's analyzers want `opened`/`data`/`gap`/`closed` lifecycle
   events). That divergence is the missing layer arguing with itself.
2. SwiftBeat duplicated SwiftPacket's `ByteReader` as its own `ByteScanner`
   because there was no shared home for parser utilities.

**Goal:** extract the generic, stateful monitoring machinery into SwiftFlow
so that *any* passive monitor (not just SwiftBeat) gets flows, streams,
transactions, and files for free, and SwiftBeat shrinks to rules + policy +
logs + CLI.

---

## 2. Scope

### In scope (SwiftFlow owns)
- A **decode-once session** over a packet, shared by all consumers.
- **IP defragmentation** and **TCP stream reassembly** with a per-direction
  event model.
- **Flow / connection tracking**: 5-tuple table, TCP state machine,
  `conn_state`, history, service, byte/packet accounting, idle expiry,
  Community ID.
- An **analyzer framework**: the per-connection analyzer protocol, a
  registry, and **content-based dynamic protocol detection**.
- **App-layer analyzers**: HTTP/1.x, DNS transaction correlation, TLS, SSH
  (and the seam for SMTP/FTP/QUIC later).
- **File carving**: streaming reassembly + hashing + MIME sniff.
- A **neutral, SwiftPacket-free event model** (the `Flow`, `Transaction`,
  `FileObject`, `Weird` value types) that downstream consumers match on.
- **Capture-pipeline adapters**: source abstraction, userspace BPF, defrag,
  capture-loss stats — all preserving the `CapturedPacket` shape.

### Out of scope (stays in SwiftBeat, or an optional companion)
- Detection **rules/signatures** (Suricata-style engine) and the **policy
  language** — these are the application.
- **Log schemas / rendering** — Zeek TSV (`conn.log`, `files.log`), Suricata
  EVE JSON, `fast.log`. SwiftFlow emits neutral typed events; an *optional*
  `SwiftFlowZeek` / `SwiftFlowEVE` companion module can render standard
  schemas, but the core stays render-agnostic.
- **CLI**.

### Pushed *down* into SwiftPacket (prerequisites — see §6)
Pure functions of bytes that SwiftFlow will consume: checksum validation,
stateless HTTP/SSH frame decoders, JA4/HASSH fingerprint functions,
Community ID over `ConnectionKey`, MIME sniffing. Where SwiftPacket won't
take them, SwiftFlow hosts them, but they should be *stateless* and factored
so they can migrate down later.

---

## 3. Design principles (each one is a lesson learned)

1. **Value types + injected clocks → determinism.** Every SwiftBeat
   collector/tracker (`ConnectionTracker`, `DNSTransactionTracker`,
   `TCPReassembler`, `FlowTracker`) is a pure value type driven by injected
   `Duration`/`Date`. This is *the* reason the whole engine is testable
   against in-memory pcap fixtures with no privileges and no wall-clock
   flakiness. **Non-negotiable for SwiftFlow.** Reference types only for
   the capture-task-owned sinks, and only `@unchecked Sendable` with a
   documented single-serial-task invariant (as `AlertCollector` /
   `LogSet` do).

2. **Decode once, hand out views.** SwiftBeat's analysis loop decodes each
   packet **4–5 times** — `connectionPacket`, `packetInspection`,
   `DNSSample`, `packetWeirds`, and `TCPSegment` each call
   `captured.decoded(...)` independently. `StackDecoder` (≈2× faster,
   allocation-free) went *unadopted* purely because there was no ergonomic
   "decode once into a reusable stack, then query typed slots" front door.
   SwiftFlow's central primitive is a **`DecodedSession`** that decodes a
   `CapturedPacket` once (via `StackDecoder`) and exposes L2/L3/L4 + payload
   views to every consumer. This is both the biggest perf win available and
   a correctness win (today each accessor independently re-extracts
   addresses/ports — a chance to disagree).

3. **One isolation seam to SwiftPacket.** SwiftBeat's `SwiftPacketBridge.swift`
   is literally commented *"the ONLY file allowed to call SwiftPacket APIs
   not exercised elsewhere"* — and it absorbed the entire 0.2.0 update with
   **zero changes** to the rest of the codebase. SwiftFlow keeps exactly one
   bridge module; upstream churn breaks there and nowhere else.

4. **Neutral value types at the boundary.** SwiftBeat's `TransactionEvent`,
   `PacketInspection`, `FileInfo`, `ConnectionRecord` carry **no SwiftPacket
   types**, so `SwiftBeatDetect` never imports the capture stack. SwiftFlow's
   public events (`Flow`, `Transaction`, `FileObject`, `Weird`) must be
   equally SwiftPacket-free so consumers don't inherit the dependency.

5. **Event model, not delivery model.** Analyzers want
   `opened`/`data(dir,bytes)`/`gap(dir,n)`/`closed(reason)` — the shape
   SwiftBeat's `ConnectionStreamEvent` uses. SwiftPacket's `[TCPSegmentDelivery]`
   is a lower primitive. SwiftFlow's reassembler emits the event model
   natively; the delivery form is an internal detail.

6. **Bound every stateful structure.** Repeatedly relearned: HTTP body
   inspect cap (4 KiB), DNS pending timeout, reassembly byte/gap caps,
   flowbit/dataset stores, and the Phase 33 policy-table eviction. Make
   "what bounds this, and how does it expire?" a required field of every
   stateful type's design. Provide time-based *and* size-based bounds.

7. **Content-based dispatch is a first-class feature, not a bolt-on.** The
   Phase 31 DPD pattern (`matchesContent` default-false, registry buffers
   the first client bytes and matches) generalizes cleanly. Bake it into the
   analyzer registry from day one rather than retrofitting port-only
   dispatch.

8. **Two clocks, made explicit.** SwiftBeat threads packet timestamps
   (offsets from capture start, for replay determinism) *and* wall-clock
   `Date` (for logs). The `origin`/`offset` bookkeeping in `AnalysisEngine`
   was fiddly and easy to get subtly wrong. SwiftFlow provides a single
   `CaptureClock` abstraction that yields both a monotonic capture offset
   and the packet wall-clock, so consumers never re-derive it.

9. **Adapters preserve `CapturedPacket`.** The IP defragmenter returns a
   `Packet`, forcing SwiftBeat to synthesize fake Ethernet frames
   (`syntheticCapture`) to re-enter the `PacketSource` pipeline. Every
   SwiftFlow pipeline stage (defrag, filter, reassembly-tap) is a
   `PacketSource`→`PacketSource` adapter that keeps the `CapturedPacket`
   shape, so stages compose without re-framing.

10. **Swift 6 complete concurrency, Linux-clean, from commit one.** Match
    SwiftBeat/SwiftPacket: `swiftLanguageModes: [.v6]`, `Sendable`
    everywhere, crypto behind `#if canImport(CryptoKit)/Crypto`, C interop
    (`inet_pton`, sockets) behind `#if canImport(Glibc)/Darwin`, CI on both
    macOS and a `swift:6.0` Linux container. SwiftBeat proved this is cheap
    if done up front and painful to retrofit.

---

## 4. Modules to implement (the technology)

Each module lists **what**, **why (SwiftBeat evidence)**, and an **API
sketch**. Types shown are illustrative.

### 4.1 `DecodedSession` — decode-once core
- **What:** wraps a `CapturedPacket`, decodes it once via `StackDecoder`
  into concrete slots, exposes `link`/`ipv4`/`ipv6`/`tcp`/`udp`/`icmp` +
  `ipProtocol`, `transportPayload`, `l4Flags`, `ttl`, and a lazy fallback to
  the boxed registry for overflow layers.
- **Why:** replaces the 4–5× per-packet decode; unblocks `StackDecoder`
  adoption (SwiftBeat benched it at 1.96× but couldn't adopt it).
- **Sketch:**
  ```swift
  public struct DecodedSession: ~Copyable {           // or a reused buffer
      init(_ captured: CapturedPacket, using: DecoderRegistry)
      var ipProtocol: IPProtocol? { get }
      var transport: TransportView? { get }            // ports, flags, payload
      var networkFlowKey: FlowKey? { get }             // canonical 5-tuple
      var weirds: [Weird] { get }                      // checksum/decode anomalies
  }
  ```

### 4.2 `IPDefragmenter` adapter + `TCPReassembler` — reassembly
- **What:** an IP-defrag `PacketSource` adapter (round-trips `CapturedPacket`),
  and a TCP reassembler emitting the **event model** per connection/direction
  with 32-bit wraparound, overlap policy, gap reporting, FIN/RST teardown,
  and byte/gap/time caps.
- **Why:** SwiftBeat has all of this (`TCPReassembler`, `TCPStream`,
  `TCPSegment`) and SwiftPacket duplicated it; unify here. Fixes the
  `syntheticCapture` re-framing hack.
- **Decision:** consolidate — SwiftFlow owns the *stateful stream layer*; it
  may use SwiftPacket's `TCPReassembler` internally **iff** that reassembler
  is slimmed to a primitive and SwiftFlow layers the event model on top.
  Otherwise SwiftFlow owns reassembly outright and SwiftPacket drops its
  version. (See §11 open decisions.)

### 4.3 `FlowTable` / `ConnectionTracker` — flow tracking
- **What:** bidirectional 5-tuple table; TCP state machine → Zeek
  `conn_state`; history string; per-direction byte/packet/IP-byte counts;
  service attribution; idle + capture-end expiry; **Community ID** stamped
  at record time; ICMP folded to one flow with type/code in the port slots.
- **Why:** SwiftBeat's `ConnectionTracker` is verbatim generic NIDS
  infrastructure. Community ID (Phase 32) and ICMP semantics (Phase 19) are
  correctness details worth centralizing.
- **Sketch:**
  ```swift
  public struct FlowTable {
      public mutating func observe(_ p: FlowPacket) -> [Flow]   // expired/closed
      public mutating func flush() -> [Flow]
      public var configuration: Configuration                   // timeouts, caps
  }
  ```

### 4.4 `AnalyzerRegistry` + `ProtocolAnalyzer` — analyzer framework
- **What:** the per-connection analyzer protocol (`init(connection:)`,
  `handle(event:at:) -> [Transaction]`), a registry with **port dispatch +
  content-based DPD** (`matchesContent`, first-client-bytes buffering), and
  analyzer lifecycle/retirement.
- **Why:** SwiftBeat's `AnalyzerRegistry` + Phase 31 DPD, lifted directly.
- **Sketch:**
  ```swift
  public protocol ProtocolAnalyzer: Sendable {
      static var defaultPorts: [UInt16] { get }
      static func matchesContent(_ data: Data) -> Bool          // default false
      init(connection: ConnectionID)
      mutating func handle(_ e: StreamEvent, at now: Duration) -> [Transaction]
  }
  ```

### 4.5 App-layer analyzers
- **HTTP/1.x:** request/response framing (RFC 7230 body framing, chunked TE),
  FIFO pipelining correlation, header/cookie/body buffers with a bounded
  inspect depth, and full-body streaming to the file carver. *(Lesson: body
  framing is fiddly and generic; SwiftBeat's `HTTPDirectionParser` is the
  reference. The stateless framer could sink into SwiftPacket; the
  correlation stays here.)*
- **DNS transactions:** query↔response correlation by (bidirectional 5-tuple,
  txid), latency, `.unanswered`/`.unmatched`, structured answers. From
  SwiftBeat's `DNSTransactionTracker`.
- **TLS:** consume SwiftPacket's `TLS` decoder + `TLSStreamAssembler`;
  surface SNI/ALPN/version/cipher, JA3/JA3S (+ **JA4** once available), and
  the certificate chain to x509.
- **SSH:** banner + KEXINIT parsing → versions + **HASSH/HASSHServer**.
  From SwiftBeat's `SSHConnectionAnalyzer`. *(HASSH/JA4SSH are pure functions
  of the KEXINIT bytes — candidates to migrate into SwiftPacket.)*
- **Seam for more:** SMTP, FTP, QUIC (needs UDP-side reassembly), MySQL/PG.

### 4.6 `FileCarver` — files framework
- **What:** streaming body reassembly with a running SHA-256/MD5 digest
  (`FileHasher`), a bounded prefix for **MIME sniffing** (magic numbers),
  size accounting past the inspect cap, and a `FileObject` event. Optional
  `filestore`-style disk extraction. Both directions (download + upload).
- **Why:** SwiftBeat Phase 30 (responses only; uploads deferred). The
  streaming-hash-past-the-inspect-cap pattern is the key correctness point.

### 4.7 Fingerprints + Community ID + MIME (stateless helpers)
- **What:** JA3/JA3S (from SwiftPacket), **JA4 family**, **HASSH**,
  **Community ID v1** (with correct ICMP special-casing SwiftBeat skipped),
  MIME sniffer.
- **Why:** pure functions of bytes/tuples — ideally in SwiftPacket (§6), but
  SwiftFlow hosts them until then, factored to migrate cleanly.

### 4.8 `Weird` / anomaly hooks
- **What:** decode-failure, bad-checksum (IPv4 now; TCP/UDP once SwiftPacket
  exposes validation), and reassembly-gap anomalies surfaced as `Weird`
  events — computed *inside* `DecodedSession`/reassembler (no extra decode).
- **Why:** SwiftBeat Phase 29 paid for a *separate* `packetWeirds` decode;
  folding it into the shared session removes that cost.

### 4.9 Capture pipeline
- **What:** re-export/compose SwiftPacket's `PacketSource`, userspace
  `BPFProgram`, capture-loss stats, and container detection (pcap vs pcapng,
  link types) as composable `PacketSource` adapters; a `CaptureClock` (§3.8).
- **Why:** SwiftBeat's `openFileSource`/`defragmented`/filter wiring is
  generic plumbing every monitor repeats.

---

## 5. Public event model (the neutral surface)

One SwiftPacket-free enum consumers subscribe to (mirrors SwiftBeat's
`NetworkEvent`, broadened):

```swift
public enum FlowEvent: Sendable {
    case packet(PacketSummary)        // decoded 5-tuple + flags + payload view
    case flow(Flow)                   // completed/expired connection (+ communityID)
    case transaction(Transaction)     // http/dns/tls/ssh/… , carries buffers, file, certs
    case file(FileObject)             // carved file: hashes, mime, size, fuid
    case weird(Weird)                 // anomaly
}
```

`Transaction` subsumes SwiftBeat's `TransactionEvent` (type, 5-tuple, timing,
status, named buffers, optional `file`/`certificates`/`dnsAnswers`). Keeping
this stable is what lets SwiftBeat's detection engine and log renderers stay
unchanged across SwiftFlow versions.

---

## 6. Prerequisite changes in SwiftPacket

SwiftFlow is best if these land in SwiftPacket first (each is a *pure
function of bytes*, so it belongs at the decode layer):

1. **Checksum validation** — `IPv4.isChecksumValid`, `TCP.isChecksumValid`,
   `UDP.isChecksumValid` (the library already assembles pseudo-headers for
   serialization). Unblocks TCP/UDP `Weird`s that SwiftBeat had to defer.
2. **Decode-once ergonomics** — a stable `StackDecoder` → reusable
   `DecodedStack` API that SwiftFlow's `DecodedSession` can wrap without
   re-boxing.
3. **Stateless app-layer framers** — HTTP message framing and SSH
   banner/KEXINIT as pure decoders (SwiftFlow adds the stateful correlation).
4. **Fingerprints** — JA4 family + HASSH functions; `ConnectionKey.communityID(seed:)`.
5. **Defrag round-trip** — `IPDefragmenter` (or an adapter) yielding
   `CapturedPacket`, not just `Packet`.
6. **Typed address round-trips** — `IPv6Address(string:)` / `.bytes` so
   consumers stop stringifying then re-parsing with `inet_pton`.

Where SwiftPacket declines an item, SwiftFlow implements it in a
clearly-marked "candidate to migrate down" file.

---

## 7. Phased implementation plan

Small, independently-testable phases, each green before the next — the
cadence that worked for SwiftBeat's 33 phases.

- **F0 — Bootstrap.** Package, Swift 6 mode, macOS+Linux CI, SwiftPacket
  dependency, one bridge module, pcap-fixture test harness (port SwiftBeat's
  `PcapFixture`). *Deliverable:* linkage smoke test.
- **F1 — DecodedSession.** Decode-once over `StackDecoder`; 5-tuple/flags/
  payload/ttl views; in-session checksum + decode-failure `Weird`s.
  *Test:* parity with `Packet.decode` on a fuzz corpus; ≥1.8× throughput.
- **F2 — Defrag + TCP reassembly.** `PacketSource` defrag adapter (round-trips
  `CapturedPacket`); reassembler with the event model, wraparound, overlap,
  gaps, teardown, caps. *Test:* port SwiftBeat's reassembly + defrag suites.
- **F3 — Flow table.** State machine, `conn_state`, history, accounting,
  expiry, Community ID, ICMP folding. *Test:* Community ID canonical vector;
  conn-state transitions; ICMP echo folds to one flow.
- **F4 — Analyzer framework + DPD.** Registry, `ProtocolAnalyzer`,
  content dispatch. *Test:* off-port HTTP/TLS/SSH detection; unknown content
  ignored.
- **F5 — HTTP + DNS + TLS + SSH analyzers.** Port SwiftBeat's, on the new
  session/reassembler. *Test:* the existing analyzer suites, unchanged
  assertions.
- **F6 — File carver.** Streaming hash + MIME + `FileObject`; both directions.
  *Test:* full-body-hash-past-inspect-cap; chunked; magic numbers.
- **F7 — Event model + neutral facade.** `FlowEvent`, the one-pass engine
  (SwiftBeat's `AnalysisEngine`, generalized) publishing to a bus.
  *Test:* one pass emits packet/flow/transaction/file/weird correctly.
- **F8 — Capture pipeline + clock.** Source adapters, userspace BPF, stats,
  `CaptureClock`. *Test:* pcapng/SLL input; filter-in-userspace; drop stats.
- **F9 — Optional renderers.** `SwiftFlowZeek` (conn/http/dns/ssl/x509/ssh/
  files/weird TSV) and `SwiftFlowEVE` companions, so SwiftFlow is useful
  standalone without pulling render logic into the core.

---

## 8. SwiftBeat migration plan

Incremental, non-breaking — the bridge pattern makes this safe:

1. **Adopt behind the bridge.** Add SwiftFlow as a dependency; reimplement
   `SwiftBeatCore`'s `AnalysisEngine`/reassembler/trackers as thin wrappers
   over SwiftFlow, keeping `SwiftBeatCore`'s public value types
   (`TransactionEvent`, `PacketInspection`, `ConnectionRecord`, …) as the
   stable surface `SwiftBeatDetect` and the log renderers already consume.
2. **Delete the duplicates.** Remove SwiftBeat's `TCPReassembler`/`TCPStream`/
   `TCPSegment`/`ConnectionTracker`/`AnalyzerRegistry`/`ByteScanner`/
   `FileHasher`/`MIMESniffer`/`CommunityID`/analyzers once tests pass on the
   SwiftFlow-backed path.
3. **Keep in SwiftBeat:** detection engine, policy language, log/EVE schemas,
   CLI — the actual application. `SwiftBeatDetect` should compile unchanged
   because it never imported the capture stack (principle §3.4).
4. **Regression gate:** the existing 306 tests are the acceptance suite;
   SwiftBeat's behavior must not move.

Net effect: `SwiftBeatCore` shrinks to log schemas + the bridge; the generic
engine lives in SwiftFlow.

---

## 9. Lessons learned — explicit checklist

Distilled from phases 0–33 so they're not re-learned:

- **Determinism via injected clocks + value types** is the foundation; do it
  first, everywhere. (Every SwiftBeat tracker.)
- **Decode once.** 4–5× redundant decoding was the standing performance
  ceiling and a latent inconsistency source.
- **One bridge to the layer below.** It absorbed the entire SwiftPacket
  0.2.0 update with zero downstream edits.
- **Neutral value types at every layer boundary** keep upper layers from
  inheriting lower dependencies (`SwiftBeatDetect` never imports SwiftPacket).
- **Bound and expire every stateful structure**; make it a design field, not
  an afterthought (Phase 33 retrofitted policy-table expiry).
- **Content-based protocol detection** is worth building in from the start.
- **Defer the untestable, loudly.** SwiftBeat deferred `byte_test`, `xbits`,
  AF_PACKET fanout, TCP/UDP checksum weirds — each with a documented reason —
  rather than shipping unverifiable code. SwiftFlow should keep that
  discipline (e.g. don't ship a Linux-only capture backend the dev host
  can't compile-check).
- **Swift 6 + Linux from commit one** is cheap early, expensive to retrofit.
- **pcap fixtures built in memory** (byte-assembled frames, valid checksums)
  give privilege-free, deterministic end-to-end tests — port the harness.
- **Two clocks** (capture offset + wall clock) need one explicit abstraction.
- **Pure-function helpers** (fingerprints, Community ID, MIME, checksum
  validation) want to live as low as possible; keep them factored to migrate
  into SwiftPacket.

---

## 10. Testing & tooling

- **In-memory pcap fixtures** (port `PcapFixture`): byte-assembled frames
  with valid checksums, deterministic, privilege-free.
- **Golden vectors** for the standardized outputs: Community ID spec vector,
  JA3/JA4/HASSH against reference implementations, X.509 fingerprints against
  OpenSSL (SwiftPacket already does this).
- **Fuzz/parity:** `DecodedSession` vs `Packet.decode` on a fuzz corpus;
  reassembler against out-of-order/overlap/wraparound generators.
- **Cross-tool interop:** emit conn/EVE and diff Community IDs against Zeek/
  Suricata on the same pcap.
- **CI:** macOS + `swift:6.0` Linux, as SwiftBeat/SwiftPacket already run.

---

## 11. Open decisions

1. **Reassembler ownership.** Adopt SwiftPacket's `TCPReassembler` under
   SwiftFlow's event model, or own reassembly and have SwiftPacket slim its
   version to a primitive? *Recommendation:* SwiftFlow owns the stateful
   stream layer; propose SwiftPacket keep only the low-level delivery
   primitive so there's exactly one reassembler in the graph.
2. **Where fingerprints/Community ID/MIME live.** Prefer SwiftPacket (pure
   functions); host in SwiftFlow only until upstreamed.
3. **`~Copyable` `DecodedSession` vs a reused buffer.** Measure; the goal is
   zero per-packet allocation on the hot path.
4. **Renderers in-core vs companion.** Keep them a companion module so the
   core stays schema-agnostic (SwiftFlow shouldn't know what `conn.log`
   looks like).
5. **Versioning.** Track SwiftPacket `main` until it tags `0.2.0`, then pin
   `exact:` — the same policy SwiftBeat follows today.

---

## 12. Packaging

- Products: `SwiftFlow` (core), optional `SwiftFlowZeek` / `SwiftFlowEVE`
  (renderers).
- Dependencies: `SwiftPacket`, `swift-crypto` (Linux only, conditional).
- Platforms: macOS 13+, Linux (Swift 6). No libpcap requirement beyond what
  SwiftPacket already imposes.
- License: match SwiftPacket/SwiftBeat (BSD 3-Clause).
