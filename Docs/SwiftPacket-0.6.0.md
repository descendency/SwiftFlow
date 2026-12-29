# SwiftFlow performance with SwiftPacket 0.6.0

SwiftFlow used **1.5% less engine time per packet** across 11 synthetic workloads after upgrading from SwiftPacket 0.5.6. The clearest improvements were SSH (2.9%) and TLS (2.2%). Both were faster in every pair. Mixed traffic took 2.2% less time, equivalent to about 611,000 packets/s compared with 598,000 before.

Redis took 0.8% longer at the median, but individual pairs ranged from 0.4% faster to 1.7% slower. Bulk HTTP split evenly. The 100,000-flow median barely changed, with paired results ranging from 12.3% faster to 8.8% slower. The data does not establish a capacity gain for large flow tables.

All 335 tests passed on macOS. Across 274,225 events, all 11 workloads matched on event counts and normalized Zeek and EVE output hashes. Linux was not tested.

## Engine results

| Workload | 0.5.6 (ns/pkt) | 0.6.0 (ns/pkt) | Change | Faster pairs |
|---|---:|---:|---:|---:|
| SSH | 820.5 | 796.4 | -2.9% | 6/6 |
| Expiry burst | 2,444.6 | 2,377.4 | -2.7% | 6/6 |
| HTTP over IPv6 | 2,009.4 | 1,963.0 | -2.3% | 5/6 |
| Mixed | 1,672.2 | 1,635.4 | -2.2% | 5/6 |
| TLS | 1,230.0 | 1,202.9 | -2.2% | 6/6 |
| Small HTTP | 1,984.2 | 1,945.4 | -2.0% | 6/6 |
| SYN flood | 1,730.5 | 1,705.1 | -1.5% | 6/6 |
| DNS | 1,740.4 | 1,727.8 | -0.7% | 4/6 |
| Bulk HTTP | 2,759.9 | 2,755.1 | -0.2% | 3/6 |
| 100,000 flows | 1,178.3 | 1,178.1 | 0.0% | 2/6 |
| Redis | 1,007.8 | 1,016.1 | +0.8% | 2/6 |

## Where time fell

The largest consistent stage change for SSH was in the protocol analyzers. For TLS and mixed traffic it was in packet decoding. The table shows both runs in nanoseconds per packet so the variation is visible.

| Traffic and stage | 0.5.6 medians | 0.6.0 medians |
|---|---:|---:|
| SSH protocol analyzers | 221.4, 215.9 | 203.6, 201.0 |
| TLS decode | 317.2, 303.6 | 304.3, 286.4 |
| Mixed decode | 280.8, 280.9 | 259.8, 248.5 |

For each workload, the separate `stages --json --rounds 7 --workload NAME` runs used 0.5.6, 0.6.0, 0.6.0, then 0.5.6. Each stage receives precomputed input. Its isolated timing can help explain the engine results, but adding stages together would omit event delivery and other engine work.

## How to interpret the measurements

Each row compares median engine time per packet across six runs per build. Negative changes mean less time. The last column counts pairs where 0.6.0 finished faster. The summary gives each workload equal weight using the geometric mean of the 11 time ratios. A deployment with a different traffic mix may see a different result.

The [benchmark](../Sources/swiftflow-bench/StageBenchmarks.swift) feeds prebuilt [synthetic packets](../Sources/swiftflow-bench/Traffic.swift) into SwiftFlow’s existing FlowEngine. Packet events are disabled. HTTP, TLS, SSH and Redis analyzers are registered. The timing excludes packet generation, live capture, file I/O and output rendering. It does not measure SwiftPacket’s optional parallel pipeline, peak memory or tail latency.

## Reproduction

Measured on 29 December 2026 with an Apple M4 Pro, macOS 27.4 and Apple Swift 6.4. Both release builds used SwiftFlow 0.9.0 (`0007ef5`) with identical Swift sources. Only SwiftPacket changed, from `1f93cab` to `f27f367`. Swift Crypto stayed at 3.15.1 and Swift ASN.1 at 1.7.1.

1. Build once with each manifest and lockfile using `swift build -c release --product swiftflow-bench --force-resolved-versions`. Save each executable separately.
2. Run each executable with `fingerprint` and compare the results. This step normalizes random flow and file identifiers before hashing Zeek and EVE lines.
3. Run `engine 0.35` six times per executable, one process at a time. Start with 0.5.6 in odd pairs and 0.6.0 in even pairs. The harness reports the fastest complete pass per workload in each window. A pass can exceed 350 ms.
4. Use the [raw measurements](SwiftPacket-0.6.0.csv) to calculate each percentage as 100 × (new median / old median − 1). Percentages use unrounded medians.

These are best-pass timings on a Mac with other processes running. Background activity and scheduling can affect small differences.

The local Command Line Tools installation required an explicit Swift Testing plugin path and a temporary build directory to avoid Finder metadata during code signing. The passing test command was

```sh
swift test --scratch-path "$(mktemp -d)" --force-resolved-versions \
  -Xswiftc -plugin-path -Xswiftc /Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing
```
