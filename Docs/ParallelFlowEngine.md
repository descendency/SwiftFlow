# SwiftFlow parallel engine performance

With a subscriber counting events, **four workers delivered 1.84× serial throughput** across 11 workloads, equivalent to 46% less wall time per packet. Two workers delivered 1.35×. Four workers beat serial in all 44 paired observations, with gains ranging from 1.24× for SYN floods to 2.32× for HTTP over IPv6.

For mixed traffic, throughput rose from about 606,000 to 1.34 million packets per second. Use four workers as a starting point for offline replay with many independent host pairs. Serial remains the default for workloads that depend on global timeout order, and the benchmark does not measure rendering-heavy subscribers.

All 339 tests passed on macOS. Linux was not tested.

## With ordered delivery to one counting subscriber

Times are nanoseconds per packet. Lower is better. Speedup and wins compare each worker count with serial.

| Workload | Serial | 2 workers | 4 workers | Speedup (2) | Speedup (4) | Wins (4) |
|---|---:|---:|---:|---:|---:|---:|
| Small HTTP | 1,974.1 | 1,264.9 | 872.1 | 1.56× | 2.26× | 4/4 |
| Bulk HTTP | 2,765.0 | 2,090.4 | 1,579.8 | 1.32× | 1.75× | 4/4 |
| TLS | 1,209.3 | 855.3 | 596.9 | 1.41× | 2.03× | 4/4 |
| DNS | 1,737.7 | 1,317.8 | 957.8 | 1.32× | 1.81× | 4/4 |
| SYN flood | 1,736.8 | 1,511.8 | 1,397.4 | 1.15× | 1.24× | 4/4 |
| SSH | 799.1 | 580.7 | 410.9 | 1.38× | 1.94× | 4/4 |
| Redis | 1,015.3 | 737.8 | 531.7 | 1.38× | 1.91× | 4/4 |
| HTTP over IPv6 | 1,966.7 | 1,277.0 | 847.3 | 1.54× | 2.32× | 4/4 |
| 100,000 flows | 1,181.6 | 1,000.6 | 753.5 | 1.18× | 1.57× | 4/4 |
| Mixed | 1,651.0 | 1,104.1 | 745.4 | 1.50× | 2.21× | 4/4 |
| Expiry burst | 2,458.8 | 1,984.8 | 1,607.5 | 1.24× | 1.53× | 4/4 |

## Without subscribers

The existing engine benchmark uses an empty event bus. This avoids buffering and merging subscriber events. Throughput reached 1.38× with two workers and 1.91× with four. The two series ran separately, so differences between them also include normal variation and changes in host-pair placement.

| Workload | Serial | 2 workers | 4 workers | Speedup (2) | Speedup (4) | Wins (4) |
|---|---:|---:|---:|---:|---:|---:|
| Small HTTP | 1,969.6 | 1,252.1 | 819.7 | 1.57× | 2.40× | 4/4 |
| Bulk HTTP | 2,780.7 | 2,305.2 | 1,640.2 | 1.21× | 1.70× | 4/4 |
| TLS | 1,217.9 | 842.3 | 574.2 | 1.45× | 2.12× | 4/4 |
| DNS | 1,753.9 | 1,262.1 | 867.6 | 1.39× | 2.02× | 4/4 |
| SYN flood | 1,726.0 | 1,478.2 | 1,335.4 | 1.17× | 1.29× | 4/4 |
| SSH | 804.8 | 573.5 | 403.9 | 1.40× | 1.99× | 4/4 |
| Redis | 1,023.8 | 717.6 | 506.0 | 1.43× | 2.02× | 4/4 |
| HTTP over IPv6 | 1,985.3 | 1,238.5 | 822.0 | 1.60× | 2.42× | 4/4 |
| 100,000 flows | 1,210.8 | 949.5 | 730.4 | 1.28× | 1.66× | 4/4 |
| Mixed | 1,667.0 | 1,096.9 | 742.7 | 1.52× | 2.24× | 4/4 |
| Expiry burst | 2,429.4 | 1,900.4 | 1,582.8 | 1.28× | 1.53× | 4/4 |

## What ran

Both paths used SwiftPacket 0.6.0 and the same SwiftFlow release executable. The serial baseline is `FlowEngine.run` on an in-memory packet sequence. The [parallel path](../Sources/SwiftFlowCore/Engine/ParallelFlowEngine.swift) uses SwiftPacket’s decoder and SwiftFlow’s existing tracking and analyzer logic in separate actors. SwiftPacket’s own `ParallelPipeline` reports HTTP, TLS and SSH stream facts. Its callback lacks the packet feed required by SwiftFlow’s DNS tracker and other analyzers, so these measurements use SwiftFlow’s own workers.

Each batch holds up to 2,048 packets. The dispatcher assigns both directions of each host pair to the same worker. Workers process their packet indices in order, then the dispatcher replays those indices to deliver events serially. Only one batch is in flight. One busy pair can limit scaling. Worker-local quotas preserve aggregate table limits but may cause earlier eviction under skew. Independent idle sweeps and EOF ordering can change the timing and order of timeout records. Global active snapshots require the serial path.

## Measurement and reproduction

Apple M4 Pro, macOS 27.4, Apple Swift 6.4, release optimization. The [11 synthetic workloads](../Sources/swiftflow-bench/Traffic.swift) are generated outside the timed region. Packet events and anomaly checks are disabled. The engine tracks flows, pairs DNS messages and runs HTTP, TLS, SSH and Redis analyzers. Timing includes worker startup and EOF flush. It excludes capture I/O, packet generation, rendering and file writes.

Each workload gets a 250 ms window per invocation. The [harness](../Sources/swiftflow-bench/StageBenchmarks.swift) keeps the fastest complete pass, even when one pass exceeds the window. Four rounds alternated serial → two → four workers and the reverse. The counting subscriber series ran first. Each table uses medians in ns/packet. Speedup is serial median divided by parallel median. Wins count rounds where four workers beat serial. Aggregate speedups are geometric means with equal weight for each workload. [Raw measurements](ParallelFlowEngine.csv) include all rounds.

```sh
swift build -c release --product swiftflow-bench --force-resolved-versions
bench=.build/release/swiftflow-bench
"$bench" compare 4
for n in 0 2 4 4 2 0 0 2 4 4 2 0; do
    "$bench" delivery 0.25 "$n"
done
for n in 0 2 4 4 2 0 0 2 4 4 2 0; do
    if [ "$n" = 0 ]; then
        "$bench" engine 0.25
    else
        "$bench" parallel 0.25 "$n"
    fi
done
```

The four-worker comparison matched 528,450 Zeek and EVE lines across all workloads. It retains duplicates, sorts lines and substitutes placeholders for random identifiers within each event. This checks rendered content independently of ordering and ID linkage. Tests separately cover packet order, offsets, transaction and file attribution, partial batches and input errors. These figures do not establish live capture loss, peak memory or latency.
