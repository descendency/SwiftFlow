// The `SwiftFlow` umbrella module. Re-exports both `SwiftFlowCore` (pure Swift,
// zero libpcap/C dependencies) and `SwiftFlowCapture` (libpcap/BPF bridge and
// userspace filter stage) so `import SwiftFlow` keeps the exact API surface
// callers expect.
//
// Consumers that only need offline pcap/pcapng analysis, flow tracking, TCP
// reassembly, and protocol analyzers without linking `libpcap` can depend
// directly on the `SwiftFlowCore` product instead.
@_exported import SwiftFlowCapture
@_exported import SwiftFlowCore
