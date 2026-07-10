// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "SwiftFlow",
    platforms: [
        // Match SwiftPacket's floor: macOS 13 gives us modern Swift
        // Concurrency and Swift Testing without back-deployment work.
        .macOS(.v13)
    ],
    products: [
        // The stateful monitoring layer: decode-once sessions, IP defrag,
        // TCP stream reassembly, flow tracking, analyzers, the event bus.
        .library(name: "SwiftFlow", targets: ["SwiftFlow"]),
        // Optional renderer companions, so SwiftFlow is useful standalone
        // without pulling schema knowledge into the core: Zeek-style TSV
        // logs and Suricata EVE JSON.
        .library(name: "SwiftFlowZeek", targets: ["SwiftFlowZeek"]),
        .library(name: "SwiftFlowEVE", targets: ["SwiftFlowEVE"]),
        // Throughput evidence for the decode-once claim (F1): DecodedSession
        // vs. per-consumer Packet.decode on in-memory fixture frames.
        .executable(name: "swiftflow-bench", targets: ["swiftflow-bench"]),
    ],
    dependencies: [
        // SwiftPacket's 0.2.0-dev work (StackDecoder slots, checksum
        // validation, fingerprints, the CapturedPacket defrag round-trip)
        // lives on its gopacket-parity branch; upstream main was reset to
        // the pre-0.2.0 initial build. Track the branch until a 0.2.0 tag
        // exists, then pin it:
        //   .package(url: "https://github.com/descendency/SwiftPacket.git", exact: "0.2.0")
        .package(url: "https://github.com/descendency/SwiftPacket.git", branch: "gopacket-parity"),
        // Community ID hashes with SHA-1. Apple platforms use the system
        // CryptoKit; Linux gets the same API from swift-crypto under
        // `import Crypto` — the split SwiftPacket and SwiftBeat already use.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(
            name: "SwiftFlow",
            dependencies: [
                .product(name: "SwiftPacket", package: "SwiftPacket"),
                .product(
                    name: "Crypto", package: "swift-crypto",
                    condition: .when(platforms: [.linux])),
            ]
        ),
        // Renderers consume only SwiftFlow's neutral event types — they
        // never import SwiftPacket, proving the boundary holds.
        .target(name: "SwiftFlowZeek", dependencies: ["SwiftFlow"]),
        .target(name: "SwiftFlowEVE", dependencies: ["SwiftFlow"]),
        .executableTarget(
            name: "swiftflow-bench",
            dependencies: [
                "SwiftFlow",
                .product(name: "SwiftPacket", package: "SwiftPacket"),
            ]
        ),
        // Tests use Swift Testing (@Test / #expect), matching SwiftPacket and
        // SwiftBeat. SwiftPacket is declared explicitly because the fixture
        // harness and linkage smoke tests import it directly.
        .testTarget(
            name: "SwiftFlowTests",
            dependencies: [
                "SwiftFlow",
                "SwiftFlowZeek",
                "SwiftFlowEVE",
                .product(name: "SwiftPacket", package: "SwiftPacket"),
            ]
        ),
    ],
    // Swift 6 language mode: complete concurrency checking is on by default,
    // so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
