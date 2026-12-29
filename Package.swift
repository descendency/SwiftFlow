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
        // Umbrella library re-exporting SwiftFlowCore + SwiftFlowCapture for
        // full backwards compatibility (`import SwiftFlow`).
        .library(name: "SwiftFlow", targets: ["SwiftFlow"]),
        // C-free, zero-libpcap stateful monitoring core: decode-once sessions,
        // synchronous IP defrag, TCP stream reassembly, flow tracking,
        // analyzers, offline TLS decryption, and the event bus.
        .library(name: "SwiftFlowCore", targets: ["SwiftFlowCore"]),
        // Capture I/O bridge (libpcap, live interfaces, kernel stats, and
        // multi-link userspace BPF filtering) layered over SwiftFlowCore.
        .library(name: "SwiftFlowCapture", targets: ["SwiftFlowCapture"]),
        // Optional renderer companions consuming only SwiftFlowCore's neutral
        // event types (zero SwiftPacket / zero libpcap dependencies).
        .library(name: "SwiftFlowZeek", targets: ["SwiftFlowZeek"]),
        .library(name: "SwiftFlowEVE", targets: ["SwiftFlowEVE"]),
        // Times each pipeline stage alone (`stages`), and DecodedSession
        // against per-consumer Packet.decode (`decode`).
        .executable(name: "swiftflow-bench", targets: ["swiftflow-bench"]),
    ],
    dependencies: [
        // SwiftPacket 0.6.0: modular SwiftPacketCore (C-free),
        // SwiftPacketReassembly, and SwiftPacketCapture (libpcap/BPF).
        .package(url: "https://github.com/descendency/SwiftPacket.git", from: "0.6.0"),
        // Hashing/crypto on Linux (Apple platforms use CryptoKit).
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(
            name: "SwiftFlowCore",
            dependencies: [
                .product(name: "SwiftPacketCore", package: "SwiftPacket"),
                .product(name: "SwiftPacketReassembly", package: "SwiftPacket"),
                .product(
                    name: "Crypto", package: "swift-crypto",
                    condition: .when(platforms: [.linux])),
            ]
        ),
        .target(
            name: "SwiftFlowCapture",
            dependencies: [
                "SwiftFlowCore",
                .product(name: "SwiftPacketCore", package: "SwiftPacket"),
                .product(name: "SwiftPacketCapture", package: "SwiftPacket"),
            ]
        ),
        .target(
            name: "SwiftFlow",
            dependencies: [
                "SwiftFlowCore",
                "SwiftFlowCapture",
            ]
        ),
        // Renderers consume only SwiftFlowCore's neutral event types — they
        // never import SwiftPacket or libpcap, proving the boundary holds.
        .target(name: "SwiftFlowZeek", dependencies: ["SwiftFlowCore"]),
        .target(name: "SwiftFlowEVE", dependencies: ["SwiftFlowCore"]),
        .executableTarget(
            name: "swiftflow-bench",
            dependencies: [
                "SwiftFlowCore",
                "SwiftFlowCapture",
                "SwiftFlowZeek",
                "SwiftFlowEVE",
                .product(name: "SwiftPacketCore", package: "SwiftPacket"),
            ]
        ),
        // Tests use Swift Testing (@Test / #expect), matching SwiftPacket and
        // SwiftBeat.
        .testTarget(
            name: "SwiftFlowTests",
            dependencies: [
                "SwiftFlow",
                "SwiftFlowCore",
                "SwiftFlowCapture",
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
