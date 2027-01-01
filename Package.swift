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
        // Times each pipeline stage alone (`stages`), and DecodedSession
        // against per-consumer Packet.decode (`decode`).
        .executable(name: "swiftflow-bench", targets: ["swiftflow-bench"]),
    ],
    dependencies: [
        // SwiftPacket 0.10.2: modular SwiftPacketCore (C-free),
        // SwiftPacketReassembly, and SwiftPacketCapture (libpcap/BPF).
        .package(url: "https://github.com/descendency/SwiftPacket.git", from: "0.10.2"),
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
        .executableTarget(
            name: "swiftflow-bench",
            dependencies: [
                "SwiftFlowCore",
                "SwiftFlowCapture",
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
                .product(name: "SwiftPacket", package: "SwiftPacket"),
                .product(name: "SwiftPacketCore", package: "SwiftPacket"),
                .product(name: "SwiftPacketReassembly", package: "SwiftPacket"),
            ],
            resources: [.copy("Fixtures")]
        ),
    ],
    // Swift 6 language mode: complete concurrency checking is on by default,
    // so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
