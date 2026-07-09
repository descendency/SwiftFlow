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
        // TCP stream reassembly, flow tracking, Community ID.
        .library(name: "SwiftFlow", targets: ["SwiftFlow"]),
        // Throughput evidence for the decode-once claim (F1): DecodedSession
        // vs. per-consumer Packet.decode on in-memory fixture frames.
        .executable(name: "swiftflow-bench", targets: ["swiftflow-bench"]),
    ],
    dependencies: [
        // SwiftFlow builds against SwiftPacket 0.2.0-dev APIs (StackDecoder
        // slots, checksum validation, the CapturedPacket defrag round-trip)
        // that exist only in the local working copy so far. Once SwiftPacket
        // tags 0.2.0, switch to the same policy SwiftBeat uses:
        //   .package(url: "https://github.com/descendency/SwiftPacket.git", exact: "0.2.0")
        .package(path: "../SwiftPacket"),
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
                .product(name: "SwiftPacket", package: "SwiftPacket"),
            ]
        ),
    ],
    // Swift 6 language mode: complete concurrency checking is on by default,
    // so data races are compile-time errors.
    swiftLanguageModes: [.v6]
)
