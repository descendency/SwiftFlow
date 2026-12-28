import Foundation

// swift run -c release swiftflow-bench stages [--json] [--workload NAME] [--rounds N]
// swift run -c release swiftflow-bench fingerprint
// swift run -c release swiftflow-bench decode [iterations]
let arguments = Array(CommandLine.arguments.dropFirst())

switch arguments.first {
case "stages":
    func value(after flag: String) -> String? {
        arguments.firstIndex(of: flag).flatMap { index in
            index + 1 < arguments.count ? arguments[index + 1] : nil
        }
    }
    try await benchmarkStages(
        only: value(after: "--workload"),
        rounds: value(after: "--rounds").flatMap(Int.init) ?? 7,
        json: arguments.contains("--json"))
case "fingerprint":
    try await fingerprintOutput()
case nil, "decode":
    compareDecoding(iterations: arguments.dropFirst().first.flatMap(Int.init) ?? 100_000)
case let first?:
    if let iterations = Int(first) {
        compareDecoding(iterations: iterations)  // the original command line
    } else {
        print("usage: swiftflow-bench stages [--json] [--workload NAME] [--rounds N]")
        print("       swiftflow-bench fingerprint")
        print("       swiftflow-bench decode [iterations]")
    }
}
