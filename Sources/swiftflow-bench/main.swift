import Foundation

// swift run -c release swiftflow-bench stages [--json] [--workload NAME] [--rounds N]
// swift run -c release swiftflow-bench loop NAME [seconds]   (for a profiler)
// swift run -c release swiftflow-bench engine [seconds] [NAME]   (to compare builds)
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
case "loop" where arguments.count > 1:
    try await loopEngine(
        arguments[1], seconds: arguments.count > 2 ? Double(arguments[2]) ?? 10 : 10)
case "delivery" where arguments.count >= 3:
    let workers = Int(arguments[2]) ?? 4
    try await timeEngine(
        only: arguments.count > 3 ? arguments[3] : nil,
        seconds: Double(arguments[1]) ?? 1, workers: workers == 0 ? nil : workers, listen: true)
case "parallel" where arguments.count >= 3:
    try await timeEngine(
        only: arguments.count > 3 ? arguments[3] : nil,
        seconds: Double(arguments[1]) ?? 1, workers: Int(arguments[2]) ?? 4)
case "compare":
    try await compareOutput(workers: arguments.dropFirst().first.flatMap(Int.init) ?? 4)
case "engine":
    try await timeEngine(
        only: arguments.count > 2 ? arguments[2] : nil,
        seconds: arguments.count > 1 ? Double(arguments[1]) ?? 1 : 1)
case "fingerprint":
    try await fingerprintOutput()
case nil, "decode":
    compareDecoding(iterations: arguments.dropFirst().first.flatMap(Int.init) ?? 100_000)
case let first?:
    if let iterations = Int(first) {
        compareDecoding(iterations: iterations)  // the original command line
    } else {
        print("usage: swiftflow-bench stages [--json] [--workload NAME] [--rounds N]")
        print("       swiftflow-bench loop NAME [seconds]")
        print("       swiftflow-bench engine [seconds] [NAME]")
        print("       swiftflow-bench delivery SECONDS WORKERS [NAME] (0 for serial)")
        print("       swiftflow-bench parallel SECONDS WORKERS [NAME]")
        print("       swiftflow-bench compare [WORKERS]")
        print("       swiftflow-bench fingerprint")
        print("       swiftflow-bench decode [iterations]")
    }
}
