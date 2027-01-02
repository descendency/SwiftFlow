import Foundation
import SwiftFlowCore

/// Private regression format. Transaction's document encoding deliberately
/// omits analysis buffers, certificates, DNS records and files.
private enum Observation: Encodable {
    case flow(Flow)
    case transaction(Transaction, CaptureTime, buffers: [String: Data],
                     certificates: [CertificateInfo], answers: [DNSAnswer], files: [FileObject])
    case file(FileEvent)
    case weird(Weird)
    case exportedFlow(ExportedFlow)
    case exportedCounters(ExportedCounters)
    case tunnel(TunnelEvent)
}

/// JSON encoding dominates verification. Give each task its own encoder
/// and retire batches in input order so scheduling cannot affect the hash.
struct ObservationEncoder {
    private static let batchSize = 512

    static func forEachBatch(
        _ events: [FlowEvent], ordered: Bool, consume: ([String]) -> Void
    ) async throws {
        // The first occurrence of each random ID determines its name. Assign
        // those names before distributing work, even across batch boundaries.
        let names = ordered ? orderedNames(events) : nil
        let workers = min(8, max(1, ProcessInfo.processInfo.activeProcessorCount))
        let window = workers * batchSize
        for start in stride(from: 0, to: events.count, by: window) {
            let end = min(start + window, events.count)
            try await withThrowingTaskGroup(of: (Int, [String]).self) { group in
                for lower in stride(from: start, to: end, by: batchSize) {
                    let slice = events[lower..<min(lower + batchSize, end)]
                    group.addTask {
                        let encoder = ObservationEncoder()
                        let lines = try slice.map { try encoder.line($0, names: names) }
                        return ((lower - start) / batchSize, lines)
                    }
                }
                // Bound temporary strings to one window, including when a
                // large transaction delays the first batch.
                var batches = Array(repeating: [String](), count: workers)
                for try await (index, lines) in group { batches[index] = lines }
                for batch in batches where !batch.isEmpty { consume(batch) }
            }
        }
    }

    private static func orderedNames(_ events: [FlowEvent]) -> [String: String] {
        var names: [String: String] = [:]
        for event in events {
            for case let id? in event.observationIDs where names[id] == nil {
                names[id] = "id\(names.count)"
            }
        }
        return names
    }

    private let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    private func line(_ event: FlowEvent, names: [String: String]?) throws -> String {
        let value: Observation
        switch event {
        case .flow(let flow):
            value = .flow(flow)
        case .transaction(let tx, let time):
            let buffers = Dictionary(uniqueKeysWithValues: tx.buffers.map { ($0.key.rawValue, Data($0.value)) })
            value = .transaction(tx, time, buffers: buffers, certificates: tx.certificates,
                                 answers: tx.dnsAnswers, files: tx.files)
        case .file(let file):
            value = .file(file)
        case .weird(let weird):
            value = .weird(weird)
        case .exportedFlow(let flow, _):
            value = .exportedFlow(flow)
        case .exportedCounters(let counters, _):
            value = .exportedCounters(counters)
        case .tunnel(let tunnel):
            value = .tunnel(tunnel)
        case .packet, .stream, .activeFlows:
            preconditionFailure("Benchmark configuration disables packet, stream and snapshot events")
        }
        var line = String(decoding: try encoder.encode(value), as: UTF8.self)
        // Worker drain order can differ. Compare uses event-local IDs.
        var local: [String: String] = [:]
        for case let id? in event.observationIDs {
            let name: String
            if let names {
                name = names[id]!
            } else {
                name = local[id] ?? "id\(local.count)"
                local[id] = name
            }
            line = line.replacingOccurrences(of: "\"\(id)\"", with: "\"\(name)\"")
        }
        return line
    }
}

private extension FlowEvent {
    var observationIDs: [String?] {
        switch self {
        case .flow(let flow): [flow.uid] + (flow.tunnelParents ?? [])
        case .transaction(let tx, _): [tx.uid] + tx.files.map(\.fuid)
        case .file(let file): [file.uid, file.file.fuid]
        case .weird(let weird): [weird.uid]
        case .exportedFlow(let flow, _): [flow.uid]
        case .exportedCounters(let counters, _): [counters.uid]
        case .tunnel(let tunnel): [tunnel.uid, tunnel.parent]
        case .packet, .stream, .activeFlows: []
        }
    }
}
