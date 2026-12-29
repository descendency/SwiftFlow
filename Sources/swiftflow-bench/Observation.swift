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
}

/// Normalize random IDs by first occurrence for ordered fingerprints, or
/// within each event when comparing workers with different drain orders.
struct ObservationEncoder {
    private var names: [String: String] = [:]
    private let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return encoder
    }()

    mutating func line(_ event: FlowEvent, ordered: Bool) throws -> String {
        if !ordered { names.removeAll(keepingCapacity: true) }
        let value: Observation
        let ids: [String?]
        switch event {
        case .flow(let flow):
            value = .flow(flow)
            ids = [flow.uid]
        case .transaction(let tx, let time):
            let buffers = Dictionary(uniqueKeysWithValues: tx.buffers.map { ($0.key.rawValue, Data($0.value)) })
            value = .transaction(tx, time, buffers: buffers, certificates: tx.certificates,
                                 answers: tx.dnsAnswers, files: tx.files)
            ids = [tx.uid] + tx.files.map(\.fuid)
        case .file(let file):
            value = .file(file)
            ids = [file.uid, file.file.fuid]
        case .weird(let weird):
            value = .weird(weird)
            ids = [weird.uid]
        case .packet, .stream, .activeFlows:
            preconditionFailure("Benchmark configuration disables packet, stream and snapshot events")
        }
        var line = String(decoding: try encoder.encode(value), as: UTF8.self)
        for case let id? in ids {
            let name = names[id] ?? "id\(names.count)"
            names[id] = name
            line = line.replacingOccurrences(of: "\"\(id)\"", with: "\"\(name)\"")
        }
        return line
    }
}
