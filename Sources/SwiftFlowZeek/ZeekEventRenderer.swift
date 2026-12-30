import Foundation
import SwiftFlowCore

/// One rendered Zeek log line and the log it belongs to.
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct ZeekLine: Sendable, Equatable {
    /// The log name: `"conn"`, `"http"`, `"dns"`, `"ssl"`, `"x509"`,
    /// `"ssh"`, `"files"`, or `"weird"`.
    public let log: String
    public let line: String

    public init(log: String, line: String) {
        self.log = log
        self.line = line
    }
}

/// Renders SwiftFlow's bus events into Zeek-style TSV lines — the glue that
/// makes a `FlowEngine` + `FlowEventBus` pipeline emit a Zeek log set with
/// one subscription:
///
/// ```swift
/// let renderer = ZeekEventRenderer()
/// bus.subscribe { event in
///     for line in renderer.lines(for: event) { write(line) }
/// }
/// ```
@available(*, deprecated, message: "Use SwiftBeatZeek from SwiftBeat 0.37.0 or later. SwiftFlowZeek will be removed in 0.12.0.")
public struct ZeekEventRenderer: Sendable {
    public init() {}

    /// The header line for a log name, or nil for an unknown log.
    public static func header(for log: String) -> String? {
        switch log {
        case "conn": ConnLogRecord.logHeader
        case "http": HTTPLogRecord.logHeader
        case "dns": DNSLogRecord.logHeader
        case "ssl": SSLLogRecord.logHeader
        case "x509": X509LogRecord.logHeader
        case "ssh": SSHLogRecord.logHeader
        case "quic": QUICLogRecord.logHeader
        case "files": FilesLogRecord.logHeader
        case "weird": WeirdLogRecord.logHeader
        default: nil
        }
    }

    /// The Zeek lines an event produces: flows → `conn`, transactions →
    /// their protocol log (a TLS handshake also yields one `x509` line per
    /// chain certificate), files → `files`, weirds → `weird`. Packet events
    /// produce nothing — Zeek has no per-packet log.
    public func lines(for event: FlowEvent) -> [ZeekLine] {
        switch event {
        case .packet, .activeFlows, .stream:
            // Zeek logs a flow once, at completion; per-packet, live-flow
            // snapshot, and raw stream events have no log of their own.
            return []

        case .flow(let flow):
            return [ZeekLine(log: "conn", line: ConnLogRecord(flow: flow).logLine)]

        case .transaction(let transaction, let time):
            var lines: [ZeekLine] = []
            if let record = HTTPLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "http", line: record.logLine))
            }
            if let record = DNSLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "dns", line: record.logLine))
            }
            if let record = SSLLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "ssl", line: record.logLine))
            }
            if let record = SSHLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "ssh", line: record.logLine))
            }
            if let record = QUICLogRecord(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "quic", line: record.logLine))
            }
            for record in X509LogRecord.records(transaction: transaction, time: time) {
                lines.append(ZeekLine(log: "x509", line: record.logLine))
            }
            return lines

        case .file(let event):
            return [ZeekLine(log: "files", line: FilesLogRecord(event: event).logLine)]

        case .weird(let weird):
            return [ZeekLine(log: "weird", line: WeirdLogRecord(weird: weird).logLine)]
        }
    }
}
