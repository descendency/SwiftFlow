import Foundation
import SwiftFlowCore

/// Builds one tab-separated Zeek log line, column by column.
///
/// Untrusted wire values cannot corrupt column counts or inject forged log
/// lines: control characters and backslashes are escaped, and text that would
/// read as one of Zeek's markers is too.
struct TSVLine {
    private(set) var text = ""

    init() { text.reserveCapacity(256) }

    private mutating func separate() {
        if !text.isEmpty { text.append("\t") }
    }

    /// Text this library wrote itself, which needs no escaping.
    mutating func add(verbatim value: String) {
        separate()
        text.append(value)
    }

    /// A value: `-` when it is `nil`, `(empty)` when it is empty.
    mutating func add(_ value: String?) {
        separate()
        text.append(tsv(value))
    }

    mutating func add(_ value: Int?) {
        separate()
        if let value { text.append(String(value)) } else { text.append("-") }
    }

    /// A time or an interval in seconds, with the six decimals Zeek prints.
    mutating func add(seconds: Double?) {
        separate()
        if let seconds { Self.append(seconds, to: &text) } else { text.append("-") }
    }

    /// A vector: `-` when it is `nil` or has no elements. A comma within an
    /// element is escaped, since commas separate them.
    mutating func add(_ values: [String]?) {
        guard let values, !values.isEmpty else { return add(verbatim: "-") }
        separate()
        for (index, value) in values.enumerated() {
            if index > 0 { text.append(",") }
            let cell = tsv(value)
            text.append(
                cell.utf8.contains(0x2C) ? cell.replacingOccurrences(of: ",", with: "\\x2c") : cell)
        }
    }

    mutating func add(seconds values: [Double]?) {
        guard let values, !values.isEmpty else { return add(verbatim: "-") }
        separate()
        for (index, value) in values.enumerated() {
            if index > 0 { text.append(",") }
            Self.append(value, to: &text)
        }
    }

    /// The columns that most logs start with.
    mutating func addConnection(
        ts: Double, uid: String?, originator: (String, UInt16), responder: (String, UInt16)
    ) {
        add(seconds: ts)
        add(uid)
        add(verbatim: originator.0)
        add(Int(originator.1))
        add(verbatim: responder.0)
        add(Int(responder.1))
    }

    /// Appends exactly what `String(format: "%.6f", value)` gives, without its
    /// cost, which is most of the cost of a line.
    static func append(_ value: Double, to text: inout String) {
        guard value >= 0, value.sign == .plus, value < 4_000_000_000 else {
            text.append(String(format: "%.6f", value))
            return
        }
        // The product is rounded; `error` is by how much. Below the limit it
        // is under half the distance to a neighboring half, so it decides
        // only between a tie and its two sides.
        let product = value * 1_000_000
        let error = (-product).addingProduct(value, 1_000_000)
        let floor = product.rounded(.down)
        var micros = UInt64(floor)
        let fraction = product - floor
        if fraction > 0.5 || fraction == 0.5 && (error > 0 || error == 0 && micros % 2 == 1) {
            micros += 1
        }
        text.append(String(micros / 1_000_000))
        text.append(
            String(unsafeUninitializedCapacity: 7) { buffer in
                buffer[0] = 0x2E
                var rest = micros % 1_000_000
                for index in stride(from: 6, through: 1, by: -1) {
                    buffer[index] = 0x30 + UInt8(rest % 10)
                    rest /= 10
                }
                return 7
            })
    }
}

/// A TSV cell: `nil` renders as Zeek's unset marker `-`, an empty string as
/// `(empty)`, and anything else escaped.
func tsv(_ value: String?) -> String {
    guard let value else { return "-" }
    if value.isEmpty { return "(empty)" }
    return tsvEscape(value)
}

func tsvEscape(_ value: String) -> String {
    // A wire value must not read as an unset or an empty field.
    if value == "-" { return "\\x2d" }
    if value == "(empty)" { return "\\x28empty)" }
    guard value.utf8.contains(where: { $0 < 0x20 || $0 == 0x7F || $0 == 0x5C })
    else { return value }
    var out = ""
    out.reserveCapacity(value.utf8.count + 4)
    for scalar in value.unicodeScalars {
        switch scalar.value {
        case 0x5C: out.append("\\\\")
        case 0..<0x20, 0x7F:
            out.append(scalar.value < 0x10 ? "\\x0" : "\\x")
            out.append(String(scalar.value, radix: 16))
        default: out.unicodeScalars.append(scalar)
        }
    }
    return out
}

/// A `Duration` as fractional seconds, for latency columns.
func seconds(_ duration: Duration) -> Double {
    Double(duration.components.seconds) + Double(duration.components.attoseconds) / 1e18
}

extension CaptureTime {
    /// When a transaction reported at this time began, as a Unix time. Zeek
    /// stamps a line with that, not with when the line was complete.
    func start(of transaction: Transaction) -> Double {
        wallClock.timeIntervalSince1970 - seconds(offset - transaction.start)
    }
}
