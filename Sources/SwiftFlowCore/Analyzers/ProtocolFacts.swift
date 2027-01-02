/// The values of single fields of one message, as a log with a column for each
/// needs them: the subject of a mail, or the ID of a request.
///
/// Unlike ``ProtocolDetails``, which tells what kind of thing happened, it has
/// the values as they are, and a name keeps the order and the repetitions of
/// its values. The names are this library's. Passwords are left out, but not the
/// `community` of SNMP, since Zeek logs it.
public struct ProtocolFacts: Sendable, Equatable {
    private struct Item: Sendable, Equatable {
        let name: String
        let value: String
    }
    /// One list, so that a few facts take one allocation.
    private var items: [Item] = []
    /// When the message was seen, since the start of the capture. `nil` for the
    /// facts of a whole transaction.
    public internal(set) var time: Duration?
    /// Whether the client of the transaction sent the message.
    public internal(set) var isFromClient = true

    /// A peer cannot make a record longer than this.
    static let maxItems = 512
    static let maxLength = 4096

    public init() {}

    public var isEmpty: Bool { items.isEmpty }
    /// The first value of a name.
    public subscript(name: String) -> String? { items.first { $0.name == name }?.value }
    /// All values of a name, in order.
    public func all(_ name: String) -> [String] { items.lazy.filter { $0.name == name }.map(\.value) }

    /// Adds a value behind those that the name has. An empty one counts too.
    public mutating func add(_ name: String, _ value: String?) {
        guard let value, items.count < Self.maxItems else { return }
        items.append(Item(name: name, value: value.utf8.count > Self.maxLength ? String(value.prefix(Self.maxLength)) : value))
    }
    mutating func add(_ name: String, _ values: [String]) { for value in values { add(name, value) } }
    mutating func add(_ name: String, number: (some BinaryInteger)?) { add(name, number.map { String($0) }) }
    mutating func add(_ name: String, number: Double) { add(name, String(number)) }
    mutating func add(_ name: String, flag: Bool) { add(name, flag ? "T" : "F") }
}

extension Transaction {
    /// The first value of a name in the facts of all messages.
    public func fact(_ name: String) -> String? {
        for message in facts { if let value = message[name] { return value } }
        return nil
    }
}
