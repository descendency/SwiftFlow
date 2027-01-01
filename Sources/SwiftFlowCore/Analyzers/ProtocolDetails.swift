/// What a transaction says beyond its query, its response and its
/// ``TransactionField``s, or what a flow says beyond its transactions, by
/// name. The names and values are those of the standard of the protocol: a
/// `tls` transaction has the `extension`s that the client sent, and a `bgp` one
/// the `attribute`s of its routes.
///
/// The text comes from the network. Passwords are left out.
public struct ProtocolDetails: Sendable, Equatable {
    private struct Item: Sendable, Equatable {
        let name: String
        let value: String
    }
    /// One list, so that a few details take one allocation.
    private var items: [Item] = []

    /// A peer cannot make a record longer than this.
    static let maxValues = 128
    static let maxItems = 512
    static let maxLength = 512

    public init() {}

    public var isEmpty: Bool { items.isEmpty }
    /// The values of one name without repetition, in the order of their first
    /// appearance.
    public subscript(name: String) -> [String] { items.lazy.filter { $0.name == name }.map(\.value) }
    /// The values of all names.
    public var values: [String: [String]] {
        Dictionary(grouping: items, by: \.name).mapValues { $0.map(\.value) }
    }
    func has(_ name: String, _ value: String) -> Bool {
        items.contains { $0.name == name && $0.value == value }
    }

    /// Adds a value. A repeated or empty one changes nothing, and long or many
    /// values are cut off.
    public mutating func add(_ name: String, _ value: String?) {
        guard let value, !value.isEmpty, items.count < Self.maxItems else { return }
        let text = value.utf8.count > Self.maxLength ? String(value.prefix(Self.maxLength)) : value
        var count = 0
        for item in items where item.name == name {
            if item.value == text { return }
            count += 1
        }
        if count < Self.maxValues { items.append(Item(name: name, value: text)) }
    }
    mutating func add(_ name: String, _ list: some Sequence<String>) {
        for value in list { add(name, value) }
    }
    func adding(_ other: ProtocolDetails) -> ProtocolDetails {
        var sum = self
        sum.add(other)
        return sum
    }
    mutating func add(_ other: ProtocolDetails) {
        if items.isEmpty { return items = other.items }
        for item in other.items { add(item.name, item.value) }
    }
    func subtracting(_ other: ProtocolDetails) -> ProtocolDetails {
        var rest = self
        rest.items.removeAll(where: other.items.contains)
        return rest
    }
    /// The same details under longer names.
    func prefixed(_ prefix: String) -> ProtocolDetails {
        var copy = self
        copy.items = items.map { Item(name: prefix + $0.name, value: $0.value) }
        return copy
    }
}

extension ProtocolDetails: Codable {
    public init(from decoder: any Decoder) throws {
        let values = try decoder.singleValueContainer().decode([String: [String]].self)
        for (name, list) in values.sorted(by: { $0.key < $1.key }) { add(name, list) }
    }
    public func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(values)
    }
}
