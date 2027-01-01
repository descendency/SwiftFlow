/// Requests waiting for their replies, for protocols that answer in order.
///
/// Requests past `capacity` are only counted, so the replies to them do not
/// go to whatever is sent next.
struct ReplyQueue<Request: Sendable>: Sendable {
    private var requests: [Request] = []
    private var head = 0
    /// Requests sent after those in `requests` and not kept.
    private var untracked = 0
    private let capacity: Int

    init(capacity: Int) {
        self.capacity = capacity
    }

    var isEmpty: Bool { head == requests.count && untracked == 0 }
    /// The next request to be answered, `nil` if there is none or it was not
    /// kept.
    var first: Request? { head < requests.count ? requests[head] : nil }
    /// The latest request, `nil` if there is none or it was not kept.
    var last: Request? { untracked == 0 ? requests.last : nil }

    mutating func append(_ request: Request) {
        if untracked == 0, requests.count - head < capacity {
            requests.append(request)
        } else {
            untracked += 1
        }
    }

    mutating func modifyFirst(_ change: (inout Request) -> Void) {
        if head < requests.count { change(&requests[head]) }
    }
    mutating func modifyLast(_ change: (inout Request) -> Void) {
        if untracked == 0, head < requests.count { change(&requests[requests.count - 1]) }
    }

    /// Takes the request that a reply answers, `nil` if there is none or it
    /// was not kept.
    mutating func removeFirst() -> Request? {
        guard head < requests.count else {
            untracked = max(0, untracked - 1)
            return nil
        }
        let request = requests[head]
        head += 1
        if head == requests.count {
            requests.removeAll(keepingCapacity: true)
            head = 0
        } else if head >= 64, head > requests.count / 2 {
            requests.removeFirst(head)
            head = 0
        }
        return request
    }

    /// Takes everything that is still waiting. Used when replies are lost:
    /// the ones after the loss belong to requests not seen yet.
    mutating func removeAll() -> [Request] {
        defer {
            requests = []
            head = 0
            untracked = 0
        }
        return Array(requests[head...])
    }
}
