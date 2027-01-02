import Foundation
import SwiftPacketCore

// What the analyzers of SMB 1 and SMB 2 share.

/// A share as one session sees it. Sessions number their trees alone.
struct SMBTree: Hashable, Sendable {
    var sessionID: UInt64
    var treeID: UInt32
}

/// A file between its opening and its CLOSE.
struct SMBOpenFile: Sendable {
    let name: String
    let start: Duration
    var tree: SMBTree
    var read: FileAssembler
    var written: FileAssembler
    /// Its name now, and what the server told when it was opened.
    var currentName = ""
    var size: UInt64 = 0
    var times: [(name: String, seconds: String)] = []

    init(name: String, start: Duration, tree: SMBTree, fileOptions: FileOptions) {
        (self.name, self.start, self.tree, currentName) = (name, start, tree, name)
        read = FileAssembler(fileOptions: fileOptions, fromClient: false)
        written = FileAssembler(fileOptions: fileOptions, fromClient: true)
    }

    func facts(_ action: String?, previousName: String? = nil) -> ProtocolFacts {
        var facts = ProtocolFacts()
        facts.add("action", action)
        facts.add("name", currentName)
        facts.add("previousName", previousName)
        facts.add("size", number: size)
        for (name, seconds) in times { facts.add(name, seconds) }
        return facts
    }
    mutating func note(size: UInt64, written: Date?, accessed: Date?, created: Date?, changed: Date?) {
        self.size = size
        times = [("modified", written), ("accessed", accessed), ("created", created), ("changed", changed)]
            .compactMap { name, time in time.map { (name, String($0.timeIntervalSince1970)) } }
    }

    func files() -> [FileObject] {
        [written, read].compactMap {
            var file = $0.finalize(source: "SMB")
            file?.name = name.isEmpty ? nil : name
            return file
        }
    }
}

extension ProtocolDetails {
    /// What a token of a login tells. `user` is the one of the login, and `users` those before.
    mutating func addLogin(_ token: Data, user: String?, users: inout Set<String>) {
        guard let inner = SPNEGOToken.parse(token)?.token ?? (token.starts(with: NTLMMessage.signature) ? token : nil) else { return }
        if case .authenticate? = NTLMMessage.parse(inner) {
            add("login", "ntlm")
            if let user, !users.insert(user).inserted { add("login", "again") }
        } else if case .application(let request)? = KerberosMessage.parse(token: inner)?.contents {
            add("login", "kerberos")
            add("service", "\(request.ticket.service)@\(request.ticket.realm)")
        }
    }

    /// What a client does with a file that it opens.
    mutating func addDisposition(_ disposition: SMB2Create.Disposition, isDirectory: Bool, deletesOnClose: Bool) {
        switch disposition {
        case .supersede: add("create", "supersede")
        case .open: add("create", "open")
        case .create: add("create", "new")
        case .openOrCreate: add("create", "open-or-new")
        case .overwrite, .overwriteOrCreate: add("create", "overwrite")
        }
        if isDirectory { add("create", "directory") }
        if deletesOnClose { add("create", "delete-on-close") }
    }

    /// A remote procedure call, whose interface tells what it is about: the
    /// service manager, the scheduler, the accounts.
    mutating func add(_ call: DCERPCMessage) {
        switch call.body {
        case .bind(let contexts):
            add("rpc", "bind")
            for context in contexts { add("interface", context.interface.name ?? context.interface.uuid.uuidString.lowercased()) }
        case .request(_, let operation, _, _): add("rpc", "operation \(operation)")
        default: break
        }
    }
}
