import Foundation
import SwiftPacketCore

/// Turns the calls and replies of ONC RPC into messages of transactions, and pairs them.
///
/// A reply can only be read with its call, so the calls are kept until they are old. A file is
/// known by a handle after its first use, so the names of the handles are kept too.
struct RemoteProcedureReader: Sendable {
    private struct CallKey: Hashable, Sendable {
        let client, server: FlowEndpoint
        let id: UInt32
    }
    private struct Call: Sendable {
        let type: String
        let program, version, procedure: UInt32
        /// How RPCSEC_GSS protects the arguments and results: 1 not at all, 2 with a checksum and 3 with encryption.
        let protection: UInt32
        /// What a new handle in the reply is the name of.
        let path: String?
    }
    private struct HandleKey: Hashable, Sendable {
        let server: FlowEndpoint
        let handle: NFSFileHandle
    }

    private static let maxPath = 1024
    private let maxCalls, maxHandles: Int
    private var matcher: TransactionMatcher
    private var calls = LRUMap<CallKey, Call>()
    private var handles = LRUMap<HandleKey, String>()

    init(maxPending: Int, maxHandles: Int = 4096) {
        (maxCalls, self.maxHandles) = (max(1, maxPending), maxHandles)
        matcher = TransactionMatcher(maxPending: maxPending)
    }

    /// Whether the bytes of a message can be a reply. They say little else about themselves.
    static func looksLikeReply(_ data: Data) -> Bool {
        let head = [UInt8](data.prefix(20))
        guard head.count == 20, head[4..<8].elementsEqual([0, 0, 0, 1]), head[8..<11].allSatisfy({ $0 == 0 }) else { return false }
        return head[11] == 0 ? head[12..<14].allSatisfy { $0 == 0 } && head[16..<18].allSatisfy { $0 == 0 } : head[11] == 1
    }

    static func type(ofProgram program: UInt32) -> String {
        switch program {
        case 100_000: "portmapper"
        case 100_003: "nfs"
        case 100_005: "mount"
        default: "rpc"
        }
    }

    /// Whether a message from `place.source` answers a call that is known.
    func expects(replyIn data: Data, from source: FlowEndpoint, to destination: FlowEndpoint) -> Bool {
        var reader = ByteReader(data)
        guard let id = try? reader.readUInt32() else { return false }
        return calls.contains(CallKey(client: destination, server: source, id: id))
    }

    mutating func expire(at now: Duration) -> [Transaction] { matcher.expire(at: now) }
    mutating func flush() -> [Transaction] { matcher.flush() }

    /// Reads a message, of which the end can be missing.
    mutating func read(_ data: Data, _ place: MessagePlace, at now: Duration) -> [Transaction] {
        guard let message = RPCMessage.parse(data) else { return [] }
        switch message.body {
        case .call(let call): return matcher.observe(read(call, message.transactionID, place), place, at: now)
        case .reply(let reply): return matcher.observe(read(reply, message.transactionID, place), place, at: now)
        }
    }

    /// What the port of a server suggests, if the call was not seen.
    static func type(ofPort port: UInt16) -> String { port == 111 ? "portmapper" : port == 2049 ? "nfs" : "rpc" }

    // MARK: Calls

    private mutating func read(_ call: RPCCall, _ id: UInt32, _ place: MessagePlace) -> ProtocolMessage {
        let type = Self.type(ofProgram: call.program)
        var message = ProtocolMessage(type: type, role: .request, id: String(id))
        message.isRemembered = true
        message.timeout = .seconds(30)
        message.instance = "\(call.program) \(call.version) \(call.procedure) \(call.arguments.count) \(call.arguments.hashValue)"
        message.set(.rpcVersion, String(call.version))
        message.details.add("credential", call.credential.flavorName)
        if let system = call.credential.system {
            message.set(.rpcUser, String(system.userID))
            message.set(.rpcHost, system.machineName)
        }
        var arguments = call.arguments
        var protection: UInt32 = 1
        if let security = call.credential.security {
            message.details.add("protection", [1: "none", 2: "integrity", 3: "privacy"][security.service])
            if security.procedure != 0 {
                let step = [1: "INIT", 2: "CONTINUE_INIT", 3: "DESTROY"][security.procedure] ?? "CONTROL_\(security.procedure)"
                message.text = "RPCSEC_GSS_\(step)"
                remember(Call(type: type, program: 0, version: 0, procedure: 0, protection: 1, path: nil), id, place)
                return message
            }
            protection = security.service
            if protection == 2 { arguments = Self.content(ofSigned: arguments) ?? Data() }
        }
        var path: String?
        if protection == 3 {
            message.text = Self.name(call)
        } else {
            (message.text, path) = describe(call, arguments, place.destination, &message)
        }
        remember(
            Call(type: type, program: call.program, version: call.version, procedure: call.procedure, protection: protection, path: path),
            id, place)
        return message
    }

    private mutating func remember(_ call: Call, _ id: UInt32, _ place: MessagePlace) {
        let key = CallKey(client: place.source, server: place.destination, id: id)
        _ = calls.remove(key)
        if calls.count >= maxCalls { _ = calls.popLRU() }
        calls.upsert(key, value: call)
    }

    /// The arguments or results behind their length and a number, before a checksum.
    private static func content(ofSigned data: Data) -> Data? {
        var reader = ByteReader(data)
        guard let length = try? reader.readUInt32(), length >= 4, (try? reader.skip(4)) != nil else { return nil }
        return reader.readRemaining().prefix(Int(length) - 4)
    }

    private static func name(_ call: RPCCall) -> String {
        let (version, procedure) = (call.version, call.procedure)
        let name: String? =
            switch call.program {
            case 100_000: PortMapperCall.name(version: version, procedure: procedure)
            case 100_003:
                version == 2
                    ? NFS2.name(procedure: procedure)
                    : version == 3 ? NFS3.name(procedure: procedure) : procedure == 1 ? "COMPOUND" : procedure == 0 ? "NULL" : nil
            case 100_005: NFSMountCall.name(procedure: procedure)
            default: procedure == 0 ? "NULL" : nil
            }
        return name ?? "PROCEDURE_\(procedure)"
    }

    /// The text of a call, and the name that a handle in the reply stands for.
    private func describe(
        _ call: RPCCall, _ arguments: Data, _ server: FlowEndpoint, _ message: inout ProtocolMessage
    ) -> (String, String?) {
        let name = Self.name(call)
        switch call.program {
        case 100_000:
            guard let request = try? PortMapperCall(version: call.version, procedure: call.procedure, arguments) else { return (name, nil) }
            switch request {
            case .set(let binding), .unset(let binding), .lookup(let binding), .addressList(let binding):
                message.set(.rpcProgram, RPCCall.name(ofProgram: binding.program))
                let port = call.procedure == 1 ? binding.universalAddress ?? binding.port.map { String($0) } : nil
                // What a client wants of any transport has no name for it.
                let parts = [name, binding.text, port]
                return (parts.compactMap { $0 }.joined(separator: " "), nil)
            case .indirect(let program, let version, let procedure, _):
                let program = RPCCall.name(ofProgram: program)
                message.set(.rpcProgram, program)
                return ("\(name) \(program) v\(version) procedure \(procedure)", nil)
            case .null, .dump, .other: return (name, nil)
            }
        case 100_005:
            switch try? NFSMountCall(procedure: call.procedure, arguments) {
            case .mount(let path)?, .unmount(let path)?, .pathConfiguration(let path)?:
                message.set(.rpcPath, path)
                return ("\(name) \(path)", path)
            default: return (name, nil)
            }
        case 100_003:
            switch call.version {
            case 2:
                let names = NFS2.names(procedure: call.procedure, arguments)
                message.set(.rpcPath, names.first)
                return (([name] + [names.joined(separator: " -> ")].filter { !$0.isEmpty }).joined(separator: " "), nil)
            case 3:
                guard let request = try? NFS3.Call(procedure: call.procedure, arguments) else { return (name, nil) }
                return describe(request, name, server, &message)
            case 4... where call.procedure == 1:
                guard let compound = try? NFS4Compound(call: arguments) else { return (name, nil) }
                return (describe(compound, name, &message), nil)
            default: return (name, nil)
            }
        default:
            message.set(.rpcProgram, call.programName)
            return ("\(call.programName) v\(call.version) \(name)", nil)
        }
    }

    private func describe(
        _ call: NFS3.Call, _ name: String, _ server: FlowEndpoint, _ message: inout ProtocolMessage
    ) -> (String, String?) {
        let own = call.name
        let path = own ?? call.handle.flatMap { handles.value(for: HandleKey(server: server, handle: $0)) }
        message.set(.rpcPath, path)
        var words = [name, path].compactMap { $0 }
        switch call {
        case .read(_, let offset, let count): words.append("\(count) at \(offset)")
        case .write(_, let offset, let count, let stability, _):
            words.append("\(count) at \(offset)")
            message.details.add("stability", stability?.name)
        case .rename(_, let target): words.append("-> \(target.name)")
        case .makeLink(_, _, let target): words.append("-> \(target)")
        case .create(_, let how):
            switch how {
            case .unchecked: message.details.add("creation", "unchecked")
            case .guarded: message.details.add("creation", "guarded")
            case .exclusive: message.details.add("creation", "exclusive")
            }
        case .makeNode(_, let type, _, _): message.details.add("fileType", type.description)
        default: break
        }
        return (words.joined(separator: " "), own)
    }

    private func describe(_ call: NFS4Compound, _ name: String, _ message: inout ProtocolMessage) -> String {
        message.details.add("operation", call.operations.map(\.name))
        message.details.add("minorVersion", String(call.minorVersion))
        let names = call.operations.flatMap(\.names)
        let isPair = call.operations.contains { $0.names.count == 2 }
        let path = names.joined(separator: isPair ? " -> " : "/")
        if !path.isEmpty { message.set(.rpcPath, String(path.prefix(Self.maxPath))) }
        // These frame every call and say nothing about it.
        let frame: Set<String> = ["SEQUENCE", "PUTFH", "GETFH", "SAVEFH", "RESTOREFH", "PUTROOTFH"]
        var words = call.operations.map(\.name).filter { !frame.contains($0) }
        if words.isEmpty { words = call.operations.prefix(1).map(\.name) }
        let place = call.operations.first { $0.offset != nil }.flatMap { operation in
            operation.count.map { "\($0) at \(operation.offset ?? 0)" }
        }
        var parts: [String] = [name]
        parts.append(contentsOf: words.prefix(16))
        if !path.isEmpty { parts.append(String(path.prefix(Self.maxPath))) }
        if let place { parts.append(place) }
        return parts.joined(separator: " ")
    }

    // MARK: Replies

    private mutating func read(_ reply: RPCReply, _ id: UInt32, _ place: MessagePlace) -> ProtocolMessage {
        let call = calls.value(for: CallKey(client: place.destination, server: place.source, id: id))
        var message = ProtocolMessage(type: call?.type ?? Self.type(ofPort: place.source.port), role: .reply, id: String(id))
        message.text = "OK"
        guard case .success(var results) = reply else {
            message.isError = true
            message.text = reply.errorName
            switch reply {
            case .programMismatch(let low, let high), .versionMismatch(let low, let high): message.text! += " \(low)-\(high)"
            default: break
            }
            return message
        }
        guard let call else { return message }
        if call.protection == 2 { results = Self.content(ofSigned: results) ?? Data() }
        guard call.protection != 3 else { return message }
        switch call.program {
        case 100_000: describe(call, results, &message)
        case 100_005: describe(mount: call, results, place.source, &message)
        case 100_003 where call.version == 3: describe(nfs: call, results, place.source, &message)
        case 100_003:
            let status =
                call.version == 2
                ? NFS2.status(procedure: call.procedure, results)
                : call.procedure == 1 ? (try? NFS4Compound.Reply(results))?.status : nil
            if let status, status.rawValue != 0 {
                message.isError = true
                message.text = status.name(version: call.version)
            }
        default: break
        }
        return message
    }

    private func describe(_ call: Call, _ results: Data, _ message: inout ProtocolMessage) {
        guard let reply = try? PortMapperReply(version: call.version, procedure: call.procedure, results) else { return }
        switch reply {
        case .done(let isDone):
            message.isError = !isDone
            if !isDone { message.text = "refused" }
        case .port(let port): (message.text, message.isError) = port == 0 ? ("not registered", true) : (String(port), false)
        case .address(let address): (message.text, message.isError) = address.isEmpty ? ("not registered", true) : (address, false)
        case .bindings(let bindings):
            message.text = Self.count(bindings.count, "service")
            for binding in bindings {
                message.details.add(
                    "service", [binding.text, binding.port.map { String($0) } ?? binding.universalAddress].compactMap { $0 }.joined(separator: " "))
            }
        case .indirect(let port, let address, _): message.text = address ?? port.map { "port \($0)" }
        case .time(let seconds): message.text = String(seconds)
        case .null, .other: break
        }
    }

    private static func count(_ number: Int, _ unit: String) -> String { "\(number) \(unit)\(number == 1 ? "" : "s")" }

    private mutating func describe(mount call: Call, _ results: Data, _ server: FlowEndpoint, _ message: inout ProtocolMessage) {
        switch try? NFSMountReply(version: call.version, procedure: call.procedure, results) {
        case .mounted(let handle, let flavors)?:
            message.details.add("flavor", flavors.map(RPCAuthentication.name(ofFlavor:)))
            name(handle, call.path, server)
        case .failed(let status)?:
            message.isError = true
            message.text = status.name(mountVersion: call.version)
        case .mounts(let mounts)?:
            message.text = Self.count(mounts.count, "mount")
            message.details.add("mounted", mounts.lazy.map { "\($0.host):\($0.path)" })
        case .exports(let exports)?:
            message.text = Self.count(exports.count, "export")
            message.details.add("export", exports.lazy.map(\.path))
        case .null?, .other?, nil: break
        }
    }

    private mutating func describe(nfs call: Call, _ results: Data, _ server: FlowEndpoint, _ message: inout ProtocolMessage) {
        guard let reply = try? NFS3.Reply(procedure: call.procedure, results) else { return }
        guard reply.status.rawValue == 0 else {
            message.isError = true
            message.text = reply.status.name(version: 3)
            return
        }
        switch reply.result {
        case .attributes(let attributes)?: message.details.add("fileType", attributes.type.description)
        case .found(let handle, let attributes, _)?:
            message.details.add("fileType", attributes?.type.description)
            name(handle, call.path, server)
        case .created(let handle, _, _)?: if let handle { name(handle, call.path, server) }
        case .link(_, let target)?: message.text = target
        case .contents(_, let count, _, _)?: message.text = Self.count(Int(count), "byte")
        case .written(_, let count, _, _)?: message.text = Self.count(Int(count), "byte")
        case .entries(_, _, let entries, _, let isComplete)?:
            message.text = (isComplete ? "" : "at least ") + Self.count(entries.count, "name")
            for entry in entries where entry.name != "." && entry.name != ".." {
                if let handle = entry.handle { name(handle, entry.name, server) }
            }
        default: break
        }
    }

    private mutating func name(_ handle: NFSFileHandle, _ path: String?, _ server: FlowEndpoint) {
        guard let path, !path.isEmpty, path.utf8.count <= Self.maxPath else { return }
        let key = HandleKey(server: server, handle: NFSFileHandle(Data(handle.bytes)))
        _ = handles.remove(key)
        if handles.count >= maxHandles { _ = handles.popLRU() }
        handles.upsert(key, value: path)
    }
}

extension RPCBinding {
    /// `nfs v3 tcp`.
    fileprivate var text: String {
        ([RPCCall.name(ofProgram: program), "v\(version)", network].filter { !$0.isEmpty }).joined(separator: " ")
    }
}
