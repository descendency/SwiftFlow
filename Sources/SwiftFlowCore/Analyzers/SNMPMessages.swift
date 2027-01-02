import Foundation
import SwiftPacketCore

// ─────────────────────────────────────────────────────────────────────
// SNMP, versions 1, 2c and 3 (RFC 1157, RFC 3416, RFC 3412, RFC 3414).
// ─────────────────────────────────────────────────────────────────────

extension DecodedSession {
    /// The start of a message is distinctive, so any port will do.
    func snmpMessages(_ udp: UDP) -> (String, [ProtocolMessage])? {
        guard udp.payload.first == 0x30, let message = SNMPMessage.parse(Data(udp.payload)) else { return nil }
        return ("snmp", [ProtocolMessage(message, toTrapPort: udp.destinationPort == 162)])
    }
}

extension ProtocolMessage {
    private static let description = "1.3.6.1.2.1.1.1.0", uptime = "1.3.6.1.2.1.1.3.0"
    private static let trapName = "1.3.6.1.6.3.1.1.4.1.0"

    init(_ snmp: SNMPMessage, toTrapPort: Bool) {
        let pdu = snmp.pdu
        // In version 3 a report answers a request that it could not read, so only the outer number is sure.
        let id = snmp.security.map { "3 \($0.messageID)" } ?? String(pdu?.requestID ?? 0)
        self.init(type: "snmp", role: .report, id: id)
        isRemembered = true
        timeout = .seconds(10)
        set(.snmpVersion, snmp.version.name)
        facts.add("version", snmp.version.name)
        if let community = snmp.community.map({ String(decoding: $0, as: UTF8.self) }) {
            // Most devices take it as a password.
            set(.snmpCommunity, ["", "public", "private"].contains(community) ? community : "<hidden>")
            facts.add("community", community)
        }
        if let security = snmp.security {
            set(.snmpUser, security.userName)
            facts.add("community", security.userName)
            details.add("security", security.isEncrypted ? "authPriv" : security.isAuthenticated ? "authNoPriv" : "noAuthNoPriv")
            details.add("engine", security.engineID.map(Self.hexadecimal))
            details.add("context", snmp.contextName)
        }
        guard let pdu else {
            role = snmp.security?.isReportable == true ? .request : toTrapPort ? .report : .reply
            text = "encrypted"
            if role != .reply { set(.snmpOperation, "encrypted") }
            facts.add("kind", "encrypted")
            return
        }

        let names = pdu.bindings.map(\.name)
        details.add("object", names)
        for binding in pdu.bindings {
            switch (binding.name, binding.value) {
            case (Self.description, .octets(let bytes)):
                let text = String(decoding: bytes, as: UTF8.self)
                if pdu.kind == .response, pdu.errorStatus == 0 { set(.snmpDescription, text) }
                facts.add("description", text)
            case (Self.uptime, .ticks(let ticks)): facts.add("uptime", number: ticks)
            case (_, .noSuchObject): details.add("exception", "noSuchObject")
            case (_, .noSuchInstance): details.add("exception", "noSuchInstance")
            case (_, .endOfView): details.add("exception", "endOfMibView")
            default: break
            }
        }
        facts.add("kind", pdu.kind.name)
        facts.add("bindings", number: pdu.bindings.count)

        switch pdu.kind {
        case .get, .getNext, .getBulk, .set, .inform:
            role = .request
            // Some clients give every request the same number.
            instance = ([pdu.kind.name] + names.prefix(8)).joined(separator: " ")
            let trap = pdu.kind == .inform ? note(trapOf: pdu) : nil
            let more = names.count > 1 ? ", \(names.count - 1) more" : ""
            text = [pdu.kind.name, trap ?? names.first.map { $0 + more }].compactMap { $0 }.joined(separator: " ")
        case .trap, .trapV1:
            text = [pdu.kind.name, note(trapOf: pdu)].compactMap { $0 }.joined(separator: " ")
        case .response:
            role = .reply
            isError = pdu.errorStatus != 0
            text =
                isError
                ? pdu.errorName + (pdu.errorIndex > 0 ? " at \(pdu.errorIndex)" : "")
                : "noError, \(names.count) binding(s)"
        case .report:
            role = .reply
            // The counter that grew tells why (RFC 3414 section 5).
            let counter = names.first.flatMap { Self.reports[$0] }
            details.add("report", counter ?? names.first)
            text = "Report" + ((counter ?? names.first).map { " \($0)" } ?? "")
            // These two are how a client learns the engine and its clock.
            isError = counter != "usmStatsUnknownEngineIDs" && counter != "usmStatsNotInTimeWindows"
        }
        // What was asked says more than what answered.
        guard role != .reply else { return }
        set(.snmpOperation, pdu.kind.name)
        set(.snmpObject, names.first)
    }

    /// The name of what happened, after noting it.
    private mutating func note(trapOf pdu: SNMPPDU) -> String? {
        var name: String?
        if let trap = pdu.trap {
            name = trap.name ?? "\(trap.enterprise).0.\(trap.specific)"
            details.add("enterprise", trap.enterprise)
            details.add("agent", trap.agent?.description)
        } else if case .object(let object)? = pdu.bindings.first(where: { $0.name == Self.trapName })?.value {
            name = Self.traps[object] ?? object
        }
        details.add("trap", name)
        return name
    }

    private static func hexadecimal(_ bytes: Data) -> String {
        bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
    }

    private static let traps = Dictionary(
        uniqueKeysWithValues: ["coldStart", "warmStart", "linkDown", "linkUp", "authenticationFailure", "egpNeighborLoss"]
            .enumerated().map { ("1.3.6.1.6.3.1.1.5.\($0.offset + 1)", $0.element) })
    private static let reports = Dictionary(
        uniqueKeysWithValues: [
            "usmStatsUnsupportedSecLevels", "usmStatsNotInTimeWindows", "usmStatsUnknownUserNames",
            "usmStatsUnknownEngineIDs", "usmStatsWrongDigests", "usmStatsDecryptionErrors",
        ].enumerated().map { ("1.3.6.1.6.3.15.1.1.\($0.offset + 1).0", $0.element) })
}
