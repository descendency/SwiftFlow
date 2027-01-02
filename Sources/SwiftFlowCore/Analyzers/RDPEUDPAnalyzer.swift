import Foundation
import SwiftPacketCore

// RDP over UDP. Only the handshake can be read: TLS or DTLS is inside what follows.

extension DecodedSession {
    /// No layer of its own: after the handshake nothing tells the protocol.
    var rdpeudpMessages: (String, [ProtocolMessage])? {
        guard let payload = udp?.payload, let handshake = RDPEUDPHandshake(payload) else { return nil }
        return ("rdpeudp", [ProtocolMessage(handshake)])
    }
}

extension ProtocolMessage {
    init(_ handshake: RDPEUDPHandshake) {
        self.init(
            type: "rdpeudp", role: handshake.isAnswer ? .reply : .request, id: "handshake",
            instance: String(handshake.sequenceNumber))
        // A client repeats itself up to three times within some seconds.
        isRemembered = true
        isReportedAlone = false
        timeout = .seconds(30)
        let version = handshake.version.map { $0 == 0x101 ? "3" : String($0) } ?? "1"
        text = "\(handshake.isAnswer ? "SYN-ACK" : "SYN") v\(version)"
        details.add(handshake.isAnswer ? "server-version" : "client-version", version)
        details.add("mode", handshake.isLossy ? "lossy" : "reliable")
        if handshake.correlationID != nil { details.add("request", "correlation") }
    }
}
