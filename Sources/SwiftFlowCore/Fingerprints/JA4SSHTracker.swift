import Foundation
import SwiftPacketCore

/// Stateful FoxIO JA4SSH sliding-window fingerprint tracker for SSH TCP flows.
///
/// Built on SwiftPacketCore 0.4's stateless `JA4SSH.mode(of:)` and
/// `JA4SSH.fingerprint(...)` helpers. Because JA4SSH depends on per-packet TCP
/// payload lengths and bare-ACK counts (information discarded once a TCP stream
/// is reassembled), this tracker observes `FlowPacket` samples alongside
/// `FlowTable` and computes fingerprints every `windowPackets` packets
/// (default 200 per the FoxIO JA4SSH specification) plus an optional partial
/// window on flow close.
public struct JA4SSHTracker: Sendable {
    public struct Configuration: Sendable {
        /// Number of packets per JA4SSH sampling window (FoxIO spec default: 200).
        public var windowPackets: Int
        /// Whether to emit a fingerprint for the final partial window (< `windowPackets`)
        /// when the SSH flow terminates or flushes.
        public var emitPartialWindowOnClose: Bool
        /// Maximum completed window fingerprints retained per flow.
        public var maxWindowsPerFlow: Int
        /// Hard upper bound on concurrently tracked SSH flows.
        public var maxActiveFlows: Int

        public init(
            windowPackets: Int = 200,
            emitPartialWindowOnClose: Bool = true,
            maxWindowsPerFlow: Int = 16,
            maxActiveFlows: Int = 50_000
        ) {
            self.windowPackets = max(1, windowPackets)
            self.emitPartialWindowOnClose = emitPartialWindowOnClose
            self.maxWindowsPerFlow = max(1, maxWindowsPerFlow)
            self.maxActiveFlows = max(1, maxActiveFlows)
        }
    }

    private struct WindowState: Sendable {
        let originator: FlowEndpoint
        var clientPayloadLengths: [Int] = []
        var serverPayloadLengths: [Int] = []
        var clientPackets = 0
        var serverPackets = 0
        var clientAckPackets = 0
        var serverAckPackets = 0
        var windowPacketCount = 0
        var fingerprints: [String] = []
    }

    private let configuration: Configuration
    private var states = LRUMap<FlowKey, WindowState>()

    public init(configuration: Configuration = Configuration()) {
        self.configuration = configuration
    }

    public var activeFlowCount: Int { states.count }

    /// Marks `key` for JA4SSH tracking (e.g. when DPD identifies off-port SSH).
    public mutating func track(key: FlowKey, originator: FlowEndpoint) {
        guard !states.contains(key) else { return }
        if states.count >= configuration.maxActiveFlows {
            _ = states.popLRU()
        }
        states.upsert(key, value: WindowState(originator: originator))
    }

    /// Observes one TCP packet for a tracked SSH flow (or auto-starts tracking
    /// when `autoTrackPort22` is true and either endpoint uses port 22).
    /// Returns any newly completed JA4SSH window fingerprint.
    @discardableResult
    public mutating func observe(
        _ packet: FlowPacket,
        autoTrackPort22: Bool = true
    ) -> String? {
        guard packet.transport == .tcp else { return nil }
        let key = packet.key

        if !states.contains(key) {
            guard autoTrackPort22, packet.source.port == 22 || packet.destination.port == 22
            else { return nil }
            // Joining midway, only the port tells which side is the server.
            let isFromServer =
                packet.syn
                ? packet.ack : packet.source.port == 22 && packet.destination.port != 22
            track(key: key, originator: isFromServer ? packet.destination : packet.source)
        }

        // Updated in place: the state's arrays grow with every packet, and
        // copying it out would copy them each time.
        let configuration = configuration
        return states.update(key) { state in
            Self.record(packet, in: &state, configuration: configuration)
        } ?? nil
    }

    private static func record(
        _ packet: FlowPacket, in state: inout WindowState, configuration: Configuration
    ) -> String? {
        // Skip pure handshake/teardown packets (SYN/FIN/RST without payload).
        if (packet.syn || packet.fin || packet.rst) && packet.payloadBytes == 0 { return nil }

        let fromClient = packet.source == state.originator
        let isBareAck = packet.ack && !packet.syn && packet.payloadBytes == 0

        if fromClient {
            if isBareAck {
                state.clientAckPackets += 1
            } else if packet.payloadBytes > 0 {
                state.clientPackets += 1
                state.clientPayloadLengths.append(packet.payloadBytes)
            }
        } else {
            if isBareAck {
                state.serverAckPackets += 1
            } else if packet.payloadBytes > 0 {
                state.serverPackets += 1
                state.serverPayloadLengths.append(packet.payloadBytes)
            }
        }

        state.windowPacketCount += 1
        guard state.windowPacketCount >= configuration.windowPackets else { return nil }
        let fingerprint = finalizeWindow(&state)
        if state.fingerprints.count < configuration.maxWindowsPerFlow {
            state.fingerprints.append(fingerprint)
        }
        return fingerprint
    }

    /// Completes tracking for `key` (on flow close/expiry) and returns all
    /// JA4SSH fingerprints collected for it.
    public mutating func finish(key: FlowKey) -> [String] {
        guard var state = states.remove(key) else { return [] }
        if configuration.emitPartialWindowOnClose,
            state.windowPacketCount > 0,
            (state.clientPackets > 0 || state.serverPackets > 0),
            state.fingerprints.count < configuration.maxWindowsPerFlow
        {
            state.fingerprints.append(Self.finalizeWindow(&state))
        }
        return state.fingerprints
    }

    /// Clears all tracked state.
    public mutating func reset() {
        states.removeAll()
    }

    private static func finalizeWindow(_ state: inout WindowState) -> String {
        let fp = SwiftPacketCore.JA4SSH.fingerprint(
            clientModePacketLength: SwiftPacketCore.JA4SSH.mode(of: state.clientPayloadLengths),
            serverModePacketLength: SwiftPacketCore.JA4SSH.mode(of: state.serverPayloadLengths),
            clientPackets: state.clientPackets,
            serverPackets: state.serverPackets,
            clientAckPackets: state.clientAckPackets,
            serverAckPackets: state.serverAckPackets)
        state.clientPayloadLengths.removeAll(keepingCapacity: true)
        state.serverPayloadLengths.removeAll(keepingCapacity: true)
        state.clientPackets = 0
        state.serverPackets = 0
        state.clientAckPackets = 0
        state.serverAckPackets = 0
        state.windowPacketCount = 0
        return fp
    }
}
