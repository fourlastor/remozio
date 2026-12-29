import CryptoKit
import Foundation
import Network
import Security
import RemozioProtocol

public enum DirectListenerError: Error { case invalidConfiguration, invalidIdentity, alreadyStarted }
public enum DirectListenerEvent: Sendable { case ready(port: UInt16), failed, stopped }

/// A trusted enrollment snapshot supplied by the protected host, never by a connecting phone.
public struct DirectApprovalPeer: Sendable {
    public let scope: ChannelScope
    public let transportPublicKey: Data
    public let requests: [ChannelRequestCapability]
    public let auditVersions: Set<UInt64>
    public let minimumEnvelopeVersion: UInt64
    public let maximumPayloadBytes: Int

    public init(scope: ChannelScope, transportPublicKey: Data, requests: [ChannelRequestCapability],
                auditVersions: Set<UInt64>, minimumEnvelopeVersion: UInt64 = 1, maximumPayloadBytes: Int) throws {
        _ = try PinnedTLSPeer(subjectPublicKeyInfo: transportPublicKey)
        guard (1...16_777_216).contains(maximumPayloadBytes), minimumEnvelopeVersion > 0 else {
            throw DirectListenerError.invalidConfiguration
        }
        _ = try ChannelOffer(role: .mac, scope: scope, nonce: Data(repeating: 1, count: 32),
            envelopeVersions: [1], requests: requests, auditVersions: auditVersions)
        self.scope = scope; self.transportPublicKey = transportPublicKey; self.requests = requests
        self.auditVersions = auditVersions; self.minimumEnvelopeVersion = minimumEnvelopeVersion
        self.maximumPayloadBytes = maximumPayloadBytes
    }

    /// The authority limit still bounds signed frames. Only the snapshot channel reserves outer framing and query space.
    func channelMaximumPayloadBytes(for purpose: EnrolledChannelPurpose) -> Int {
        if case .pushRegistration = purpose { return PhonePushRegistrationFrame.maximumBytes }
        if case .pushRecovery = purpose { return PhonePushRecoveryFrame.maximumBytes }
        if case .relay = purpose { return PhoneRelayFrame.maximumBytes }
        if case .routing = purpose { return PhoneRoutingFrame.maximumBytes }
        if case .updateScheduling = purpose { return PhoneUpdateSchedulingFrame.maximumBytes }
        if case .audit = purpose { return min(maximumPayloadBytes, PhoneAuditFrame.maximumBytes) }
        guard case .pendingSnapshot = purpose else { return maximumPayloadBytes }
        let signedFrames = min(maximumPayloadBytes, PendingRequestSnapshotFrame.maximumFrameBytes) +
            (PendingRequestSnapshotFrame.maximumBytes - PendingRequestSnapshotFrame.maximumFrameBytes)
        let retainedQuery = PendingRequestSnapshotFrame.maximumRetainedRequests * 17 + 256
        return max(signedFrames, retainedQuery)
    }
}

struct DirectPeerSnapshot: Sendable {
    let macID: Data
    private let peers: [Data: DirectApprovalPeer]
    init(_ values: [DirectApprovalPeer], recoveryMacID: Data? = nil) throws {
        let scope = values.first?.scope
        guard let macID = scope?.macID ?? recoveryMacID, macID.count == 16, values.count <= 1024 else {
            throw DirectListenerError.invalidConfiguration
        }
        var peers: [Data: DirectApprovalPeer] = [:]
        var phones = Set<Data>()
        for peer in values {
            guard peer.scope.macID == macID, peer.scope.accountID == scope?.accountID,
                  phones.insert(peer.scope.phoneID).inserted else { throw DirectListenerError.invalidConfiguration }
            let point = try P256.Signing.PublicKey(derRepresentation: peer.transportPublicKey).x963Representation
            guard peers.updateValue(peer, forKey: point) == nil else { throw DirectListenerError.invalidConfiguration }
        }
        self.macID = macID; self.peers = peers
    }
    var serviceName: String { "Remozio-" + LowercaseHexadecimal.encode(macID) }

    func peer(certificate data: Data, at date: Date = Date()) -> DirectApprovalPeer? {
        guard !data.isEmpty, data.count <= 8192,
              let certificate = SecCertificateCreateWithData(nil, data as CFData),
              let key = SecCertificateCopyKey(certificate),
              let point = SecKeyCopyExternalRepresentation(key, nil) as Data?,
              let peer = peers[point],
              let pin = try? PinnedTLSPeer(subjectPublicKeyInfo: peer.transportPublicKey),
              pin.accepts(certificate: data, at: date) else { return nil }
        return peer
    }
    func peer(metadata: sec_protocol_metadata_t) -> DirectApprovalPeer? {
        var leaf: SecCertificate?
        let accessible = sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
            if leaf == nil { leaf = sec_certificate_copy_ref(certificate).takeRetainedValue() }
        }
        guard accessible, let leaf else { return nil }
        return peer(certificate: SecCertificateCopyData(leaf) as Data)
    }
    func purpose(connection: NWConnection) -> EnrolledChannelPurpose? {
        guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
              let name = sec_protocol_metadata_copy_negotiated_protocol(tls.securityProtocolMetadata) else { return nil }
        defer { free(UnsafeMutableRawPointer(mutating: name)) }
        guard sec_protocol_metadata_get_negotiated_tls_protocol_version(tls.securityProtocolMetadata) == .TLSv13,
              !sec_protocol_metadata_get_early_data_accepted(tls.securityProtocolMetadata) else { return nil }
        return EnrolledChannelPurpose(applicationProtocol: String(cString: name))
    }
    func peer(connection: NWConnection) -> DirectApprovalPeer? {
        guard purpose(connection: connection) != nil,
              let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata else { return nil }
        return peer(metadata: tls.securityProtocolMetadata)
    }
}

/// Owns a bounded native listener and all its channels. Close it before changing the trusted enrollment snapshot.
/// The handler must recheck current enrollment and request authority; TLS grants neither approval nor execution.
public final class DirectApprovalListener: @unchecked Sendable {
    public enum Binding: Sendable { case localNetwork, loopback }
    typealias RecoveryHandler = @Sendable (NetworkByteChannel, Data, UInt64, ContinuousClock.Instant) async throws -> Void
    private final class Slot: @unchecked Sendable {
        let channel: NetworkByteChannel
        let work: OwnedTaskHandoff
        let budget: AuthorityXPCWorkBudget
        private let lock = NSLock()
        private var budgetReleased = false
        init(_ channel: NetworkByteChannel, budget: AuthorityXPCWorkBudget) {
            self.channel = channel; self.budget = budget
            work = .init(onCancel: { channel.abort() })
        }
        func releaseBudget() {
            let release = lock.withLock { if budgetReleased { return false }; budgetReleased = true; return true }
            if release { budget.release() }
        }
    }
    private let listener: NWListener
    private let queue = DispatchQueue(label: "dev.remozio.direct-listener")
    private let lock = NSLock()
    private let peers: DirectPeerSnapshot
    private let maximumConnections: Int
    private let connectionBudget: AuthorityXPCWorkBudget
    private let recoveryBudget: AuthorityXPCWorkBudget?
    private let recovery: RecoveryHandler?
    private let timeoutMilliseconds: UInt64
    private let enableRequestDeliveryResults: Bool
    private let handler: @Sendable (DirectApprovalPeer, NegotiatedNetworkChannel) async throws -> Void
    private let event: @Sendable (DirectListenerEvent) -> Void
    private var slots: [UUID: Slot] = [:]
    private var started = false
    private var closed = false
    private var ready = false

    /// Optional purposes are offered after the service verifies their Root IPC paths.
    static func purposes(enablePhoneRouting: Bool = false, enablePhoneAudit: Bool = false, enablePhoneUpdateScheduling: Bool = false) -> [EnrolledChannelPurpose] {
        let base: [EnrolledChannelPurpose] = [.approvals, .pairingReceipt, .pendingSnapshot, .pushRegistration, .pushRecovery, .relay]
        return base + (enablePhoneRouting ? [.routing] : []) + (enablePhoneAudit ? [.audit] : [])
            + (enablePhoneUpdateScheduling ? [.updateScheduling] : [])
    }
    /// Loopback mode never advertises. Local-network mode publishes the Android discovery hint on an ephemeral port.
    public convenience init(identity: SecIdentity, peers: [DirectApprovalPeer], binding: Binding = .localNetwork,
                maximumConnections: Int = 8, timeoutMilliseconds: UInt64 = 15_000, enablePhoneRouting: Bool = false, enablePhoneAudit: Bool = false, enablePhoneUpdateScheduling: Bool = false,
                event: @escaping @Sendable (DirectListenerEvent) -> Void,
                handler: @escaping @Sendable (DirectApprovalPeer, NegotiatedNetworkChannel) async throws -> Void) throws {
        try self.init(identity: identity, peers: peers, binding: binding, maximumConnections: maximumConnections,
            timeoutMilliseconds: timeoutMilliseconds, enablePhoneRouting: enablePhoneRouting, enablePhoneAudit: enablePhoneAudit,
            enablePhoneUpdateScheduling: enablePhoneUpdateScheduling, event: event, handler: handler,
            sharedWorkBudget: AuthorityXPCWorkBudget(maximum: maximumConnections))
    }
    init(identity: SecIdentity, peers: [DirectApprovalPeer], binding: Binding = .localNetwork,
         maximumConnections: Int = 8, timeoutMilliseconds: UInt64 = 15000, enablePhoneRouting: Bool = false, enablePhoneAudit: Bool = false, enablePhoneUpdateScheduling: Bool = false,
         enableRequestDeliveryResults: Bool = false,
         event: @escaping @Sendable (DirectListenerEvent) -> Void,
         handler: @escaping @Sendable (DirectApprovalPeer, NegotiatedNetworkChannel) async throws -> Void,
         sharedWorkBudget: AuthorityXPCWorkBudget, recoveryMacID: Data? = nil,
         sharedRecoveryBudget: AuthorityXPCWorkBudget? = nil, recovery: RecoveryHandler? = nil) throws {
        connectionBudget = sharedWorkBudget
        guard (1...64).contains(maximumConnections), (1...60_000).contains(timeoutMilliseconds) else {
            throw DirectListenerError.invalidConfiguration
        }
        self.recovery = recovery
        recoveryBudget = recovery == nil ? nil : sharedRecoveryBudget
        if recovery != nil {
            guard let recoveryBudget, maximumConnections > recoveryBudget.maximum else {
                throw DirectListenerError.invalidConfiguration
            }
        }
        let snapshot = try DirectPeerSnapshot(peers, recoveryMacID: recoveryMacID)
        self.peers = snapshot; self.maximumConnections = maximumConnections
        self.timeoutMilliseconds = timeoutMilliseconds; self.handler = handler; self.event = event
        self.enableRequestDeliveryResults = enableRequestDeliveryResults
        let tls = NWProtocolTLS.Options(), options = tls.securityProtocolOptions
        guard let local = sec_identity_create(identity) else { throw DirectListenerError.invalidIdentity }
        sec_protocol_options_set_local_identity(options, local)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_peer_authentication_required(options, true)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_tls_tickets_enabled(options, false)
        for purpose in Self.purposes(enablePhoneRouting: enablePhoneRouting, enablePhoneAudit: enablePhoneAudit,
                                     enablePhoneUpdateScheduling: enablePhoneUpdateScheduling) {
            sec_protocol_options_add_tls_application_protocol(options, purpose.applicationProtocol)
        }
        if recovery != nil {
            sec_protocol_options_add_tls_application_protocol(options, PairingRecoveryFrame.applicationProtocol)
        }
        let recoveryEnabled = recovery != nil
        sec_protocol_options_set_verify_block(options, { metadata, _, complete in
            if recoveryEnabled && PairingRecoveryTLS.isRecovery(metadata) {
                complete(PairingSetupListener.candidatePoint(metadata: metadata) != nil)
            } else {
                complete(snapshot.peer(metadata: metadata) != nil)
            }
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        if binding == .loopback { parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any) }
        listener = try NWListener(using: parameters)
        if binding == .localNetwork {
            var service = NWListener.Service(name: snapshot.serviceName, type: "_remozio._tcp.")
            service.noAutoRename = true
            listener.service = service
        }
        listener.stateUpdateHandler = { [weak self] state in self?.changed(state) }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self else { connection.cancel(); return }
            self.accept(connection)
        }
    }

    static func requestCapabilities(_ requests: [ChannelRequestCapability], purpose: EnrolledChannelPurpose,
                                    enableDeliveryResults: Bool, enableDecisionRefusals: Bool = false,
                                    enablePhoneRepairNotices: Bool = false)
        throws -> [ChannelRequestCapability] {
        try requests.map { capability in
            let notice = PhoneRepairNoticeFrame.capability
            var features = capability.features.subtracting([notice])
            if capability.kind == 0, capability.wireVersion == 1 {
                let delivery = RequestDeliveryResult.capability, refusal = DecisionRefusalFrame.capability
                features.subtract([delivery, refusal])
                if purpose == .approvals {
                    if enableDeliveryResults, features.count < 64 { features.insert(delivery) }
                    if enableDecisionRefusals, features.count < 64 { features.insert(refusal) }
                    if enablePhoneRepairNotices, capability.features.contains(notice), features.count < 64 { features.insert(notice) }
                }
            }
            return try .init(kind: capability.kind, wireVersion: capability.wireVersion,
                schemaVersion: capability.schemaVersion, features: features)
        }
    }

    public func start() throws {
        try lock.withLock {
            guard !started, !closed else { throw DirectListenerError.alreadyStarted }
            started = true
            listener.start(queue: queue)
        }
        queue.asyncAfter(deadline: .now() + .milliseconds(Int(timeoutMilliseconds))) { [weak self] in
            guard let self else { return }
            let expired = self.lock.withLock { !self.closed && !self.ready }
            if expired { self.finish(.failed) }
        }
    }
    public func close() { finish(.stopped) }
    var retainedConnectionCount: Int { lock.withLock { slots.count } }
    public func closeAndWait() async {
        close()
        let owned = lock.withLock { Array(slots) }
        for (id, slot) in owned {
            await slot.work.wait(); slot.releaseBudget(); release(id)
        }
    }
    deinit { close() }

    private func changed(_ state: NWListener.State) {
        switch state {
        case .ready:
            guard let port = listener.port else { finish(.failed); return }
            let announce = lock.withLock { () -> Bool in
                guard !closed, !ready else { return false }
                ready = true; return true
            }
            if announce { event(.ready(port: port.rawValue)) }
        case .failed: finish(.failed)
        case .cancelled: finish(.stopped)
        default: break
        }
    }
    private func accept(_ connection: NWConnection) {
        let snapshot = peers
        let recovery = recovery, recoveryBudget = recoveryBudget
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int64(timeoutMilliseconds)))
        let uptimeDeadline = DispatchTime.now().uptimeNanoseconds + timeoutMilliseconds * 1_000_000
        let id = UUID()
        let owned = lock.withLock { () -> Slot? in
            guard started, !closed, slots.count < maximumConnections, connectionBudget.acquire() else { return nil }
            let channel = NetworkByteChannel(connection: connection) { connection in
                if recovery != nil, PairingRecoveryTLS.metadata(connection) != nil { return true }
                return snapshot.peer(connection: connection) != nil
            }
            let slot = Slot(channel, budget: connectionBudget)
            slots[id] = slot; return slot
        }
        guard let slot = owned else { connection.cancel(); return }
        let channel = slot.channel
        let timeout = timeoutMilliseconds, handler = handler
        let task = Task {
            do {
                try await channel.start(timeoutMilliseconds: timeout)
                try Task.checkCancellation()
                if let recovery, let metadata = PairingRecoveryTLS.metadata(connection) {
                    guard let recoveryBudget, recoveryBudget.acquire() else { throw DirectListenerError.invalidConfiguration }
                    defer { recoveryBudget.release() }
                    let exporter = try PairingRecoveryTLS.exporter(metadata)
                    try await recovery(channel, exporter, uptimeDeadline, deadline)
                    await channel.close()
                    return
                }
                guard let peer = snapshot.peer(connection: connection), let purpose = snapshot.purpose(connection: connection) else {
                    throw DirectListenerError.invalidIdentity
                }
                if purpose == .audit, !peer.auditVersions.contains(1) { throw DirectListenerError.invalidConfiguration }
                let requests = try Self.requestCapabilities(peer.requests, purpose: purpose,
                    enableDeliveryResults: enableRequestDeliveryResults,
                    enableDecisionRefusals: enableRequestDeliveryResults && peer.maximumPayloadBytes >= DecisionRefusalFrame.maximumBytes,
                    enablePhoneRepairNotices: enableRequestDeliveryResults && peer.maximumPayloadBytes >= PhoneRepairNoticeFrame.maximumBytes)
                let carriesApprovals: Bool = switch purpose {
                case .approvals, .pairingReceipt, .pendingSnapshot: true
                case .pushRegistration, .pushRecovery, .relay, .routing, .audit, .updateScheduling: false
                }
                let framed = try await NegotiatedNetworkChannel.acceptStarted(channel: channel, scope: peer.scope,
                    requests: carriesApprovals ? requests : [],
                    auditVersions: purpose == .audit ? [1] : (carriesApprovals ? peer.auditVersions : []),
                    maximumPayloadBytes: peer.channelMaximumPayloadBytes(for: purpose),
                    trustedMinimum: peer.minimumEnvelopeVersion, timeoutMilliseconds: timeout, purpose: purpose)
                do { try Task.checkCancellation(); try await handler(peer, framed) }
                catch { await framed.closeAndWait(); throw error }
                await framed.closeAndWait()
            } catch { }
            await channel.close()
        }
        slot.work.install(task)
        Task { [weak self, slot] in
            await slot.work.wait(); slot.releaseBudget(); self?.release(id)
        }
        let keep = lock.withLock { !closed && slots[id] === slot }
        if !keep { slot.work.cancel() }
    }
    private func release(_ id: UUID) { _ = lock.withLock { slots.removeValue(forKey: id) } }
    private func finish(_ result: DirectListenerEvent) {
        let owned: [Slot]? = lock.withLock {
            guard !closed else { return nil }
            closed = true
            return Array(slots.values)
        }
        guard let owned else { return }
        listener.cancel()
        for slot in owned { slot.work.cancel() }
        queue.async { [event] in event(result) }
    }
}
