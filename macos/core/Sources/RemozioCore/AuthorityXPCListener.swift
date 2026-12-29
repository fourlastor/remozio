import Darwin
import Foundation
import RemozioProtocol

enum AuthorityTransportConnectionCapacity {
    // One trust link and one each for push registration, push recovery, audit, routing, and scheduling.
    static let persistent = 6
    static let replacementMargin = 1
    static let maximumListenerRecovery = 2

    static func recoveryQuota(_ maximum: Int) -> Int {
        max(0, maximum - persistent - replacementMargin)
    }
}

protocol OwnedAuthorityConnection: Sendable { func activate(); func close() }

/// Reservations cover setup and handshake, not just fully configured connections.
final class AuthorityConnectionRegistry: @unchecked Sendable {
    private struct Entry {
        var connection: (any OwnedAuthorityConnection)?
        var ready = false
        var deadline: Task<Void, Never>?
    }
    private let lock = NSRecursiveLock()
    private let maximum: Int
    private let timeoutMilliseconds: UInt64
    private var entries: [UUID: Entry] = [:]
    private var running = false
    private var closed = false
    init(maximum: Int, timeoutMilliseconds: UInt64) throws {
        guard (1...64).contains(maximum), (1...60_000).contains(timeoutMilliseconds) else { throw AuthorityXPCEndpointError.invalidConfiguration }
        self.maximum = maximum; self.timeoutMilliseconds = timeoutMilliseconds
    }
    deinit { close() }
    func start() throws {
        try lock.withLock {
            guard !running, !closed else { throw AuthorityXPCEndpointError.unavailable }; running = true
        }
    }
    func reserve() -> UUID? {
        lock.withLock {
            guard running, !closed, entries.count < maximum else { return nil }
            let id = UUID()
            let deadline = Task { [weak self, timeoutMilliseconds] in
                do { try await Task.sleep(for: .milliseconds(Int64(timeoutMilliseconds))) } catch { return }
                self?.expire(id)
            }
            entries[id] = Entry(deadline: deadline)
            return id
        }
    }
    func install(_ connection: any OwnedAuthorityConnection, id: UUID) -> Bool {
        let accepted = lock.withLock {
            guard var entry = entries[id], entry.connection == nil else { return false }
            entry.connection = connection; entries[id] = entry
            connection.activate()
            return entries[id] != nil
        }
        if !accepted { connection.close() }
        return accepted
    }
    func handshake(_ id: UUID) {
        lock.withLock {
            guard var entry = entries[id] else { return }
            entry.ready = true; entry.deadline?.cancel(); entry.deadline = nil; entries[id] = entry
        }
    }
    func remove(_ id: UUID) {
        let entry = lock.withLock { entries.removeValue(forKey: id) }
        entry?.deadline?.cancel(); entry?.connection?.close()
    }
    func expire(_ id: UUID) {
        let entry = lock.withLock { () -> Entry? in
            guard let entry = entries[id], !entry.ready else { return nil }
            return entries.removeValue(forKey: id)
        }
        entry?.deadline?.cancel(); entry?.connection?.close()
    }
    func close() {
        let removed = lock.withLock { () -> [Entry] in
            closed = true; running = false
            let removed = Array(entries.values); entries.removeAll(); return removed
        }
        for entry in removed { entry.deadline?.cancel(); entry.connection?.close() }
    }
}

private final class NativeAuthorityConnection: OwnedAuthorityConnection, @unchecked Sendable {
    let connection: NSXPCConnection
    let endpoint: AuthorityXPCEndpoint
    init(connection: NSXPCConnection, endpoint: AuthorityXPCEndpoint) { self.connection = connection; self.endpoint = endpoint }
    func activate() { connection.activate() }
    func close() { endpoint.close(); connection.invalidate() }
    deinit { connection.invalidate() }
}

/// Root Mach listener. Registration and protected installation are external prerequisites.
public final class AuthorityXPCListener: NSObject, NSXPCListenerDelegate, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let listener: NSXPCListener
    private let registry: AuthorityConnectionRegistry
    private let policy: XPCPeerPolicy
    private let macID: Data
    private let accountID: Data
    private let activityJournal: AuthorityJournal?
    private let budget: AuthorityXPCWorkBudget
    private let verifyHandshakePolicy: @Sendable () throws -> Void
    private let snapshot: @Sendable () throws -> DirectApprovalTrust
    private let validate: @Sendable (AuthorityPeerBinding) throws -> Bool
    private let frame: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
    private let pendingRequests: (@Sendable (AuthorityPeerBinding) throws -> [Data])?
    private let exchange: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)?
    private let phoneRepairNotice: (@Sendable (AuthorityPeerBinding, PhoneRepairNoticeFrame) throws -> Bool)?
    private let pairingLookupHandler: AuthorityPairingLookupHandler?
    private let pairingLookupBudget: AuthorityXPCWorkBudget?
    private let receipt: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
    private let routingExchange: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)?
    private let updateSchedulingExchange: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)?
    private let auditExchange: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)?
    private let pushRecovery: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)?
    private let pushRegistration: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)?
    private let relayAccess: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)?
    private let pushRelay: PushRelayRoot?
    private var running = false
    private var closed = false
    private var pairingProofs: AuthorityPairingProofLinks?
    private var transportAccess: AuthorityTransportAccess?
    private let handshakeTimeout: Duration

    public init(serviceName: String, peerPolicy: XPCPeerPolicy, macID: Data, accountID: Data,
                maximumConnections: Int = 8, handshakeTimeoutMilliseconds: UInt64 = 5000,
                maximumOperations: Int = 8, activityJournal: AuthorityJournal? = nil,
                verifyHandshakePolicy: @escaping @Sendable () throws -> Void = {},
                snapshot: @escaping @Sendable () throws -> DirectApprovalTrust,
                validate: @escaping @Sendable (AuthorityPeerBinding) throws -> Bool,
                requestFrame: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
                pendingRequestIDs: (@Sendable (AuthorityPeerBinding) throws -> [Data])? = nil,
                exchangeRequest: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)? = nil,
                recordPhoneRepairNotice: (@Sendable (AuthorityPeerBinding, PhoneRepairNoticeFrame) throws -> Bool)? = nil,
                pairingReceipt: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
                pairingLookup: AuthorityPairingLookupHandler? = nil,
                phonePushRegistration: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)? = nil,
                phonePushRecovery: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)? = nil,
                phoneAudit: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)? = nil,
                phoneRouting: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)? = nil,
                phoneUpdateScheduling: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)? = nil,
                phoneRelay: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)? = nil,
                pushRelay: PushRelayRoot? = nil) throws {
        guard MacServiceNamespace.accepts(serviceName), (1...255).contains(serviceName.utf8.count),
              serviceName.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0) || $0 == 46 || $0 == 45 }),
              peerPolicy.expectedUserID != 0, macID.count == 16, accountID.count == 16 else { throw AuthorityXPCEndpointError.invalidConfiguration }
        let quota = AuthorityTransportConnectionCapacity.recoveryQuota(maximumConnections)
        if pairingLookup != nil, quota > 0 { pairingLookupBudget = try .init(maximum: quota) }
        else { pairingLookupBudget = nil }
        registry = try AuthorityConnectionRegistry(maximum: maximumConnections, timeoutMilliseconds: handshakeTimeoutMilliseconds)
        budget = try AuthorityXPCWorkBudget(maximum: maximumOperations)
        listener = NSXPCListener(machServiceName: serviceName)
        handshakeTimeout = .milliseconds(handshakeTimeoutMilliseconds)
        self.activityJournal = activityJournal
        policy = peerPolicy; self.macID = macID; self.accountID = accountID
        self.verifyHandshakePolicy = verifyHandshakePolicy; self.snapshot = snapshot; self.validate = validate; self.frame = requestFrame; self.pendingRequests = pendingRequestIDs; self.exchange = exchangeRequest
        self.phoneRepairNotice = recordPhoneRepairNotice
        self.pairingLookupHandler = pairingLookupBudget == nil ? nil : pairingLookup
        self.relayAccess = phoneRelay; self.pushRelay = pushRelay; self.receipt = pairingReceipt; self.pushRegistration = phonePushRegistration; self.pushRecovery = phonePushRecovery; self.auditExchange = phoneAudit; self.routingExchange = phoneRouting; self.updateSchedulingExchange = phoneUpdateScheduling
        super.init()
        policy.configure(listener)
        listener.delegate = self
    }
    /// Bind authenticated transport RPCs to one serialized root journal owner.
    public convenience init(serviceName: String, peerPolicy: XPCPeerPolicy, macID: Data, accountID: Data,
                            journal: AuthorityJournal, maximumPayloadBytes: Int,
                            minimumEnvelopeVersion: UInt64 = 1, auditVersions: Set<UInt64> = [],
                            maximumConnections: Int = 8, handshakeTimeoutMilliseconds: UInt64 = 5000,
                            maximumOperations: Int = 8,
                            requestFrame: (@Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, Data) throws -> Data?)? = nil,
                            pendingRequestIDs: (@Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding) throws -> [Data])? = nil,
                            exchangeRequest: (@Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)? = nil,
                            pairingReceipt: AuthorityPairingReceiptProvider? = nil,
                            pairingLookup: AuthorityPairingLookupProvider? = nil,
                            phonePushRegistration: AuthorityPhonePushRegistrationProvider? = nil,
                            phonePushRecovery: AuthorityPhonePushRecoveryProvider? = nil,
                            phoneAudit: (@Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneAuditFrame,
                                                    @Sendable (JournalTransaction) throws -> Void) throws -> PhoneAuditFrame)? = nil,
                            phoneRouting: (@Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)? = nil,
                            phoneUpdateScheduling: AuthorityPhoneUpdateSchedulingProvider? = nil,
                            pushRelay: PushRelayRoot? = nil,
                            onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void = { _ in }) throws {
        let effectiveAuditVersions: Set<UInt64> = phoneAudit != nil && auditVersions.contains(1) ? [1] : []
        let access = try AuthorityTransportAccess(journal: journal, peerPolicy: peerPolicy, macID: macID, accountID: accountID,
            maximumPayloadBytes: maximumPayloadBytes, minimumEnvelopeVersion: minimumEnvelopeVersion, auditVersions: effectiveAuditVersions)
        let frameHandler: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
        if let requestFrame {
            frameHandler = { binding, requestID in try access.requestFrame(binding: binding, requestID: requestID, handler: requestFrame) }
        } else { frameHandler = nil }
        let pendingHandler: (@Sendable (AuthorityPeerBinding) throws -> [Data])?
        if let pendingRequestIDs {
            pendingHandler = { binding in try access.pendingRequestIDs(binding: binding, handler: pendingRequestIDs) }
        } else { pendingHandler = nil }
        let exchangeHandler: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)?
        if let exchangeRequest {
            exchangeHandler = { binding, query in
                try access.exchangeRequest(binding: binding, query: query, handler: exchangeRequest,
                    onCommandAuthorized: onCommandAuthorized)
            }
        } else { exchangeHandler = nil }
        let receiptHandler: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
        if let pairingReceipt {
            receiptHandler = { binding, setupID in try access.pairingReceipt(binding: binding, setupID: setupID, handler: pairingReceipt) }
        } else { receiptHandler = nil }
        let pairingLookupHandler = pairingLookup.map { access.pairingLookupHandler($0) }
        let registrationHandler: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)?
        if let phonePushRegistration {
            registrationHandler = { binding, frame in try access.phonePushRegistration(binding: binding, frame: frame, handler: phonePushRegistration) }
        } else { registrationHandler = nil }
        let auditHandler: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)?
        if let phoneAudit, effectiveAuditVersions.contains(1) {
            auditHandler = { binding, frame in try access.phoneAudit(binding: binding, frame: frame, handler: phoneAudit) }
        } else { auditHandler = nil }
        let routingHandler: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)?
        if let phoneRouting {
            guard maximumPayloadBytes >= PhoneRoutingFrame.maximumBytes else { throw AuthorityServiceConfigurationError.invalidConfiguration }
            _ = try journal.read { try $0.routingState() }
            routingHandler = { binding, frame in try access.phoneRouting(binding: binding, frame: frame, handler: phoneRouting) }
        } else { routingHandler = nil }
        let updateSchedulingHandler: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)?
        if let phoneUpdateScheduling {
            guard maximumPayloadBytes >= PhoneUpdateSchedulingFrame.maximumBytes else { throw AuthorityServiceConfigurationError.invalidConfiguration }
            updateSchedulingHandler = { binding, frame in
                try access.phoneUpdateScheduling(binding: binding, frame: frame, handler: phoneUpdateScheduling)
            }
        } else { updateSchedulingHandler = nil }
        let recoveryHandler: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)?
        if let phonePushRecovery {
            recoveryHandler = { binding, frame in try access.phonePushRecovery(binding: binding, frame: frame, handler: phonePushRecovery) }
        } else { recoveryHandler = nil }
        let relayHandler: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)?
        if let pushRelay {
            relayHandler = { binding, frame in try access.phoneRelay(binding: binding, frame: frame, relay: pushRelay) }
        } else { relayHandler = nil }
        try self.init(serviceName: serviceName, peerPolicy: peerPolicy, macID: macID, accountID: accountID,
            maximumConnections: maximumConnections, handshakeTimeoutMilliseconds: handshakeTimeoutMilliseconds,
            maximumOperations: maximumOperations, activityJournal: journal, verifyHandshakePolicy: { try access.verifyCurrent() },
            snapshot: { try access.snapshot(supportsPhoneRepairNotices: exchangeRequest != nil) }, validate: { try access.validate($0) },
            requestFrame: frameHandler, pendingRequestIDs: pendingHandler, exchangeRequest: exchangeHandler,
            recordPhoneRepairNotice: { try access.recordPhoneRepairNotice(binding: $0, notice: $1) },
            pairingReceipt: receiptHandler, pairingLookup: pairingLookupHandler, phonePushRegistration: registrationHandler, phonePushRecovery: recoveryHandler, phoneAudit: auditHandler, phoneRouting: routingHandler, phoneUpdateScheduling: updateSchedulingHandler, phoneRelay: relayHandler, pushRelay: pushRelay)
        self.transportAccess = access
    }
    deinit { listener.invalidate(); registry.close(); pairingProofs?.close() }
    func preparePairingProofs(access: AuthorityPairingSetupAccess, owners: AuthorityMaintenancePairingOwners) throws {
        try lock.withLock {
            guard getuid() == 0, geteuid() == 0, !running, !closed, pairingProofs == nil, let transportAccess,
                  owners.admission === access.maintenanceAdmission else { throw AuthorityXPCEndpointError.unavailable }
            pairingProofs = .init(policy: policy, timeout: handshakeTimeout, verifyCurrent: {
                try transportAccess.verifyCurrent()
                try access.verifyCurrent()
            }, bindReservations: owners.proofReservations, validateTransport: transportAccess.requireCurrent,
               lookupRendezvous: owners.lookupRendezvous)
        }
    }
    public func start() throws {
        try lock.withLock {
            guard geteuid() == 0, !running, !closed else { throw AuthorityXPCEndpointError.unavailable }
            try registry.start(); running = true; listener.activate()
        }
    }
    public func close() {
        let proofs = lock.withLock {
            closed = true; running = false; listener.invalidate(); listener.delegate = nil
            return pairingProofs
        }
        proofs?.close()
        registry.close()
    }
    public func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        lock.withLock {
            guard listener === self.listener, running, !closed, let id = registry.reserve() else { connection.invalidate(); return false }
            do {
                let endpoint = try AuthorityXPCEndpoint(connection: connection, peerPolicy: policy, macID: macID, accountID: accountID,
                    budget: budget, activityJournal: activityJournal, verifyHandshakePolicy: verifyHandshakePolicy, onHandshake: { [weak registry] in registry?.handshake(id) },
                    onClose: { [weak registry] in registry?.remove(id) }, snapshot: snapshot, validate: validate, requestFrame: frame,
                    pendingRequestIDs: pendingRequests, exchangeRequest: exchange, recordPhoneRepairNotice: phoneRepairNotice, pairingReceipt: receipt, pairingLookup: pairingLookupHandler, pairingLookupBudget: pairingLookupBudget, phonePushRegistration: pushRegistration, phonePushRecovery: pushRecovery, phoneAudit: auditExchange, phoneRouting: routingExchange, phoneUpdateScheduling: updateSchedulingExchange, phoneRelay: relayAccess, pushRelay: pushRelay)
                endpoint.preparePairingProofs(pairingProofs)
                let owner = NativeAuthorityConnection(connection: connection, endpoint: endpoint)
                guard registry.install(owner, id: id) else { return false }
                return true
            } catch { registry.remove(id); connection.invalidate(); return false }
        }
    }
}
