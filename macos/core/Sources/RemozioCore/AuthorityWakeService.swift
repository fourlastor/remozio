import Darwin
import Foundation
import RemozioProtocol
import Synchronization

private final class AuthorityRequestRetirementSignal: Sendable { let value = Mutex(false) }

/// Owns the request service and the push relay turn. Presence remains a required live runtime input.
public actor AuthorityWakeService {
    public nonisolated let presence: AuthorityPresenceRuntime?
    /// The account this Authority serves.
    nonisolated let accountID: Data
    public enum WakeStatus: Equatable, Sendable { case idle, running, closed }
    private struct MaintenanceOwners: Sendable {
        let journal: AuthorityJournal, execution: AuthorityCommandExecutionWorker
        let pairing: AuthorityPresenceXPCListener, clock: AuthorityClock
    }
    private nonisolated let maintenanceOwners = Mutex<MaintenanceOwners?>(nil)
    private nonisolated let maintenanceActive = Mutex(false)
    private let commandReceiver: AuthorityCommandReceiveWorker?
    private let commandExecutionWorker: AuthorityCommandExecutionWorker?
    /// Root decides the push relay requests. Transport sends them.
    nonisolated let pushRelay: PushRelayRoot?
    private let updateScheduling: AuthorityUpdateSchedulingStartup?
    private let requestsRetired: @Sendable () -> Bool
    private let makeInstalledReadinessReply: @Sendable (MachineUpdateConsumerHealthRequest, MachineUpdateRestartHealthPlan.Requirement,
        @Sendable () throws -> Void) throws -> Data
    private let startRequests: @Sendable () throws -> Void
    private let closeRequests: @Sendable () throws -> Void
    private let stopRequestProducers: @Sendable () async -> Void
    private let interval: UInt64
    private var task: Task<Void, Never>?
    private var receiverObserver: Task<Void, Never>?
    private var executionObserver: Task<Void, Never>?
    private var closing: Task<Void, any Error>?
    private var cleanupComplete = false
    private var started = false
    private var closed = false
    private var retired = false
    public private(set) var wakeStatus = WakeStatus.idle
    public var isRetired: Bool { retired || requestsRetired() }

    init(accountID: Data, interval: UInt64,
         startRequests: @escaping @Sendable () throws -> Void, closeRequests: @escaping @Sendable () throws -> Void,
         requestsRetired: @escaping @Sendable () -> Bool = { false }, presence: AuthorityPresenceRuntime? = nil,
         commandReceiver: AuthorityCommandReceiveWorker? = nil,
         commandExecutionWorker: AuthorityCommandExecutionWorker? = nil,
         stopRequestProducers: @escaping @Sendable () async -> Void = {},
         updateScheduling: AuthorityUpdateSchedulingStartup? = nil,
         pushRelay: PushRelayRoot? = nil,
         makeInstalledReadinessReply: @escaping @Sendable (MachineUpdateConsumerHealthRequest, MachineUpdateRestartHealthPlan.Requirement,
             @Sendable () throws -> Void) throws -> Data = { _, _, _ in
                 throw MachineUpdateRoleChallengeError.unavailable
             }) throws {
        guard accountID.count == 16, (1...30_000).contains(interval) else { throw AuthorityWakeError.invalidConfiguration }
        self.accountID = accountID
        self.updateScheduling = updateScheduling
        self.pushRelay = pushRelay
        self.makeInstalledReadinessReply = makeInstalledReadinessReply
        self.presence = presence; self.interval = interval
        self.stopRequestProducers = stopRequestProducers
        self.startRequests = startRequests; self.closeRequests = closeRequests; self.commandReceiver = commandReceiver; self.commandExecutionWorker = commandExecutionWorker
        self.requestsRetired = { requestsRetired() || commandReceiver?.isRetired == true || commandExecutionWorker?.isRetired == true }
    }
    deinit {
        maintenanceActive.withLock { $0 = false }
        pushRelay?.close()
        task?.cancel(); receiverObserver?.cancel(); executionObserver?.cancel(); commandReceiver?.requestStop(); commandExecutionWorker?.requestStop(); presence?.close()
        let offers = updateScheduling?.offers, maintenance = maintenanceOwners.withLock { $0?.pairing }
        let worker = task, observer = receiverObserver, executionObserver = executionObserver, pending = closing, closeRequests = closeRequests, stopRequestProducers = stopRequestProducers, commandReceiver = commandReceiver, commandExecutionWorker = commandExecutionWorker
        if !cleanupComplete {
            Task {
                await commandReceiver?.close()
                await offers?.close()
                await stopRequestProducers()
                await commandExecutionWorker?.close()
                await observer?.value
                await executionObserver?.value
                if let pending {
                    do { try await pending.value } catch { await maintenance?.closeMaintenanceAndWait(); try? closeRequests() }
                } else {
                    await worker?.value; await maintenance?.closeMaintenanceAndWait(); try? closeRequests()
                }
            }
        }
    }
    /// Restore the hardware Root signer and both protected stores before any listener starts.
    public static func open(configuration: AuthorityWakeStartupConfiguration,
                            routing: @escaping @Sendable () throws -> PresenceRouting,
                            reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
                            commandReceiverFactory: AuthorityCommandReceiveFactory? = nil,
                            commandExecutionFactory: AuthorityCommandExecutionFactory? = nil,
                            onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void = { _ in }) throws -> AuthorityWakeService {
        guard getuid() == 0, geteuid() == 0 else { throw GatewayServiceError.wrongAccount }
        let clock = try AuthorityClock()
        let journal = try AuthorityService.openJournal(configuration: configuration.request.service)
        return try compose(configuration: configuration, journal: journal, clock: clock, presence: nil, appEndpoint: nil, pairingConfiguration: nil,
            routing: routing, reconcileExpired: reconcileExpired, commandReceiverFactory: commandReceiverFactory, commandExecutionFactory: commandExecutionFactory, onCommandAuthorized: onCommandAuthorized)
    }
    public static func open(configuration: AuthorityPresenceStartupConfiguration,
                            reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
                            commandReceiverFactory: AuthorityCommandReceiveFactory? = nil,
                            commandExecutionFactory: AuthorityCommandExecutionFactory? = nil,
                            onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void = { _ in }) throws -> AuthorityWakeService {
        try open(configuration: configuration.wake, accountPresence: configuration.presence,
            appEndpoint: configuration.endpoint, pairingConfiguration: configuration.pairing, reconcileExpired: reconcileExpired, commandReceiverFactory: commandReceiverFactory, commandExecutionFactory: commandExecutionFactory, onCommandAuthorized: onCommandAuthorized)
    }
    /// Enable the durable mode ledger and share one Root epoch with observations, signing and wake decisions.
    /// The owning authenticated GUI endpoint supplies observations; unavailable observations keep their explicit unknown state.
    public static func open(configuration: AuthorityWakeStartupConfiguration, accountPresence: AuthorityAccountPresenceConfiguration,
                            appEndpoint: AuthorityPresenceEndpointConfiguration, pairingConfiguration: AuthorityPairingSetupConfiguration? = nil,
                            reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
                            commandReceiverFactory: AuthorityCommandReceiveFactory? = nil,
                            commandExecutionFactory: AuthorityCommandExecutionFactory? = nil,
                            onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void = { _ in }) throws -> AuthorityWakeService {
        try openPresence(configuration: configuration, accountPresence: accountPresence, appEndpoint: appEndpoint,
            pairingConfiguration: pairingConfiguration, updateSchedulingFactory: nil, reconcileExpired: reconcileExpired,
            commandReceiverFactory: commandReceiverFactory, commandExecutionFactory: commandExecutionFactory,
            onCommandAuthorized: onCommandAuthorized)
    }
    static func openInstalledPresence(configuration: AuthorityPresenceStartupConfiguration,
        updateSchedulingFactory: AuthorityUpdateSchedulingStartupFactory?,
        preparePermanentReplay: (@Sendable (AuthorityJournal) throws -> Void)?,
        reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
        commandReceiverFactory: AuthorityCommandReceiveFactory?, commandExecutionFactory: AuthorityCommandExecutionFactory?,
        onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void) throws -> AuthorityWakeService {
        try openPresence(configuration: configuration.wake, accountPresence: configuration.presence, appEndpoint: configuration.endpoint,
            pairingConfiguration: configuration.pairing, updateSchedulingFactory: updateSchedulingFactory,
            preparePermanentReplay: preparePermanentReplay, reconcileExpired: reconcileExpired, commandReceiverFactory: commandReceiverFactory,
            commandExecutionFactory: commandExecutionFactory, onCommandAuthorized: onCommandAuthorized)
    }
    private static func openPresence(configuration: AuthorityWakeStartupConfiguration, accountPresence: AuthorityAccountPresenceConfiguration,
        appEndpoint: AuthorityPresenceEndpointConfiguration, pairingConfiguration: AuthorityPairingSetupConfiguration?,
        updateSchedulingFactory: AuthorityUpdateSchedulingStartupFactory?,
        preparePermanentReplay: (@Sendable (AuthorityJournal) throws -> Void)? = nil,
        reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
        commandReceiverFactory: AuthorityCommandReceiveFactory?, commandExecutionFactory: AuthorityCommandExecutionFactory?,
        onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void) throws -> AuthorityWakeService {
        guard getuid() == 0, geteuid() == 0 else { throw GatewayServiceError.wrongAccount }
        guard accountPresence.macID == configuration.request.service.macID,
              accountPresence.accountID == configuration.request.service.accountID,
              accountPresence.ownerUID != configuration.request.service.transportPolicy.expectedUserID,
              appEndpoint.appPolicy.expectedUserID == accountPresence.ownerUID,
              appEndpoint.serviceName != configuration.request.service.serviceName else { throw AuthorityPresenceError.wrongScope }
        let clock = try AuthorityClock()
        let limits = try CBORLimits(maxBytes: 65_536, maxDepth: 16, maxItems: 4096)
        let policy = try RoutingJournalPolicy(clockEpoch: clock.epoch, challengeLifetimeMillis: 30_000, maximumOperations: 1024,
            payloadLimits: limits, signingLimits: CBORLimits(maxBytes: 131_072, maxDepth: 16, maxItems: 4096))
        let journal = try AuthorityService.openJournal(configuration: configuration.request.service, routingPolicy: policy)
        do {
            try journal.prepareLegacyReplayInstallation(preparePermanentReplay)
        } catch {
            try? journal.close()
            throw error
        }
        let presence = AuthorityPresenceRuntime(configuration: accountPresence, clockEpoch: clock.epoch)
        return try compose(configuration: configuration, journal: journal, clock: clock, presence: presence, appEndpoint: appEndpoint, pairingConfiguration: pairingConfiguration,
            routing: { throw AuthorityPresenceError.unavailable }, updateSchedulingFactory: updateSchedulingFactory,
            reconcileExpired: reconcileExpired, commandReceiverFactory: commandReceiverFactory, commandExecutionFactory: commandExecutionFactory, onCommandAuthorized: onCommandAuthorized)
    }
    private static func compose(configuration: AuthorityWakeStartupConfiguration, journal: AuthorityJournal, clock: AuthorityClock,
                                presence: AuthorityPresenceRuntime?, appEndpoint: AuthorityPresenceEndpointConfiguration?,
                                pairingConfiguration: AuthorityPairingSetupConfiguration?, routing: @escaping @Sendable () throws -> PresenceRouting,
                                updateSchedulingFactory: AuthorityUpdateSchedulingStartupFactory? = nil,
                                reconcileExpired: @escaping @Sendable ([ApprovalRequestState]) throws -> Void,
                                commandReceiverFactory: AuthorityCommandReceiveFactory?,
                                commandExecutionFactory: AuthorityCommandExecutionFactory?,
                                onCommandAuthorized: @escaping @Sendable (AuthorityCommandAuthorizationNotice) -> Void) throws -> AuthorityWakeService {
        do {
            let signer = try EnclaveAuthorityRequestSigner.load(path: configuration.request.keyRecordPath,
                configuration: configuration.request.service, expectedPublicKey: configuration.request.authorityPublicKey, journal: journal)
            let ownerRouting: (@Sendable (ApprovalRequestCoordinator, AuthorityMoment) throws -> PresenceRouting)?
            if let presence { ownerRouting = { owner, moment in try presence.routing(owner: owner, now: moment) } }
            else { ownerRouting = nil }
            let phonePushWall: @Sendable () throws -> UInt64 = {
                let value = Date().timeIntervalSince1970 * 1000
                guard value.isFinite, value >= 0, value < Double(UInt64.max) else { throw AuthorityClockError.overflow }
                return UInt64(value)
            }
            let providers: AuthorityRequestProviders
            if let presence {
                let routingWall: (@Sendable () -> UInt64?)? = configuration.request.service.maximumPayloadBytes >= PhoneRoutingFrame.maximumBytes
                    ? { @Sendable in try? phonePushWall() } : nil
                providers = try AuthorityRequestProviders(configuration: configuration.request.service, signer: signer,
                    presence: presence, routingWallTime: routingWall)
            } else { providers = try AuthorityRequestProviders(configuration: configuration.request.service, signer: signer, routing: routing) }
            let auditVersions: Set<UInt64> = providers.phoneAudit == nil ? [] : configuration.request.service.auditVersions.intersection([1])
            let retired = AuthorityRequestRetirementSignal()
            let relaySigner: EnclaveAuthorityRequestSigner
            do {
                relaySigner = try AuthorityKeyProvisioning.restoreOrCreateRelayKey(
                    directoryPath: (configuration.request.keyRecordPath as NSString).deletingLastPathComponent,
                    macID: configuration.request.service.macID, accountID: configuration.request.service.accountID)
            } catch {
                PushRelaySettingsDiagnostic.authorityKeyUnavailable.record()
                throw error
            }
            let relayRouting: @Sendable (ApprovalRequestCoordinator, AuthorityMoment) throws -> PresenceRouting =
                ownerRouting ?? { _, _ in try routing() }
            let relayRegistration = PushRelayRegistration(identity: configuration.relay)
            let pushRelay = PushRelayRoot(journal: journal, signer: relaySigner, registration: relayRegistration,
                clock: { try clock.now() }, wall: phonePushWall, routing: relayRouting)
            let updateScheduling = try updateSchedulingFactory?(journal, signer, clock)
            let executionWorker = try commandExecutionFactory?(journal, clock)
            let service = try AuthorityService(configuration: configuration.request.service, journal: journal,
                maintenanceIntervalMilliseconds: configuration.request.maintenanceIntervalMilliseconds,
                validateSelf: AuthoritySelfValidation.validate, requestClock: { try clock.now() }, requestProviders: providers,
                phonePushRegistration: { owner, binding, frame, validate in
                    try AuthorityPhonePushExchange.request(frame, binding: binding)
                    return try owner.pushRelayRegistration(frame, binding: binding, provider: relayRegistration,
                        now: clock.now(), wall: phonePushWall(), validateTransport: validate)
                },
                phonePushRecovery: { owner, binding, frame, validate in
                    try AuthorityPhonePushRecoveryExchange.request(frame, binding: binding)
                    return try owner.pushRelayRecovery(frame, binding: binding, provider: relayRegistration,
                        now: clock.now(), wall: phonePushWall(), validateTransport: validate)
                },
                phoneUpdateScheduling: updateScheduling?.provider,
                pushRelay: pushRelay, reconcileExpired: reconcileExpired,
                auditExecutionIsIdle: {
                    guard let executionWorker else { return true }
                    let work = executionWorker.maintenanceExecutionWork
                    return work.started && !work.stopping && !work.failed && work.queuedTurns == 0 && work.rejectedTurns == 0
                },
                onMaintenanceFailure: { retired.value.withLock { $0 = true } }, onCommandAuthorized: { notice in
                    _ = executionWorker?.enqueue(notice)
                    onCommandAuthorized(notice)
                })
            let presenceListener: AuthorityPresenceXPCListener?
            if let presence, let appEndpoint {
                presenceListener = try AuthorityPresenceXPCListener(configuration: appEndpoint, journal: journal, presence: presence, clock: clock,
                    pairingConfiguration: pairingConfiguration, signer: pairingConfiguration == nil ? nil : signer,
                    minimumEnvelopeVersion: configuration.request.service.minimumEnvelopeVersion, auditVersions: auditVersions,
                    pushRelay: pushRelay)
            } else { presenceListener = nil }
            if let pairingAccess = presenceListener?.pairingAccess, let pairingOwners = presenceListener?.maintenancePairingOwners {
                try service.preparePairingProofs(access: pairingAccess, owners: pairingOwners)
            }
            let commandReceiver = try commandReceiverFactory?(journal, clock)
            let result = try AuthorityWakeService(accountID: configuration.request.service.accountID, interval: configuration.pollMilliseconds,
                startRequests: { try service.start(); try presenceListener?.start() },
                closeRequests: { presenceListener?.close(); try service.close() },
                requestsRetired: { retired.value.withLock { $0 } }, presence: presence, commandReceiver: commandReceiver, commandExecutionWorker: executionWorker,
                stopRequestProducers: { await journal.stopCommandExchanges() },
                updateScheduling: updateScheduling, pushRelay: pushRelay, makeInstalledReadinessReply: { request, expected, verifyCurrent in
                    let reply = try journal.answerMachineUpdateInstalledReadiness(request, expected: expected,
                        macID: configuration.request.service.macID, accountID: configuration.request.service.accountID,
                        keyPublicKey: signer.publicKey, gateway: nil, now: clock.now(),
                        verifyCurrent: verifyCurrent, sign: signer.sign)
                    return try MachineUpdateConsumerHealthPacket(roleReply: reply, gatewayHead: nil).encoded
                })
            if let executionWorker, let presenceListener {
                result.maintenanceOwners.withLock { $0 = .init(journal: journal, execution: executionWorker, pairing: presenceListener, clock: clock) }
            }
            return result
        } catch { presence?.close(); try? journal.close(); throw error }
    }
    nonisolated func maintenancePresence() -> AuthorityPresenceXPCListener? {
        maintenanceOwners.withLock { owners in owners?.pairing.supportsMaintenance == true ? owners?.pairing : nil }
    }
    nonisolated func armedMaintenanceCloseAdmission() -> AuthorityMaintenancePairingAdmission? {
        maintenanceOwners.withLock { $0?.pairing.armedMaintenanceCloseAdmission }
    }
    nonisolated func validateNativeMaintenanceIdentity() throws {
        guard getuid() == 0, geteuid() == 0, maintenanceActive.withLock({ $0 }),
              maintenanceOwners.withLock({ $0 != nil }), !requestsRetired() else { throw AuthorityXPCEndpointError.unavailable }
    }
    private func currentMaintenanceOwners() throws -> MaintenanceOwners {
        try validateNativeMaintenanceIdentity()
        guard getuid() == 0, geteuid() == 0, started, !closed, !isRetired,
              let owners = maintenanceOwners.withLock({ $0 }) else { throw AuthorityXPCEndpointError.unavailable }
        return owners
    }
    func nativeMaintenanceScope() throws -> (AuthorityMaintenancePairingAdmission, Data) {
        let owners = try currentMaintenanceOwners(), pairing = try owners.pairing.currentMaintenancePairingOwners()
        var epoch = owners.clock.epoch.uuid
        return (pairing.admission, withUnsafeBytes(of: &epoch) { Data($0) })
    }
    func captureNativeMaintenanceWork() throws -> AuthorityMaintenanceChannelWork {
        let owners = try currentMaintenanceOwners()
        return try .init(journal: owners.journal.maintenanceJournalWork(), execution: owners.execution.maintenanceExecutionWork,
            pairing: owners.pairing.currentMaintenancePairingOwners().capture())
    }
    private func requireReadinessState() throws {
        guard started, !closed, !isRetired else { throw MachineUpdateRoleChallengeError.unavailable }
    }
    func requireHealthyMaintenanceReadiness(_ expected: AuthorityHealthyMaintenanceReadiness) throws {
        let owners = try currentMaintenanceOwners()
        try requireHealthyReadiness(expected) { _ = try owners.journal.captureMachineUpdateInstalledReadinessBoundary() }
    }
    /// The one readiness check of the healthy maintenance open and reopen. The update readiness answer keeps its own checks.
    func requireHealthyReadiness(_ expected: AuthorityHealthyMaintenanceReadiness, boundary: @Sendable () throws -> Void) throws {
        try requireHealthyReadinessScope(expected)
        try boundary()
        try requireHealthyReadinessScope(expected)
    }
    private func requireHealthyReadinessScope(_ expected: AuthorityHealthyMaintenanceReadiness) throws {
        try requireReadinessState()
        guard accountID == expected.accountID else { throw MachineUpdateRoleChallengeError.unavailable }
    }
    func answerInstalledReadiness(_ request: MachineUpdateConsumerHealthRequest,
        expected: MachineUpdateRestartHealthPlan.Requirement, verifyCurrent: @Sendable () throws -> Void) throws -> Data {
        func requireCurrent() throws {
            try requireReadinessState()
            guard accountID == expected.binding.accountID, request.requirement == expected else {
                throw MachineUpdateRoleChallengeError.unavailable
            }
            try request.validate(); try verifyCurrent(); try Task.checkCancellation()
        }
        try requireCurrent()
        let reply = try makeInstalledReadinessReply(request, expected, verifyCurrent)
        try requireCurrent()
        return reply
    }

    /// Start direct request listeners, then the push relay turn.
    public func start() async throws {
        guard !started, !closed else { throw AuthorityWakeError.closed }
        started = true
        do {
            try Task.checkCancellation()
            try commandExecutionWorker?.start()
            if let commandExecutionWorker {
                executionObserver = Task { [weak self, commandExecutionWorker] in
                    for await _ in commandExecutionWorker.retirement {
                        guard !Task.isCancelled else { return }
                        await self?.commandExecutionDidRetire()
                        return
                    }
                }
            }
            try startRequests()
            if let commandReceiver {
                receiverObserver = Task { [weak self, commandReceiver] in
                    for await _ in commandReceiver.retirement {
                        guard !Task.isCancelled else { return }
                        await self?.commandReceiverDidRetire()
                        return
                    }
                }
            }
            try await commandReceiver?.start()
            try Task.checkCancellation()
            guard !closed else { throw AuthorityWakeError.closed }
            if let offers = updateScheduling?.offers {
                try await offers.start()
                try Task.checkCancellation()
                guard !closed, !isRetired else { throw AuthorityWakeError.closed }
            }
        }
        catch { try? await close(); throw error }
        maintenanceActive.withLock { $0 = true }; startRelayLoop()
    }
    private func startRelayLoop() {
        guard !closed, !retired, task == nil, let pushRelay else { return }
        wakeStatus = .running
        task = Task { [weak self, pushRelay, requestsRetired, interval] in
            await Self.relay(pushRelay, requestsRetired: requestsRetired, interval: interval,
                failed: { [weak self] in await self?.relayDidStop() })
        }
    }
    /// Failed request cleanup remains owned and can be retried. Concurrent callers share one cleanup attempt.
    public func close() async throws {
        maintenanceActive.withLock { $0 = false }
        closed = true; wakeStatus = .closed
        guard !cleanupComplete else { return }
        if let closing { try await closing.value; return }
        let previous = task; task = nil; previous?.cancel(); commandReceiver?.requestStop(); commandExecutionWorker?.requestStop()
        let observer = receiverObserver; receiverObserver = nil; observer?.cancel()
        let executionObserver = executionObserver; self.executionObserver = nil; executionObserver?.cancel()
        presence?.close(); pushRelay?.close()
        let offers = updateScheduling?.offers
        let closeRequests = closeRequests, stopRequestProducers = stopRequestProducers, commandReceiver = commandReceiver, commandExecutionWorker = commandExecutionWorker
        let maintenance = maintenancePresence()
        let work = Task {
            await commandReceiver?.close()
            await offers?.close()
            await stopRequestProducers()
            await commandExecutionWorker?.close()
            await previous?.value
            await observer?.value
            await executionObserver?.value
            await maintenance?.closeMaintenanceAndWait()
            try closeRequests()
        }
        closing = work
        do { try await work.value; cleanupComplete = true; closing = nil }
        catch { closing = nil; throw error }
    }
    private func commandReceiverDidRetire() async {
        guard !closed else { return }
        retired = true
        receiverObserver = nil // This callback belongs to the observer that is now terminating.
        try? await close()
    }
    private func commandExecutionDidRetire() async {
        guard !closed else { return }
        retired = true
        executionObserver = nil // This callback belongs to the observer that is now terminating.
        try? await close()
    }
    private func relayDidStop() async {
        guard !closed else { return }
        retired = true
        task = nil // This callback runs on the terminating worker. The relay has already closed.
        try? await close()
    }
    /// Root's relay turn. Transport sends the queued requests; this loop only decides them from journal state.
    private static func relay(_ relay: PushRelayRoot, requestsRetired: @Sendable () -> Bool, interval: UInt64,
                              failed: @Sendable () async -> Void) async {
        do {
            try relay.start()
            while !Task.isCancelled {
                guard !requestsRetired() else { throw AuthorityXPCEndpointError.unavailable }
                try relay.reconcile()
                try await Task.sleep(for: .milliseconds(interval))
            }
        } catch {
            relay.close()
            if Task.isCancelled { return }
            await failed()
        }
    }
}

public enum AuthorityWakeError: Error, Equatable {
    case invalidConfiguration, closed
}
