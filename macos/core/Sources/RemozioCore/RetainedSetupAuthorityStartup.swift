import Darwin
import Foundation
import Synchronization

/// A process selects the retained path once. Health holds shared release activity until exit to protect activation.
/// Ordinary startup releases shared activity after the command receive right is checked in.
public final class RetainedSetupAuthorityStartup: @unchecked Sendable {
    /// Keeps the health lease until retirement and releases the ordinary lease at command check-in.
    final class StartupActivity: Sendable {
        private let registered: Bool
        private let token: Mutex<ReleaseActivityToken?>

        init(token: ReleaseActivityToken, registered: Bool) {
            self.registered = registered
            self.token = Mutex(token)
        }

        func validate() throws { try token.withLock { try $0?.validate() } }

        func didTakeCommandReceiveRight() {
            guard registered else { return }
            token.withLock { held in
                held?.close()
                held = nil
            }
        }
    }

    enum Route: Equatable, Sendable { case activationHealth, completionHealth, completionRecovery, promotionPending, ordinary }
    private typealias Snapshot = MachineUpdateRetainedSetupActivationSnapshot
    private let route: Route
    private let completion: MachineUpdateRetainedSetupCompletionSnapshot?
    private let promotion: MachineUpdateRetainedSetupPromotionSnapshot?
    private let configuration: InstalledAuthorityCommandConfiguration
    private let configurationPath: String
    private let transportBytes: Data
    private let transportPath: String
    private let scope: RetainedSetupTransportStartupScope
    private let snapshot: Snapshot
    private let plan: RuntimeRetainedSetupActivationPlan
    private let release: SignedReleaseEvidence
    private let placement: ReleaseDestinationLease
    private let bundleIdentity: PreparationFileIdentity
    private let activity: StartupActivity
    private let process: RuntimeJobProcessObservation
    private let lock = NSLock()

    public static func openIfRetained(path: String) throws -> RetainedSetupAuthorityStartup? {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let configuration = try InstalledAuthorityCommandConfiguration.load(path: path)
        guard configuration.jobPlacement == .systemAccount, configuration.gatewaySettingsControlEnabled else { return nil }
        let paths = try RuntimePreparationPaths(accountID: configuration.command.accountID)
        let transportPath = paths.transportConfiguration
        guard let transportBytes = try ProtectedServiceConfiguration.readOptionalPublic(path: transportPath),
              let host = try TransportPairingStartupConfiguration.decodeForReleaseArchive(transportBytes).settingsHost,
              let scope = try RetainedSetupTransportStartupScope.select(host) else {
            try requireNoRetainedRoute(configuration: configuration, path: path)
            return nil
        }
        guard configuration.machineDirectory == MachineBootstrap.machineDirectory,
              scope.binding.macID == configuration.command.macID,
              scope.binding.installationID == configuration.installationID,
              scope.binding.accountID == configuration.command.accountID,
              scope.binding.ownerUID == configuration.command.callerUID,
              scope.binding.installedReleaseDigest == configuration.releaseDigest,
              scope.job.bundlePath == MachineBootstrap.bundlePath else { throw InstalledAuthorityCommandError.changedConfiguration }

        let bundle = URL(fileURLWithPath: scope.job.bundlePath)
        let placement = try ReleaseDestinationLease.acquire(path: bundle.deletingLastPathComponent().path)
        do {
            _ = try placement.inspectInstalledApplication(name: bundle.lastPathComponent)
            let bundleIdentity = try placement.preparationCopyIdentity(name: bundle.lastPathComponent)
            guard let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active }) else {
                throw InstalledAuthorityCommandError.wrongRelease
            }
            let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
            let activity = try ReleaseActivityBarrier.open(machineDirectory: configuration.machineDirectory).acquireShared()
            do {
                try activity.validate()
                let snapshot = try readSnapshot(scope: scope, release: release)
                let completion = try snapshot.state.jobsRegistered ? readCompletion(scope: scope, release: release) : nil
                try completion?.activation.requireSame(as: snapshot)
                let promotion = try completion?.intent?.phase == .recorded ? readPromotion(scope: scope, release: release) : nil
                if let promotion, let completion { try promotion.completion.requireSame(as: completion) }
                let plan = try requireSelection(configuration: configuration, scope: scope, snapshot: snapshot, release: release,
                    promotion: promotion, verifySelected: { try MachineUpdateRetainedSetupPromotionFiles.requireSelectedNative($0) },
                    readJob: { try ProtectedServiceConfiguration.readPublic(path: $0) })
                guard plan.authorityJob.configurationPath == path else { throw InstalledAuthorityCommandError.changedConfiguration }
                let route = try Self.route(registered: snapshot.state.jobsRegistered, intent: completion?.intent,
                    promotion: promotion?.intent)
                let process = try RetainedSetupTransportStartupEndpoint.observe(plan.authorityJob, code: scope.authorityCode, pid: getpid())
                let selected = Self(configuration: configuration, configurationPath: path, transportBytes: transportBytes,
                    transportPath: transportPath, scope: scope, snapshot: snapshot, plan: plan, release: release,
                    placement: placement, bundleIdentity: bundleIdentity, activity: activity, process: process,
                    route: route, completion: completion, promotion: promotion)
                try selected.validate()
                return selected
            } catch { activity.close(); throw error }
        } catch { placement.close(); throw error }
    }

    private init(configuration: InstalledAuthorityCommandConfiguration, configurationPath: String, transportBytes: Data,
        transportPath: String, scope: RetainedSetupTransportStartupScope, snapshot: Snapshot,
        plan: RuntimeRetainedSetupActivationPlan, release: SignedReleaseEvidence, placement: ReleaseDestinationLease,
        bundleIdentity: PreparationFileIdentity, activity: ReleaseActivityToken, process: RuntimeJobProcessObservation,
        route: Route, completion: MachineUpdateRetainedSetupCompletionSnapshot?, promotion: MachineUpdateRetainedSetupPromotionSnapshot?) {
        self.route = route
        self.completion = completion
        self.promotion = promotion
        self.configuration = configuration
        self.configurationPath = configurationPath
        self.transportBytes = transportBytes
        self.transportPath = transportPath
        self.scope = scope
        self.snapshot = snapshot
        self.plan = plan
        self.release = release
        self.placement = placement
        self.bundleIdentity = bundleIdentity
        self.activity = .init(token: activity, registered: snapshot.state.jobsRegistered)
        self.process = process
    }

    deinit { placement.close() }

    /// File and metadata checks shared by the native entry and owned scope tests.
    static func requireSelection(configuration: InstalledAuthorityCommandConfiguration, scope: RetainedSetupTransportStartupScope,
        snapshot: MachineUpdateRetainedSetupActivationSnapshot, release: SignedReleaseEvidence,
        promotion: MachineUpdateRetainedSetupPromotionSnapshot? = nil,
        verifySelected: (RuntimeRetainedSetupCompletionPublication) throws -> Void = { _ in throw RuntimeActivationError.incomplete },
        readJob: (String) throws -> Data) throws -> RuntimeRetainedSetupActivationPlan {
        guard let plan = snapshot.state.plan else { throw InstalledAuthorityCommandError.changedConfiguration }
        if let promotion {
            try promotion.completion.activation.requireSame(as: snapshot)
            _ = try promotion.requireStartupInputs(scope: scope, authority: configuration, verifySelected: verifySelected)
        } else {
            guard scope.completedBinding == nil, plan.host.canonicalBytes == configuration.canonicalBytes else {
                throw InstalledAuthorityCommandError.changedConfiguration
            }
            try scope.require(plan)
        }
        try snapshot.requireExactEnrolledInventory(plan)
        let inventory = snapshot.runtime.setup.source.actual.inventory
        try plan.authorityJob.validate(readJob(plan.authorityJob.path), inventory: inventory, release: release)
        return plan
    }

    /// A process never selects ordinary service while a completion write is unresolved.
    static func route(registered: Bool, intent: MachineUpdateRetainedSetupCompletionIntentRecord?,
        promotion: MachineUpdateRetainedSetupPromotionIntentRecord? = nil) throws -> Route {
        guard promotion == nil || intent?.phase == .recorded else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        guard registered else {
            guard intent == nil else { throw InstalledAuthorityCommandError.changedConfiguration }
            return .activationHealth
        }
        guard let intent else { return .ordinary }
        guard intent.formatVersion == MachineUpdateRetainedSetupCompletionIntentRecord.incarnationFormatVersion else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        switch intent.phase {
        case .prepared: return .completionHealth
        case .writing: return .completionRecovery
        case .recorded: return promotion?.phase == .filesPublished ? .ordinary : .promotionPending
        }
    }

    private static func readCompletion(scope: RetainedSetupTransportStartupScope, release: SignedReleaseEvidence)
        throws -> MachineUpdateRetainedSetupCompletionSnapshot {
        try NativeRetainedSetupCompletionHealthScope.readMachine(macID: scope.binding.macID,
            ownerUID: scope.binding.ownerUID, candidate: release)
    }

    private static func requireNoRetainedRoute(configuration: InstalledAuthorityCommandConfiguration, path: String) throws {
        let accountID = configuration.command.accountID
        let paths = try RuntimePreparationPaths(accountID: accountID)
        guard configuration.machineDirectory == MachineBootstrap.machineDirectory,
              path == paths.privateDirectory + "/" + AdministrativeSetupPublication.File.commandHost.name else { return }
        try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
            try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: configuration.command.macID,
                opening: .retainedPolicyVerification)
        }, perform: { machine in
            guard try !machine.hasRetainedSetupRoute(accountID: accountID, releaseDigest: configuration.releaseDigest) else {
                throw InstalledAuthorityCommandError.changedConfiguration
            }
        })
    }

    private static func readPromotion(scope: RetainedSetupTransportStartupScope, release: SignedReleaseEvidence)
        throws -> MachineUpdateRetainedSetupPromotionSnapshot {
        let owner = try LocalAccountDirectory.lookup(uid: scope.binding.ownerUID)
        return try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
            try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: scope.binding.macID, opening: .retainedPolicyVerification)
        }, perform: { try $0.retainedSetupPromotionSnapshot(owner: owner, candidate: release) })
    }

    private static func readSnapshot(scope: RetainedSetupTransportStartupScope, release: SignedReleaseEvidence) throws -> Snapshot {
        let owner = try LocalAccountDirectory.lookup(uid: scope.binding.ownerUID)
        return try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
            try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: scope.binding.macID, opening: .retainedPolicyVerification)
        }, perform: { try $0.retainedSetupActivationSnapshot(owner: owner, candidate: release) })
    }

    func validate() throws {
        try lock.withLock {
            try activity.validate()
            try placement.validate()
            let bundleName = URL(fileURLWithPath: plan.bundlePath).lastPathComponent
            guard try placement.preparationCopyIdentity(name: bundleName) == bundleIdentity,
                  try !process.hasExited(),
                  try InstalledAuthorityCommandConfiguration.load(path: configurationPath).canonicalBytes == configuration.canonicalBytes,
                  try ProtectedServiceConfiguration.readPublic(path: transportPath) == transportBytes,
                  try ProtectedServiceConfiguration.readPublic(path: plan.authorityJob.path) == plan.authorityJob.bytes else {
                throw InstalledAuthorityCommandError.changedConfiguration
            }
        }
    }

    func registeredJob(from machine: PreparationIntentStore, candidate: SignedReleaseEvidence) throws -> InstalledAccountJobManifest {
        try validate()
        guard route == .ordinary, let completion else { throw InstalledAuthorityCommandError.changedConfiguration }
        if let promotion {
            let current = try machine.retainedSetupPromotionSnapshot(owner: snapshot.runtime.setup.owner, candidate: candidate)
            try current.requireSame(as: promotion)
            guard try current.requireStartupInputs(scope: scope, authority: configuration, verifySelected: {
                try MachineUpdateRetainedSetupPromotionFiles.requireSelectedNative($0)
            }) else { throw InstalledAuthorityCommandError.changedConfiguration }
        } else {
            try machine.retainedSetupCompletionSnapshot(owner: snapshot.runtime.setup.owner, candidate: candidate).requireSame(as: completion)
        }
        try validate()
        return plan.authorityJob
    }

    func didTakeCommandReceiveRight() { activity.didTakeCommandReceiveRight() }

    func makeStartupView() throws -> MachineUpdateConsumerHealthXPCListener {
        try MachineUpdateConsumerHealthXPCListener(retainedStartupView: scope, job: plan.authorityJob,
            release: release, promotedOrdinary: route == .ordinary, verifyCurrent: validate)
    }

    public func makeOrdinaryRunner(report: @escaping @Sendable (AuthorityRuntimeRunner.Status) -> Void) throws -> AuthorityRuntimeRunner {
        guard route == .ordinary, let completion else { throw InstalledAuthorityCommandError.changedConfiguration }
        if let record = completion.intent {
            let pair = try NativeRetainedSetupCompletionHealthScope.readPair(completion, side: .authority)
            try record.requireOrdinaryStartup(pair)
            guard let promotion else { throw InstalledAuthorityCommandError.changedConfiguration }
            try Self.readPromotion(scope: scope, release: release).requireSame(as: promotion)
        }
        return try AuthorityRuntimeRunner(installedCommandConfigurationPath: configurationPath, retainedStartup: self, report: report)
    }

    /// A health read acquires both leases without waiting and releases them before returning a reply.
    static func withHealthPair<Value>(open: () throws -> AuthorityJournal,
        verify: (AuthorityJournal) throws -> Void, perform: (AuthorityJournal) throws -> Value) throws -> Value {
        let journal = try open()
        do {
            try verify(journal)
            let result = try perform(journal)
            try verify(journal)
            try journal.close()
            return result
        } catch { try? journal.close(); throw error }
    }

    func requireReplayStartupPolicy(_ policy: AuthorityCodePolicy) throws {
        let expected = try completion?.intent?.committedPolicy?.snapshot().policy ?? configuration.codePolicy
        guard policy == expected else { throw InstalledAuthorityCommandError.changedConfiguration }
    }

    public func runIfRetainedHealth() async throws -> Bool {
        switch route {
        case .ordinary: return false
        case .activationHealth: try await runActivationHealth()
        case .completionHealth: try await runCompletionHealth()
        case .promotionPending: try await waitForPromotion()
        case .completionRecovery:
            guard let completion else { throw InstalledAuthorityCommandError.changedConfiguration }
            try await waitForCompletionReceipt(from: completion)
        }
        return true
    }

    private func waitForPromotion() async throws {
        let view = try makeStartupView()
        do {
            try view.start()
            while true {
                try Task.checkCancellation()
                do {
                    let actual = try Self.readPromotion(scope: scope, release: release)
                    if let record = actual.intent, record.phase == .filesPublished {
                        try MachineUpdateRetainedSetupPromotionFiles.requireSelectedNative(record.publication())
                        break
                    }
                    guard try !process.hasExited() else { throw InstalledAuthorityCommandError.changedConfiguration }
                } catch JournalLeaseError.busy {
                    // No pair or machine lease is held while this process waits.
                }
                try await Task.sleep(for: .milliseconds(250))
            }
        } catch {
            view.close()
            try await view.closeAndWait()
            throw error
        }
        view.close()
        try await view.closeAndWait()
    }

    private func waitForCompletionReceipt(from original: MachineUpdateRetainedSetupCompletionSnapshot,
        untilRetirement: () -> Bool = { false }) async throws {
        while !untilRetirement() {
            try Task.checkCancellation()
            try validate()
            do {
                let actual = try Self.readCompletion(scope: scope, release: release)
                if route == .completionRecovery, actual.intent?.phase == .prepared {
                    try actual.requireRearm(from: original)
                    // Only launchd can start the new completion listener in a different process.
                    return
                }
                try actual.requireHealthContinuation(from: original, candidate: release)
                if actual.intent?.phase == .recorded { return }
            } catch JournalLeaseError.busy {
                // The same process remains closed to ordinary work while Setup holds the machine writer.
            }
            try await Task.sleep(for: .milliseconds(250))
        }
    }

    private func runCompletionHealth() async throws {
        guard let completion, let prepared = completion.intent, prepared.phase == .prepared else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        let selected = try NativeRetainedSetupCompletionHealthScope.capture(expected: completion, candidate: release, side: .authority)
        let request = configuration.command.presence.wake.request
        let signer = try NativeRetainedSetupCompletionHealthScope.withPair(completion, side: .authority) { journal, initial in
            try prepared.requireSource(journal.captureRetainedSetupPolicyBoundary(expected: initial))
            return try EnclaveAuthorityRequestSigner.load(path: request.keyRecordPath, configuration: request.service,
                expectedPublicKey: selected.pin.requirement.publicKey, journal: journal)
        }
        try selected.requireCurrent()
        let view = try makeStartupView()
        let health = try MachineUpdateConsumerHealthXPCListener(retainedCompletion: selected, signer: signer,
            complete: { [self] digest, verifyInvocation in
                try validate(); try verifyInvocation()
                guard let completion = self.completion, let prepared = completion.intent, prepared.phase == .prepared else {
                    throw InstalledAuthorityCommandError.changedConfiguration
                }
                let writing = try Self.readCompletion(scope: scope, release: release)
                try writing.requireHealthContinuation(from: completion, candidate: release)
                guard let record = writing.intent, record.phase == .writing,
                      try MachineUpdateActivationRecord.digest(record.encoded) == digest else {
                    throw PreparationStoreError.staleRevision
                }
                try record.requireTransition(from: prepared)
                let incarnation = try process.retainedSetupIdentity()
                guard record.writingIncarnation == incarnation else { throw XPCPeerPolicyError.wrongPeer }
                try NativeRetainedSetupCompletionHealthScope.withPair(writing, side: .authority, mutable: true) { journal, _ in
                    try journal.applyRetainedSetupCompletionFloorNative(expected: writing, sessionIdentity: incarnation,
                        candidate: release, readMarker: { [self] in try Self.readCompletion(scope: scope, release: release) },
                        verifyInvocation: {
                            try validate(); try verifyInvocation()
                            guard try process.retainedSetupIdentity() == incarnation else { throw XPCPeerPolicyError.wrongPeer }
                        })
                }
            })
        let lifetime = RetainedSetupHealthLifetime(processStarted: .now)
        do {
            try view.start(); try health.start(); lifetime.listenerReady()
            try await waitForCompletionReceipt(from: completion, untilRetirement: lifetime.shouldRetire)
        } catch {
            view.close(); health.close()
            try await view.closeAndWait()
            try await health.closeAndWait()
            throw error
        }
        view.close(); health.close()
        try await view.closeAndWait()
        try await health.closeAndWait()
    }

    /// The activation route holds the same installed health address that a later process uses for completion.
    private func runActivationHealth() async throws {
        let processStarted = ContinuousClock.now
        try validate()
        let lifetime = RetainedSetupHealthLifetime(processStarted: processStarted)
        let view = try makeStartupView()
        let pin = try MachineUpdateRetainedSetupHealthScope(snapshot: snapshot, candidate: release).authority
        guard let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              let initial = snapshot.runtime.setup.account?.initialization else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        let journalPaths = try MachineUpdateRetainedSetupPromotionNativeSupport.Paths(accountID: initial.accountID,
            journalPath: initial.journalPath, continuityPath: initial.continuityPath)
        let openJournal: @Sendable () throws -> AuthorityJournal = {
            try MachineUpdateRetainedSetupPolicyNativeEntry.openJournal(access: .readOnly, initial: initial,
                openJournalLease: { try ProtectedJournalLease.acquire(directoryPath: journalPaths.journalDirectory) },
                openContinuityLease: { try ProtectedContinuityLease.acquire(directoryPath: journalPaths.continuityDirectory, excludingDirectory: $0) },
                verifySelf: { try AuthoritySelfValidation.validate(transaction: $0) })
        }
        let verifyPair: @Sendable (AuthorityJournal) throws -> Void = { [self] journal in
            try validate()
            try snapshot.requireSame(as: Self.readSnapshot(scope: scope, release: release))
            try snapshot.requirePair(journal.captureRetainedSetupPolicyBoundary(expected: initial))
            try validate()
        }
        let verifyHealth: @Sendable () throws -> Void = {
            try Self.withHealthPair(open: openJournal, verify: verifyPair) { _ in }
        }
        let request = configuration.command.presence.wake.request
        let signer = try Self.withHealthPair(open: openJournal, verify: verifyPair) { journal in
            try EnclaveAuthorityRequestSigner.load(path: request.keyRecordPath, configuration: request.service,
                expectedPublicKey: pin.requirement.publicKey, journal: journal)
        }
        let health = try MachineUpdateConsumerHealthXPCListener(retainedAuthority: pin, setup: setup, signer: signer,
            sign: { bytes in
                try Self.withHealthPair(open: openJournal, verify: verifyPair) { _ in try signer.sign(bytes) }
            }, verifyCurrent: verifyHealth, onDrained: lifetime.retireAfterCompletedSession)
        do {
            try view.start(); try health.start(); lifetime.listenerReady()
            while !lifetime.shouldRetire() {
                try Task.checkCancellation(); try validate(); try await Task.sleep(for: .milliseconds(250))
            }
        } catch {
            view.close(); health.close()
            try await view.closeAndWait()
            try await health.closeAndWait()
            throw error
        }
        view.close(); health.close()
        try await view.closeAndWait()
        try await health.closeAndWait()
    }
}
