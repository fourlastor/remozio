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

    private typealias Snapshot = MachineUpdateRetainedSetupActivationSnapshot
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
              let scope = try RetainedSetupTransportStartupScope.select(host) else { return nil }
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
                let plan = try requireSelection(configuration: configuration, scope: scope, snapshot: snapshot, release: release,
                    readJob: { try ProtectedServiceConfiguration.readPublic(path: $0) })
                guard plan.authorityJob.configurationPath == path else { throw InstalledAuthorityCommandError.changedConfiguration }
                let process = try RetainedSetupTransportStartupEndpoint.observe(plan.authorityJob, code: scope.authorityCode, pid: getpid())
                let selected = Self(configuration: configuration, configurationPath: path, transportBytes: transportBytes,
                    transportPath: transportPath, scope: scope, snapshot: snapshot, plan: plan, release: release,
                    placement: placement, bundleIdentity: bundleIdentity, activity: activity, process: process)
                try selected.validate()
                return selected
            } catch { activity.close(); throw error }
        } catch { placement.close(); throw error }
    }

    private init(configuration: InstalledAuthorityCommandConfiguration, configurationPath: String, transportBytes: Data,
        transportPath: String, scope: RetainedSetupTransportStartupScope, snapshot: Snapshot,
        plan: RuntimeRetainedSetupActivationPlan, release: SignedReleaseEvidence, placement: ReleaseDestinationLease,
        bundleIdentity: PreparationFileIdentity, activity: ReleaseActivityToken, process: RuntimeJobProcessObservation) {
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
        readJob: (String) throws -> Data) throws -> RuntimeRetainedSetupActivationPlan {
        guard let plan = snapshot.state.plan, plan.host.canonicalBytes == configuration.canonicalBytes else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        try scope.require(plan)
        try snapshot.requireExactEnrolledInventory(plan)
        let inventory = snapshot.runtime.setup.source.actual.inventory
        try plan.authorityJob.validate(readJob(plan.authorityJob.path), inventory: inventory, release: release)
        return plan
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

    func registeredState(from machine: PreparationIntentStore, candidate: SignedReleaseEvidence) throws -> RuntimeRetainedSetupActivationState {
        try validate()
        let current = try machine.retainedSetupActivationSnapshot(owner: snapshot.runtime.setup.owner, candidate: candidate)
        try current.requireSame(as: snapshot)
        guard current.state.jobsRegistered else { throw InstalledAuthorityCommandError.changedConfiguration }
        try validate()
        return current.state
    }

    func didTakeCommandReceiveRight() { activity.didTakeCommandReceiveRight() }

    func makeStartupView() throws -> MachineUpdateConsumerHealthXPCListener {
        try MachineUpdateConsumerHealthXPCListener(retainedStartupView: scope, job: plan.authorityJob,
            release: release, verifyCurrent: validate)
    }

    public func makeOrdinaryRunner(report: @escaping @Sendable (AuthorityRuntimeRunner.Status) -> Void) throws -> AuthorityRuntimeRunner {
        guard snapshot.state.jobsRegistered else { throw InstalledAuthorityCommandError.changedConfiguration }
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

    /// The registered path leaves this entry before opening the retained key or the health listener.
    public func runIfActivationHealth() async throws -> Bool {
        guard !snapshot.state.jobsRegistered else { return false }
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
        return true
    }
}
