import Darwin
import Foundation
import OSLog
import RemozioMach
import RemozioProtocol

enum AuthorityMaintenanceStartup {
    enum PrepareCause: String, Error, Sendable {
        case runtimeValidation = "runtime-validation"
        case releaseInspection = "release-inspection"
        case releaseValidation = "release-validation"
        case channelScope = "channel-scope"
        case peerPolicy = "peer-policy"
        case listenerSetup = "listener-setup"
        case unknown
    }
    enum Failure: Equatable, Sendable {
        case prepare(PrepareCause)
        case install
    }
    static func prepareStep<Value>(_ cause: PrepareCause, _ body: () throws -> Value) throws -> Value {
        do { return try body() } catch { throw cause }
    }
    static func prepare(_ body: () throws -> (@Sendable () async throws -> Void)?,
        report: @escaping @Sendable (Failure) -> Void = { failure in
            let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "maintenance")
            switch failure {
            case let .prepare(cause):
                logger.error("Maintenance unavailable: prepare cause=\(cause.rawValue, privacy: .public)")
            case .install:
                logger.error("Maintenance unavailable: install")
            }
        }) -> (@Sendable () async -> Void)? {
        do {
            guard let install = try body() else { return nil }
            return { do { try await install() } catch { report(.install) } }
        } catch { report(.prepare(error as? PrepareCause ?? .unknown)); return nil }
    }
    static func start(service: @Sendable () async throws -> Void, maintenance: (@Sendable () async -> Void)?,
        after: @Sendable () async throws -> Void) async throws {
        try await service(); await maintenance?(); try await after()
    }
}

/// Resource transfer only. The registration owner must validate the installation before calling this helper.
enum InstalledCommandMachineHandoff {
    static func take(machine: PreparationIntentStore, checkIn: () throws -> mach_port_t) throws -> mach_port_t {
        let port = try checkIn()
        do { try machine.close() }
        catch {
            _ = mach_port_mod_refs(mach_task_self_, port, MACH_PORT_RIGHT_RECEIVE, -1)
            throw error
        }
        return port
    }
}

/// Retains protected placement through shutdown and machine metadata through validated check-in.
/// Every operation on the machine store uses this lock. The receive host owns a transferred right.
final class InstalledAuthorityCommandRegistration: @unchecked Sendable {
    let configuration: InstalledAuthorityCommandConfiguration
    let releaseActivity: ReleaseActivityBarrier
    let admissionStartup: AuthorityUpdateAdmissionStartup?
    let maintenanceCommands = AuthorityMaintenanceCommandExclusion()
    private var startupActivity: ReleaseActivityToken?
    private let lock = NSLock()
    private let path: String
    private let selfPath: String
    private let bundle: URL
    private let requirement: String
    private let placement: ReleaseDestinationLease
    private let machine: PreparationIntentStore
    private let retainedStartup: RetainedSetupAuthorityStartup?
    private var closed = false
    private var taken = false

    static func open(path: String, retainedStartup: RetainedSetupAuthorityStartup? = nil) throws -> InstalledAuthorityCommandRegistration {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let config = try InstalledAuthorityCommandConfiguration.load(path: path)
        let entry = config.codePolicy.entries.first(where: { $0.role == .authority })!
        let requirement = try XPCPeerPolicy(teamID: entry.teamID, componentIdentifier: entry.identifier,
            approvedCodeDirectoryHashes: [entry.codeDirectoryHash], expectedUserID: 0).requirement
            + " and info[\"RemozioSecurityGeneration\"] = \"\(entry.installedGeneration)\""
        try DynamicCodeValidation.validateSelf(requirement: requirement)
        let selfPath = try DynamicCodeValidation.selfPath(), suffix = "/" + InstalledAuthorityCommandConfiguration.executablePath
        guard selfPath.hasSuffix(suffix) else { throw InstalledAuthorityCommandError.wrongExecutable }
        let bundle = URL(fileURLWithPath: String(selfPath.dropLast(suffix.count)))
        let placement = try ReleaseDestinationLease.acquire(path: bundle.deletingLastPathComponent().path)
        var store: PreparationIntentStore?
        do {
            _ = try placement.inspectInstalledApplication(name: bundle.lastPathComponent)
            let app = config.codePolicy.entries.first(where: { $0.role == .app })!
            let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
            try config.validateRelease(release, bundlePath: bundle.path)
            let machine = try PreparationIntentStore.open(directoryPath: config.machineDirectory, macID: config.command.macID)
            store = machine
            let activity = try ReleaseActivityBarrier.open(machineDirectory: config.machineDirectory)
            let startup = try activity.acquireShared()
            let admission = try AuthorityUpdateAdmissionStartup.capture(machine: machine, macID: config.command.macID,
                installationID: config.installationID, accountID: config.command.accountID, activity: activity, candidate: release, readCurrent: {
                    let current = try PreparationIntentStore.open(directoryPath: config.machineDirectory, macID: config.command.macID)
                    do {
                        let state = try current.updateAdmissionState(candidate: release)
                        try current.close()
                        return state
                    } catch { try? current.close(); throw error }
                }, readMaintenance: { current in
                    guard let prepared = try current.accountPreparation(ownerUID: config.command.callerUID),
                          prepared.accountID == config.command.accountID else { throw RuntimePreparationError.changedScope }
                    var directory = prepared.directoryID.uuid
                    let account = try RuntimeMaintenanceWindowRecord.Account(accountID: prepared.accountID, ownerUID: prepared.ownerUID,
                        directoryID: withUnsafeBytes(of: &directory) { Data($0) })
                    return current.runtimeMaintenanceStartupProjection(account: account, candidate: release)
                }, openBarrier: { scope, identity in
                    try UpdateAdmissionBarrier.open(machineDirectory: config.machineDirectory, expected: identity, scope: scope)
                })
            let owner = InstalledAuthorityCommandRegistration(configuration: config, activity: activity, startup: startup,
                admission: admission, path: path, selfPath: selfPath,
                bundle: bundle, requirement: requirement, placement: placement, machine: machine, retainedStartup: retainedStartup)
            try owner.validate()
            return owner
        } catch { try? store?.close(); placement.close(); throw error }
    }
    static func openOwnedForClose(configuration: InstalledAuthorityCommandConfiguration, activity: ReleaseActivityBarrier,
        placement: ReleaseDestinationLease, machine: PreparationIntentStore, admission: AuthorityUpdateAdmissionStartup? = nil) throws -> InstalledAuthorityCommandRegistration {
        guard getuid() > 0, getuid() == geteuid() else { throw JournalLeaseError.unsafeMetadata }
        return try .init(configuration: configuration, activity: activity, startup: activity.acquireShared(), admission: admission,
            path: "/owned-close-only", selfPath: "/owned-close-only", bundle: URL(fileURLWithPath: "/owned-close-only"),
            requirement: "", placement: placement, machine: machine)
    }
    private init(configuration: InstalledAuthorityCommandConfiguration, activity: ReleaseActivityBarrier, startup: ReleaseActivityToken,
                 admission: AuthorityUpdateAdmissionStartup?, path: String, selfPath: String,
                 bundle: URL, requirement: String, placement: ReleaseDestinationLease, machine: PreparationIntentStore,
                 retainedStartup: RetainedSetupAuthorityStartup? = nil) {
        self.configuration = configuration; releaseActivity = activity; startupActivity = startup
        admissionStartup = admission
        self.path = path; self.selfPath = selfPath; self.bundle = bundle
        self.requirement = requirement; self.placement = placement; self.machine = machine
        self.retainedStartup = retainedStartup
    }
    @discardableResult
    private func validate() throws -> SignedReleaseEvidence {
        guard !closed, getuid() == 0, geteuid() == 0 else { throw InstalledAuthorityCommandError.unavailable }
        guard try InstalledAuthorityCommandConfiguration.load(path: path).canonicalBytes == configuration.canonicalBytes else {
            throw InstalledAuthorityCommandError.changedConfiguration
        }
        try DynamicCodeValidation.validateSelf(requirement: requirement)
        guard try DynamicCodeValidation.selfPath() == selfPath else { throw InstalledAuthorityCommandError.wrongExecutable }
        _ = try placement.inspectInstalledApplication(name: bundle.lastPathComponent)
        let app = configuration.codePolicy.entries.first(where: { $0.role == .app })!
        let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        guard let inventory = try machine.loadInventory() else { throw InstalledAuthorityCommandError.wrongInstallation }
        let declaration = try configuration.validate(inventory: inventory, release: release, bundlePath: bundle.path)
        let service = configuration.command.presence.wake.request.service
        guard let continuityDirectory = service.continuityDirectory,
              let intent = try machine.initialization(accountID: configuration.command.accountID), intent.complete,
              intent.installationID == configuration.installationID,
              intent.journalPath == service.journalDirectory + "/journal.sqlite",
              intent.continuityPath == continuityDirectory + "/continuity.sqlite" else {
            throw InstalledAuthorityCommandError.wrongInstallation
        }
        let component = release.manifest.components.first(where: { $0.role == .authority })!
        switch configuration.jobPlacement {
        case .bundled:
            let manifest = try InstallationServiceManifest(declaration: declaration, component: component, configurationPath: path,
                userName: "root", arguments: [component.relativePath, "--command-configuration", path],
                machServices: [service.serviceName, configuration.command.presence.endpoint.serviceName, configuration.command.serviceName],
                runAtLoad: true, keepAlive: true)
            try manifest.validate(ProtectedServiceConfiguration.readPublic(path: bundle.appendingPathComponent(
                "Contents/Library/LaunchDaemons/" + configuration.plistName).path), inventory: inventory, release: release)
        case .systemAccount:
            let manifest: InstalledAccountJobManifest
            if let retainedStartup {
                manifest = try retainedStartup.registeredJob(from: machine, candidate: release)
            } else {
                manifest = try Self.systemAccountJob(configuration: configuration, bundlePath: bundle.path)
            }
            guard manifest.declaration == declaration, manifest.configurationPath == path else {
                throw InstalledAuthorityCommandError.changedConfiguration
            }
            try manifest.validate(ProtectedServiceConfiguration.readPublic(path: manifest.path), inventory: inventory, release: release)
        }
        try placement.validate()
        try startupActivity?.validate()
        try admissionStartup?.validate()
        return release
    }

    /// A retained caller must supply the state read under current Root custody.
    static func systemAccountJob(configuration: InstalledAuthorityCommandConfiguration, bundlePath: String,
        retained: RuntimeRetainedSetupActivationState? = nil) throws -> InstalledAccountJobManifest {
        if let retained {
            guard retained.jobsRegistered, let plan = retained.plan,
                  plan.host.canonicalBytes == configuration.canonicalBytes,
                  plan.bundlePath == bundlePath else { throw InstalledAuthorityCommandError.changedConfiguration }
            return plan.authorityJob
        }
        return try InstalledAccountJobManifest(accountID: configuration.command.accountID, role: .authority,
            executionUID: 0, userName: "root", bundlePath: bundlePath,
            gatewaySettingsControlEnabled: configuration.gatewaySettingsControlEnabled,
            installedReadinessEnabled: configuration.installedReadinessEnabled)
    }

    /// Only the protected installed startup can move the journal to the final replay catalog.
    func preparePermanentReplay(_ journal: AuthorityJournal) throws {
        let deferral: AuthorityPermanentReplayStartup.Deferral? = try lock.withLock {
            guard !taken, let startupActivity else { return .startupActivityUnavailable }
            guard let admissionStartup, admissionStartup.boundary.accountID == configuration.command.accountID else {
                return .accountNotRegistered
            }
            let release = try validate()
            guard AuthorityPermanentReplayStartup.hasReaderFloor(release: release, policy: configuration.codePolicy) else {
                return .readerFloor
            }
            return try admissionStartup.withReplayInstallationDrain(machine: machine, placement: placement) {
                try startupActivity.validate()
                try AuthoritySelfValidation.validate(journal: journal)
                guard let policy = try journal.read({ try $0.codePolicy()?.policy }) else {
                    throw InstalledAuthorityCommandError.changedConfiguration
                }
                if let retainedStartup {
                    try retainedStartup.requireReplayStartupPolicy(policy)
                } else {
                    guard policy == configuration.codePolicy else { throw InstalledAuthorityCommandError.changedConfiguration }
                }
                _ = try journal.installPermanentReplay()
                try startupActivity.validate()
            }
        }
        if let deferral {
            Logger(subsystem: "dev.sebastiano.remozio.macos.authority", category: "permanent-replay")
                .notice("Format 20 migration deferred because \(deferral.rawValue, privacy: .public)")
        }
    }

    /// The startup writer is closed after check-in. Runtime checks retain the original protected inputs and signed identity.
    func validateRuntime() throws {
        try lock.withLock {
            guard !closed, taken, getuid() == 0, geteuid() == 0 else { throw InstalledAuthorityCommandError.unavailable }
            guard try InstalledAuthorityCommandConfiguration.load(path: path).canonicalBytes == configuration.canonicalBytes else {
                throw InstalledAuthorityCommandError.changedConfiguration
            }
            try DynamicCodeValidation.validateSelf(requirement: requirement)
            guard try DynamicCodeValidation.selfPath() == selfPath else { throw InstalledAuthorityCommandError.wrongExecutable }
            try placement.validate()
            try retainedStartup?.validate()
            try admissionStartup?.validate()
        }
    }
    /// Read optional scope under the original machine lease, before check-in closes it.
    func captureGatewaySettingsStartup() throws -> AuthorityGatewaySettingsStartupRecovery.Snapshot {
        try lock.withLock {
            guard !taken else { throw InstalledAuthorityCommandError.unavailable }
            try validate()
            return AuthorityGatewaySettingsStartupRecovery.capture(machine: machine, authority: configuration)
        }
    }
    /// Only an initially unreadable snapshot needs another short machine lease. No lease survives an asynchronous call.
    func reloadGatewaySettingsStartup() throws -> AuthorityGatewaySettingsStartupRecovery.Snapshot {
        try validateRuntime()
        let current = try PreparationIntentStore.open(directoryPath: configuration.machineDirectory, macID: configuration.command.macID)
        do {
            try validateRuntime()
            let snapshot = AuthorityGatewaySettingsStartupRecovery.capture(machine: current, authority: configuration)
            try current.close(); try validateRuntime()
            return snapshot
        } catch { try? current.close(); throw error }
    }
    func takeReceiveRight() throws -> mach_port_t {
        try lock.withLock {
            guard !taken else { throw InstalledAuthorityCommandError.unavailable }
            try validate()
            try admissionStartup?.requireCurrent(machine: machine)
            let port = try InstalledCommandMachineHandoff.take(machine: machine) {
                var port = mach_port_t(MACH_PORT_NULL)
                let status = configuration.command.serviceName.withCString { remozio_authority_check_in_service($0, &port) }
                guard status == KERN_SUCCESS else { throw InstalledAuthorityCommandError.unavailable }
                return port
            }
            taken = true
            startupActivity?.close(); startupActivity = nil
            retainedStartup?.didTakeCommandReceiveRight()
            return port
        }
    }
    /// Build the optional control service only from retained codec 3 metadata and current signed scope.
    func makeGatewaySettingsListener(service: AuthorityWakeService) throws -> GatewaySettingsControlXPCListener? {
        guard configuration.gatewaySettingsControlEnabled else { return nil }
        let activity = try releaseActivity.acquireShared(); defer { activity.close() }
        try validateRuntime(); try activity.validate()
        let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active })!
        let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        try configuration.validateRelease(release, bundlePath: bundle.path)
        guard let authority = configuration.codePolicy.entries.first(where: { $0.role == .authority && $0.active }),
              let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              let binding = service.gatewaySettingsBinding,
              binding.accountID == configuration.command.accountID else { throw GatewayPreparationError.changedScope }
        let verify: @Sendable () throws -> Void = { [weak self] in
            guard let self else { throw InstalledAuthorityCommandError.unavailable }
            try self.validateRuntime()
        }
        let access = try AuthorityGatewaySettingsAccess(service: service, binding: binding, verifyCurrent: verify)
        let barrier = releaseActivity
        let listener = try GatewaySettingsControlXPCListener(accountID: configuration.command.accountID,
            authorityCode: authority, setupCode: setup, release: release, access: access,
            acquireActivity: { try barrier.acquireShared() })
        try validateRuntime(); try activity.validate()
        return listener
    }

    func prepareMaintenance(service: AuthorityWakeService) throws -> (@Sendable () async throws -> Void)? {
        guard configuration.jobPlacement == .systemAccount, let listener = service.maintenancePresence(),
              let authority = configuration.codePolicy.entries.first(where: { $0.role == .authority && $0.active }),
              let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active }) else { return nil }
        try AuthorityMaintenanceStartup.prepareStep(.runtimeValidation) { try validateRuntime() }
        let release = try AuthorityMaintenanceStartup.prepareStep(.releaseInspection) {
            try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        }
        let name = AuthorityMaintenanceChannelScope.formatName, version = AuthorityMaintenanceChannelScope.protocolVersion
        guard [authority, setup].allSatisfy({ entry in
            guard let formats = release.manifest.components.first(where: { $0.role == entry.role })?.formats else { return false }
            return formats.contains(where: { $0.name == name && $0.readers.contains(version) && $0.writers.contains(version) })
                && [AuthorityMaintenanceUnboundRequest.Kind.release, .gate].allSatisfy { kind in
                    formats.contains(where: { $0.name == kind.rawValue && $0.readers.contains(1) && $0.writers.contains(1) })
                }
        }) else { return nil }
        try AuthorityMaintenanceStartup.prepareStep(.releaseValidation) {
            try configuration.validateRelease(release, bundlePath: bundle.path)
        }
        try AuthorityMaintenanceStartup.prepareStep(.channelScope) {
            try AuthorityMaintenanceChannelScope.validate(release, authority: authority, setup: setup)
        }
        let policy = try AuthorityMaintenanceStartup.prepareStep(.peerPolicy) {
            try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
                approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        }
        try AuthorityMaintenanceStartup.prepareStep(.listenerSetup) { try listener.prepareMaintenance(policy: policy) }
        return { [self] in
            let access = try await AuthorityMaintenanceChannelAccess.openNative(service: service, registration: self)
            let owner = try AuthorityMaintenanceConnections(accountID: configuration.command.accountID,
                authorityCode: authority, setupCode: setup, release: release, access: access)
            do { try listener.installMaintenance(owner) }
            catch { await owner.closeAndWait(); throw error }
        }
    }
    /// The installed restart owner supplies its retained completion selection and starts this only after ordinary Authority startup.
    func startInstalledReadinessListener(service: AuthorityWakeService, requirement: MachineUpdateRestartHealthPlan.Requirement,
        gateway: MachineUpdateAuthorityReadinessGateway?, phonePushCommitDigest: Data?,
        verifySelection: @escaping @Sendable () throws -> Void) throws -> MachineUpdateConsumerHealthXPCListener {
        try verifySelection(); try validateRuntime()
        let app = configuration.codePolicy.entries.first { $0.role == .app && $0.active }!
        let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        let scope = try MachineUpdateAuthorityReadinessScope(host: configuration, requirement: requirement, release: release,
            verifySelection: { [weak self] in
                guard let self else { throw InstalledAuthorityCommandError.unavailable }
                try self.validateRuntime(); try verifySelection()
            }, acquireActivity: { [releaseActivity] in try releaseActivity.acquireShared() })
        if let gateway { try gateway.requireSelection(for: scope.requirement) }
        let listener = try MachineUpdateConsumerHealthXPCListener(authority: scope) { request in
            try await service.answerInstalledReadiness(request, expected: requirement, gateway: gateway,
                phonePushCommitDigest: phonePushCommitDigest, verifyCurrent: scope.validate)
        }
        do { try listener.start(); return listener }
        catch { listener.close(); throw error }
    }

    /// Reads current protected state with a short writer. The caller cannot carry the writer across an await.
    private func withGatewayRecoveryMachine<T>(_ operation: (PreparationIntentStore, SignedReleaseEvidence) throws -> T) throws -> T {
        let activity = try releaseActivity.acquireShared(); defer { activity.close() }
        try validateRuntime(); try activity.validate()
        let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active })!
        let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        try configuration.validateRelease(release, bundlePath: bundle.path)
        let current = try PreparationIntentStore.open(directoryPath: configuration.machineDirectory, macID: configuration.command.macID)
        do {
            try validateRuntime(); try activity.validate()
            let result = try operation(current, release)
            try current.close(); try validateRuntime(); try activity.validate()
            return result
        } catch { try? current.close(); throw error }
    }
    func makeCloseMarker(binding: AuthorityMaintenanceBinding, gate: PreparationFileIdentity,
        account: RuntimeMaintenanceWindowRecord.Account) throws -> AuthorityMaintenanceCloseMarker {
        try validateRuntime()
        guard binding.accountID == account.accountID,
              let authority = configuration.codePolicy.entries.first(where: { $0.role == .authority && $0.active }) else { throw RuntimePreparationError.changedScope }
        return try .init(binding: binding, macID: configuration.command.macID, installationID: configuration.installationID,
            releaseDigest: configuration.releaseDigest, codeHash: authority.codeDirectoryHash,
            directoryID: account.directoryID, ownerUID: account.ownerUID, gate: gate)
    }
    fileprivate func prepareCloseMarker(service: AuthorityWakeService) async throws -> (@Sendable () throws -> Void)? {
        let stop = try await maintenanceCommands.beginStop()
        try stop.validate()
        guard let admission = service.armedMaintenanceCloseAdmission() else { return nil }
        let (current, _) = try await service.nativeMaintenanceScope()
        guard current === admission else { return nil }
        let configuration = configuration, path = path, requirement = requirement, selfPath = selfPath
        return try Self.prepareCloseMarker(stop: stop, admission: admission, activity: releaseActivity,
            owner: 0, openDirectory: { marker in
                let path = try RuntimePreparationPaths(accountID: marker.binding.accountID).serviceDirectory
                return try ProtectedSetupDirectory(anchor: "/", relativePath: String(path.dropFirst()), owner: 0,
                    visibility: .sharedMetadata, createIfMissing: false)
            }, verifyCurrent: {
                guard getuid() == 0, geteuid() == 0, try ProtectedServiceConfiguration.read(path: path) == configuration.canonicalBytes,
                      try DynamicCodeValidation.selfPath() == selfPath else { throw RuntimePreparationError.changedScope }
                try DynamicCodeValidation.validateSelf(requirement: requirement)
            })
    }
    /// Ordinary-owner fixtures use the same preparer. Root cannot enter through this path.
    static func prepareOwnedCloseMarker(owner: uid_t, commands: AuthorityMaintenanceCommandExclusion,
        admission: AuthorityMaintenancePairingAdmission, activity: ReleaseActivityBarrier,
        directory: ProtectedSetupDirectory) async throws -> (@Sendable () throws -> Void)? {
        guard owner > 0, getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
        try directory.validate()
        let location = URL(fileURLWithPath: directory.path)
        let anchor = location.deletingLastPathComponent().path, name = location.lastPathComponent
        let stop = try await commands.beginStop(); try stop.validate()
        return try prepareCloseMarker(stop: stop, admission: admission, activity: activity, owner: owner,
            openDirectory: { _ in
                try ProtectedSetupDirectory(anchor: anchor, relativePath: name, owner: owner,
                    visibility: .sharedMetadata, createIfMissing: false)
            }, verifyCurrent: {
                guard getuid() == owner, geteuid() == owner else { throw JournalLeaseError.invalidated }
            })
    }
    private static func prepareCloseMarker(stop: AuthorityMaintenanceCommandExclusion.Stop,
        admission: AuthorityMaintenancePairingAdmission, activity: ReleaseActivityBarrier, owner: uid_t,
        openDirectory: @escaping @Sendable (AuthorityMaintenanceCloseMarker) throws -> ProtectedSetupDirectory,
        verifyCurrent: @escaping @Sendable () throws -> Void) throws -> (@Sendable () throws -> Void)? {
        try stop.validate(); try verifyCurrent()
        guard let marker = try admission.claimCloseMarker() else { return nil }
        let activity = try activity.acquireShared()
        return {
            defer { activity.close() }
            func verify() throws {
                try stop.validate(); try verifyCurrent(); try activity.validate(); try admission.requireCloseMarker(marker)
            }
            try verify()
            let directory = try openDirectory(marker)
            defer { directory.close() }
            let previous = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path,
                relativePath: AuthorityMaintenanceCloseMarker.fileName, owner: owner)
            if let previous {
                let old = try AuthorityMaintenanceCloseMarker.decode(previous)
                guard old.binding.accountID == marker.binding.accountID, old.macID == marker.macID,
                      old.installationID == marker.installationID, old.directoryID == marker.directoryID else { throw RuntimePreparationError.changedScope }
            }
            try verify()
            guard try stop.claimClosePublication() else { return }
            try AdministrativeSetupPublication.replaceMaintenanceCloseMarker(marker.encoded, expected: previous,
                directory: directory, owner: owner, verify: verify)
            try AuthorityMaintenanceCloseMarker.readback(marker, directory: directory, owner: owner); try verify()
        }
    }
    /// Both installed and ordinary-owner runners join the command owner before closing their actual resources.
    static func maintenanceRuntimeInstance(commands: AuthorityMaintenanceCommandExclusion,
        start: @escaping @Sendable () async throws -> Void,
        close: @escaping @Sendable () async throws -> Void,
        retired: @escaping @Sendable () async -> Bool,
        prepareCloseMarker: @escaping @Sendable () async throws -> (@Sendable () throws -> Void)?) -> AuthorityRuntimeInstance {
        var instance = AuthorityRuntimeInstance(start: start, close: {
            var failure: (any Error)?
            var stop: AuthorityMaintenanceCommandExclusion.Stop?
            do { stop = try await commands.beginStop(); try stop?.validate() } catch { failure = error }
            defer { withExtendedLifetime(stop) {} }
            do { try await close() } catch { if failure == nil { failure = error } }
            if let failure { throw failure }
        }, retired: retired)
        instance.prepareCloseMarker = prepareCloseMarker
        return instance
    }
    /// A fresh expectation for one healthy maintenance readiness check. It reads the protected gateway runtime with the
    /// same loader and verification as the gateway extension monitor. No machine store or hold lock is held.
    func healthyMaintenanceReadiness() throws -> AuthorityHealthyMaintenanceReadiness {
        let activity = try releaseActivity.acquireShared(); defer { activity.close() }
        let verify: () throws -> Void = { [self] in try validateRuntime(); try activity.validate() }
        try verify()
        let expected = try AuthorityHealthyMaintenanceReadiness.current(accountID: configuration.command.accountID,
            configuredPhonePush: configuration.command.presence.wake.phonePush) {
            try GatewayRuntimeLoader.load(authority: configuration, verifyCurrent: verify)
        }
        try verify()
        return expected
    }
    func captureMaintenanceAccount() throws -> RuntimeMaintenanceWindowRecord.Account {
        try withGatewayRecoveryMachine { current, _ in
            guard configuration.jobPlacement == .systemAccount,
                  let account = try current.accountPreparation(ownerUID: configuration.command.callerUID),
                  account.accountID == configuration.command.accountID, account.storagePrepared,
                  account.installationID == configuration.installationID else { throw RuntimePreparationError.changedScope }
            var directory = account.directoryID.uuid
            return try .init(accountID: account.accountID, ownerUID: account.ownerUID, directoryID: withUnsafeBytes(of: &directory) { Data($0) })
        }
    }
    /// One short protected command read. No machine store escapes or survives an await.
    func validateMaintenanceCommand(_ request: AuthorityMaintenanceChannelRequest, account: RuntimeMaintenanceWindowRecord.Account,
        incarnation: Data, admission: AuthorityMaintenancePairingAdmission) throws {
        guard account.accountID == configuration.command.accountID, account.ownerUID == configuration.command.callerUID else {
            throw RuntimePreparationError.changedScope
        }
        let armed = try request.action == .reopen ? request.binding.map { binding in
            _ = try admission.reopenTarget(matching: binding); return binding
        } : nil
        try withGatewayRecoveryMachine { current, release in
            let row = try current.runtimeMaintenanceCommandRecord(request, account: account, incarnation: incarnation,
                armedBinding: armed, candidate: release)
            if request.action == .open {
                guard let hold = admissionStartup?.maintenanceHold else { throw RuntimePreparationError.changedScope }
                try hold.retain(row)
            }
        }
    }
    func captureHealthyMaintenanceOpen(_ request: AuthorityMaintenanceChannelRequest,
        account: RuntimeMaintenanceWindowRecord.Account, incarnation: Data) throws -> RuntimeMaintenanceWindowRecord? {
        guard request.action == .open, account.accountID == configuration.command.accountID,
              account.ownerUID == configuration.command.callerUID else { throw RuntimePreparationError.changedScope }
        return try withGatewayRecoveryMachine { current, release in
            let row = try current.runtimeMaintenanceHealthyRecord(request, account: account, incarnation: incarnation, candidate: release)
            if let row {
                guard let hold = admissionStartup?.maintenanceHold else { throw RuntimePreparationError.changedScope }
                try hold.requireHealthyStartup(row)
            }
            return row
        }
    }
    func reopenHealthyMaintenance(_ request: AuthorityMaintenanceChannelRequest, restoring: RuntimeMaintenanceWindowRecord,
        account: RuntimeMaintenanceWindowRecord.Account, incarnation: Data, releaseBinding: () throws -> Void) throws {
        guard request.action == .reopen, let binding = request.binding,
              account.accountID == configuration.command.accountID, account.ownerUID == configuration.command.callerUID,
              let hold = admissionStartup?.maintenanceHold else { throw RuntimePreparationError.changedScope }
        try withGatewayRecoveryMachine { current, release in
            guard let row = try current.runtimeMaintenanceHealthyRecord(request, account: account, incarnation: incarnation,
                restoring: restoring, candidate: release) else { throw RuntimePreparationError.changedScope }
            try hold.reopenHealthy(row, restoring: restoring, binding: binding, incarnation: incarnation) {
                try releaseBinding()
                guard try current.runtimeMaintenanceHealthyRecord(request, account: account, incarnation: incarnation,
                    restoring: restoring, candidate: release) == row else { throw RuntimePreparationError.changedScope }
            }
        }
    }
    /// Each call owns and closes a fresh protected read. The operation supplies its actual admission epoch.
    func captureUnboundMaintenanceRecord(_ request: AuthorityMaintenanceUnboundRequest,
        account: RuntimeMaintenanceWindowRecord.Account, incarnation: Data) throws -> RuntimeMaintenanceWindowRecord {
        guard account.accountID == configuration.command.accountID,
              account.ownerUID == configuration.command.callerUID else { throw RuntimePreparationError.changedScope }
        return try withGatewayRecoveryMachine { current, release in
            try current.runtimeMaintenanceUnboundCommandRecord(request, account: account,
                incarnation: incarnation, candidate: release)
        }
    }
    /// Called only by the accepted endpoint after its original binding check and before releasing that binding.
    func reopenMaintenanceAdmission(_ request: AuthorityMaintenanceChannelRequest, account: RuntimeMaintenanceWindowRecord.Account,
        incarnation: Data, admission: AuthorityMaintenancePairingAdmission, releaseBinding: () throws -> Void) throws {
        guard request.action == .reopen, let binding = request.binding,
              let hold = admissionStartup?.maintenanceHold else { throw RuntimePreparationError.changedScope }
        _ = try admission.reopenTarget(matching: binding)
        let armed = binding
        try withGatewayRecoveryMachine { current, release in
            let row = try current.runtimeMaintenanceCommandRecord(request, account: account, incarnation: incarnation,
                armedBinding: armed, candidate: release)
            try hold.reopen(row, binding: armed, incarnation: incarnation) {
                try releaseBinding()
                guard try current.runtimeMaintenanceCommandRecord(request, account: account, incarnation: incarnation,
                    armedBinding: armed, candidate: release) == row else { throw RuntimePreparationError.changedScope }
            }
        }
    }
    /// Close each capture handle before the real admission probe. A second protected read binds the observation.
    func observeMaintenanceGate(_ request: AuthorityMaintenanceGateRequest, account: RuntimeMaintenanceWindowRecord.Account,
        incarnation: Data) throws -> AuthorityMaintenanceGateResponse {
        guard incarnation.count == 16, account.accountID == configuration.command.accountID,
              account.ownerUID == configuration.command.callerUID,
              let startup = admissionStartup, let hold = startup.maintenanceHold else { throw RuntimePreparationError.changedScope }
        func read() throws -> RuntimeMaintenanceWindowRecord {
            try withGatewayRecoveryMachine { current, release in
                try AuthorityMaintenanceGateRequest.requireFormats(release)
                return try current.runtimeMaintenanceGateRecord(request, account: account, candidate: release)
            }
        }
        return try AuthorityMaintenanceGateObservation.capture(request: request, incarnation: incarnation,
            hold: hold, boundary: startup.boundary, read: read)
    }
    /// Capture eligibility before check-in closes the startup machine writer.
    func captureUpdateSchedulingStartup() -> AuthorityUpdateSchedulingStartupSnapshot {
        lock.withLock {
            .init {
                guard !taken else { throw InstalledAuthorityCommandError.unavailable }
                try validate()
                let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active })!
                let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
                let plan = try machine.runtimeActivation(accountID: configuration.command.accountID).plan
                let selected = try AuthorityUpdateSchedulingStartupSelection.capture(plan: plan,
                    configuration: configuration, release: release, bundlePath: bundle.path)
                if selected != nil, admissionStartup?.boundary.accountID != configuration.command.accountID {
                    throw InstalledAuthorityCommandError.unavailable
                }
                return selected
            }
        }
    }

    /// The phone supplies no candidate path. Its validator remains mandatory inside every account read.
    func withUpdateSchedulingCandidate<Value: Sendable>(journal: AuthorityJournal, binding: AuthorityPeerBinding,
        selection: AuthorityUpdateSchedulingStartupSelection,
        validateTransport: @Sendable (JournalTransaction) throws -> Void,
        _ body: (LiveUpdateSchedulingCandidate) throws -> Value) throws -> Value {
        guard binding.scope.macID == configuration.command.macID,
              binding.scope.accountID == configuration.command.accountID else { throw UpdateSchedulingCandidateLeaseError.wrongScope }
        return try withSelectedUpdateCandidate(journal: journal, selection: selection, validateAccount: { tx in
            try validateTransport(tx); try tx.requireDirectApprovalBinding(binding)
        }, body)
    }

    private func withSelectedUpdateCandidate<Value: Sendable>(journal: AuthorityJournal,
        selection: AuthorityUpdateSchedulingStartupSelection,
        validateAccount: @Sendable (JournalTransaction) throws -> Void,
        _ body: (LiveUpdateSchedulingCandidate) throws -> Value) throws -> Value {
        try withoutActuallyEscaping(validateAccount) { validator in
            try withGatewayRecoveryMachine { store, release in
                try selection.requireCurrent(plan: store.runtimeActivation(accountID: configuration.command.accountID).plan,
                    configuration: configuration, release: release, bundlePath: bundle.path)
                guard let selected = try store.updateCandidate(), selected.selected else { throw UpdateSchedulingJournalError.notOffered }
                let destination = try ReleaseDestinationLease.acquire(path: selected.preparation.parent)
                defer { destination.close() }
                let readPolicy: () throws -> AuthorityCodePolicy = {
                    try journal.read { transaction in
                        try AuthoritySelfValidation.validate(transaction: transaction)
                        try validator(transaction)
                        let trust = try transaction.approvalTrustSnapshot()
                        guard trust.macID == self.configuration.command.macID,
                              trust.accountID == self.configuration.command.accountID,
                              let policy = try transaction.codePolicy()?.policy else { throw AuthorityTransportAccessError.unconfigured }
                        return policy
                    }
                }
                let prepared = try UpdateSchedulingPreparedRelease.capture(attemptID: selected.preparation.id,
                    macID: configuration.command.macID, accountID: configuration.command.accountID, destination: destination,
                    store: store, readPolicy: readPolicy)
                return try prepared.withCurrentCandidateLease(macID: configuration.command.macID, accountID: configuration.command.accountID,
                    expected: selected, destination: destination, store: store, readPolicy: readPolicy, body)
            }
        }
    }

    /// Construction performs no migration. The service starts owned offer work only after check-in.
    func makeUpdateSchedulingStartup(selection: AuthorityUpdateSchedulingStartupSelection, journal: AuthorityJournal,
        signer: EnclaveAuthorityRequestSigner, clock: AuthorityClock) throws -> AuthorityUpdateSchedulingStartup {
        let wall: @Sendable () throws -> UInt64 = {
            let value = Date().timeIntervalSince1970 * 1000
            guard value.isFinite, value >= 0, value < Double(UInt64.max) else { throw AuthorityClockError.overflow }
            return UInt64(value)
        }
        let provider = try makePhoneUpdateSchedulingProvider(selection: selection, signer: signer,
            now: { try clock.now() }, wall: wall)
        let policy = try UpdateSchedulingJournalPolicy(clockEpoch: clock.epoch, challengeLifetimeMillis: 30_000,
            maximumOperations: 1024, payloadLimits: .init(maxBytes: 65_536, maxDepth: 16, maxItems: 4096),
            signingLimits: .init(maxBytes: 131_072, maxDepth: 16, maxItems: 4096))
        let offers = try AuthorityUpdateSchedulingOfferOwner(
            intervalMilliseconds: configuration.command.presence.wake.request.maintenanceIntervalMilliseconds) { [self] in
            do {
                return try withSelectedUpdateCandidate(journal: journal, selection: selection, validateAccount: { _ in }) { candidate in
                    try journal.refreshUpdateSchedulingOffer(candidate: candidate, policy: policy,
                        macID: configuration.command.macID, accountID: configuration.command.accountID).snapshot
                }
            } catch UpdateSchedulingJournalError.notOffered { return nil }
        }
        return .init(provider: provider, offers: offers)
    }

    /// This factory does not select a candidate, migrate storage or advertise a feature.
    func makePhoneUpdateSchedulingProvider(selection: AuthorityUpdateSchedulingStartupSelection, signer: EnclaveAuthorityRequestSigner,
        now: @escaping @Sendable () throws -> AuthorityMoment,
        wall: @escaping @Sendable () throws -> UInt64) throws -> AuthorityPhoneUpdateSchedulingProvider {
        guard signer.macID == configuration.command.macID, signer.accountID == configuration.command.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        return { [self] journal, binding, frame, validateTransport in
            try withUpdateSchedulingCandidate(journal: journal, binding: binding, selection: selection, validateTransport: validateTransport) { candidate in
                try journal.exchangeUpdateScheduling(candidate: candidate, frame: frame, binding: binding,
                    signer: signer, validateTransport: validateTransport, now: now, wall: wall)
            }
        }
    }

    func gatewayRecoveryStatus() throws -> AuthorityGatewayRecoverySnapshot.Status {
        try withGatewayRecoveryMachine { machine, _ in
            try AuthorityGatewayRecoverySnapshot.status(machine: machine, authority: configuration)
        }
    }
    private func verifyGatewayRecovery(_ snapshot: AuthorityGatewayRecoverySnapshot) throws {
        try withGatewayRecoveryMachine { machine, release in
            try snapshot.withPublicationScope(machine: machine, authority: configuration) { scope in
                try scope.verifyNative(release, verifyCurrent: validateRuntime)
            }
        }
    }
    /// The shared release token covers the complete authenticated exchange. Every metadata read closes its own writer.
    private func withGatewayRecoveryChannel<T: Sendable>(_ snapshot: AuthorityGatewayRecoverySnapshot,
        role: GatewaySettingsConsumerRole, generation: UUID?,
        operation: @Sendable (GatewaySettingsConsumerChannel) async throws -> T) async throws -> T {
        let activity = try releaseActivity.acquireShared(); defer { activity.close() }
        let verify: @Sendable () throws -> Void = { [self] in
            try activity.validate(); try verifyGatewayRecovery(snapshot); try activity.validate()
        }
        try verify(); try Task.checkCancellation()
        let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active })!
        let release = try SignedReleaseInspection.inspect(bundle, teamID: app.teamID, appIdentifier: app.identifier)
        try configuration.validateRelease(release, bundlePath: bundle.path)
        let channel = try GatewaySettingsConsumerChannel.recovery(role: role,
            services: snapshot.plan.pair.authority.material.runtime.services, codePolicy: configuration.codePolicy,
            release: release, expectedGeneration: generation, verifyCurrent: verify)
        do {
            let result = try await operation(channel)
            await channel.close(); try verify(); try Task.checkCancellation()
            return result
        } catch { await channel.close(); throw error }
    }
    func makeGatewayRecoveryAccess(service: AuthorityWakeService) throws -> AuthorityGatewayRecoveryAccess {
        guard configuration.gatewaySettingsControlEnabled,
              service.gatewaySettingsBinding?.accountID == configuration.command.accountID else {
            throw GatewayPreparationError.changedScope
        }
        return try .init(service: service, operations: .init(verifyCurrent: { [self] in try validateRuntime() },
            capture: { [self] id in
                try withGatewayRecoveryMachine { machine, release in
                    let snapshot = try AuthorityGatewayRecoverySnapshot.load(machine: machine, authority: configuration, attemptID: id)
                    try snapshot.withPublicationScope(machine: machine, authority: configuration) { scope in
                        try scope.verifyNative(release, verifyCurrent: validateRuntime)
                    }
                    return snapshot
                }
            }, verify: { [self] snapshot in try verifyGatewayRecovery(snapshot) },
            publish: { [self] snapshot, ticket in
                try withGatewayRecoveryMachine { machine, release in
                    try snapshot.withPublicationScope(machine: machine, authority: configuration) { scope in
                        _ = try GatewayRuntimeSettingsRecoveryPublication.prepare(scope, release: release,
                            verifyCurrent: validateRuntime, requireRootPaused: ticket.requireValid)
                    }
                }
            }, control: { [self] snapshot, role, action, generation in
                try await withGatewayRecoveryChannel(snapshot, role: role, generation: generation) { channel in
                    try await channel.execute(snapshot.plan.fence, action: action)
                }
            }, observe: { [self] snapshot, role in
                try await withGatewayRecoveryChannel(snapshot, role: role, generation: nil) { channel in
                    try await channel.observeBinding()
                }
            }, remove: { [self] snapshot, ticket, proof in
                try withGatewayRecoveryMachine { machine, release in
                    try snapshot.withPublicationScope(machine: machine, authority: configuration) { scope in
                        _ = try GatewayRuntimeSettingsRecoveryPublication.removeAccepted(scope, release: release,
                            verifyCurrent: validateRuntime, requireFreshAcceptance: {
                                try ticket.requireValid(); try proof.requireValid(for: snapshot.plan)
                            })
                    }
                }
            }))
    }

    func close() throws {
        try lock.withLock {
            guard !closed else { return }
            try machine.close(); admissionStartup?.maintenanceHold?.close(); admissionStartup?.recovery.close(); placement.close(); startupActivity?.close(); startupActivity = nil; closed = true
        }
    }
    deinit { try? machine.close(); admissionStartup?.maintenanceHold?.close(); admissionStartup?.recovery.close(); placement.close() }
}

extension AuthorityRuntimeRunner {
    /// Restores one configured command runtime from current protected installation state on every attempt.
    public init(installedCommandConfigurationPath: String, initialRetryMilliseconds: Int = 1000,
                maximumRetryMilliseconds: Int = 30_000, monitorMilliseconds: Int = 250,
                report: @escaping @Sendable (Status) -> Void) throws {
        try self.init(installedCommandConfigurationPath: installedCommandConfigurationPath,
            initialRetryMilliseconds: initialRetryMilliseconds, maximumRetryMilliseconds: maximumRetryMilliseconds,
            monitorMilliseconds: monitorMilliseconds, retainedStartup: nil, report: report)
    }

    init(installedCommandConfigurationPath: String, initialRetryMilliseconds: Int = 1000,
        maximumRetryMilliseconds: Int = 30_000, monitorMilliseconds: Int = 250,
        retainedStartup: RetainedSetupAuthorityStartup?, report: @escaping @Sendable (Status) -> Void) throws {
        try self.init(initialRetryMilliseconds: initialRetryMilliseconds, maximumRetryMilliseconds: maximumRetryMilliseconds,
            monitorMilliseconds: monitorMilliseconds, open: {
                let registration = try InstalledAuthorityCommandRegistration.open(path: installedCommandConfigurationPath,
                    retainedStartup: retainedStartup)
                do {
                    let startupView = try retainedStartup?.makeStartupView()
                    let optionalStartup: AuthorityGatewaySettingsStartupRecovery.Snapshot
                    if registration.configuration.command.presence.wake.phonePush == nil {
                        optionalStartup = try registration.captureGatewaySettingsStartup()
                    } else { optionalStartup = .absent }
                    let schedulingFactory: AuthorityUpdateSchedulingStartupFactory?
                    switch registration.captureUpdateSchedulingStartup() {
                    case .selected(let selection):
                        schedulingFactory = { journal, signer, clock in
                            try registration.makeUpdateSchedulingStartup(selection: selection, journal: journal, signer: signer, clock: clock)
                        }
                    case .unsupported, .unavailable:
                        schedulingFactory = nil
                    }
                    let service = try AuthorityWakeService.openInstalled(configuration: registration.configuration.command,
                        takingRegisteredReceiveRight: { try registration.takeReceiveRight() },
                        releaseActivity: registration.releaseActivity,
                        updateAdmission: registration.admissionStartup?.boundary, updateSchedulingFactory: schedulingFactory,
                        preparePermanentReplay: { try registration.preparePermanentReplay($0) },
                        reconcileExpired: Self.reconcileCoordinatorExpiration)
                    let recovery = AuthorityGatewaySettingsStartupRecovery(snapshot: optionalStartup, service: service,
                        reload: { try registration.reloadGatewaySettingsStartup() })
                    let consumerRecovery = AuthorityGatewayRecoverySupervisor(operations: .init(
                        status: { try registration.gatewayRecoveryStatus() },
                        makeCoordinator: { try registration.makeGatewayRecoveryAccess(service: service).makeCoordinator() }))
                    let monitor: AuthorityGatewayExtensionMonitor?
                    if registration.configuration.command.presence.wake.phonePush == nil {
                        monitor = try AuthorityGatewayExtensionMonitor {
                            do {
                                try Task.checkCancellation()
                                let activity = try registration.releaseActivity.acquireShared()
                                defer { activity.close() }
                                let verify: @Sendable () throws -> Void = {
                                    try registration.validateRuntime(); try activity.validate()
                                }
                                guard try await recovery.prepare(verifyCurrent: verify) else {
                                    await service.suspendPhonePush(); return nil
                                }
                                guard try await consumerRecovery.refresh() else {
                                    await service.suspendPhonePush(); return nil
                                }
                                guard let loaded = try GatewayRuntimeLoader.load(authority: registration.configuration, verifyCurrent: verify) else {
                                    await service.suspendPhonePush(); return nil
                                }
                                try Task.checkCancellation()
                                _ = try await service.installPhonePush(loaded.configuration.material.phonePush,
                                    commitDigest: loaded.commit.observationDigest, verifyCurrent: verify)
                                try verify(); try Task.checkCancellation()
                                return try loaded.commit.observationDigest
                            } catch {
                                await service.suspendPhonePush(); throw error
                            }
                        }
                    } else { monitor = nil }
                    let settings = try AuthorityGatewaySettingsListenerSupervisor {
                        guard registration.configuration.gatewaySettingsControlEnabled else { return nil }
                        return AuthorityGatewaySettingsRuntime {
                            try registration.makeGatewaySettingsListener(service: service)
                        }
                    }
                    let maintenance = AuthorityMaintenanceStartup.prepare { try registration.prepareMaintenance(service: service) }
                    return InstalledAuthorityCommandRegistration.maintenanceRuntimeInstance(commands: registration.maintenanceCommands, start: {
                        let activity = try registration.releaseActivity.acquireShared()
                        do {
                            _ = try await recovery.prepare(verifyCurrent: {
                                try registration.validateRuntime(); try activity.validate()
                            })
                            try activity.validate(); activity.close()
                        } catch { activity.close(); throw error }
                        try await AuthorityMaintenanceStartup.start(service: { try await service.start() }, maintenance: maintenance,
                            after: {
                                try startupView?.start()
                                try await settings.start(); try await monitor?.start()
                            })
                    }, close: {
                        await monitor?.close(); await consumerRecovery.close(); await settings.close()
                        var failure: (any Error)?
                        do { try await startupView?.closeAndWait() } catch { failure = error }
                        do { try await service.close() } catch { if failure == nil { failure = error } }
                        do { try registration.close() } catch { if failure == nil { failure = error } }
                        if let failure { throw failure }
                    }, retired: {
                        if let retainedStartup {
                            do { try retainedStartup.validate() } catch { return true }
                        }
                        return await service.isRetired
                    },
                    prepareCloseMarker: { try await registration.prepareCloseMarker(service: service) })
                } catch { try? registration.close(); throw error }
            }, report: report)
    }
}
