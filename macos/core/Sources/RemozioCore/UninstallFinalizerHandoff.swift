import Darwin
import Foundation

/// Authenticated Setup code supplies the verified plan and keeps admission closed while arming the child.
struct UninstallFinalizerHandoff {
    struct Armed {
        let attempt: UUID
        let pid: pid_t
        let channel: UninstallFinalizerChannel
        let publishDelivery: () throws -> Void

        func discard() {
            try? channel.handle.close()
        }

        /// The outgoing reply holds its own descriptor. This original cannot keep the child alive after app exit.
        func takeReplyEndpoint() throws -> FileHandle {
            do {
                try publishDelivery()
                let descriptor = fcntl(channel.handle.fileDescriptor, F_DUPFD_CLOEXEC, 32)
                guard descriptor >= 0 else { throw JournalLeaseError.system(errno) }
                let outgoing = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
                try channel.handle.close()
                return outgoing
            } catch {
                discard()
                throw error
            }
        }
    }

    static func arm(plan: UninstallRemovalPlan, sourceJournal: UninstallRemovalJournal,
                    until deadline: ContinuousClock.Instant, verify: () throws -> Void) throws -> Armed {
        guard getuid() == 0, geteuid() == 0, sourceJournal.owner == 0 else { throw JournalLeaseError.rootRequired }
        try verify()
        let root = try validateProtectedRoot(plan)
        let proposed = UninstallFinalizerBinding(attempt: UUID(), planDigest: try plan.digest,
            protectedRoot: root, daemonPID: getpid())
        let installation = plan.drain.installationID
        let custody = try UninstallFinalizerCustody.acquire(installation: installation, binding: proposed, verifying: verify)
        func verifyHandoff() throws {
            try verify()
            try custody.validate()
            guard try validateProtectedRoot(plan) == root else { throw UninstallDrainError.wrongInstallation }
        }
        guard let unregister = plan.effects.firstIndex(of: .unregisterSetup),
              try sourceJournal.position(for: plan) == .init(next: unregister, hasIntent: false) else {
            throw UninstallDrainError.invalidRecord
        }
        let attempt = try custody.attempts.reserve(plan: plan, binding: proposed, verify: verifyHandoff,
            requireRegistered: requireSetupRegistered, requireChildExited: { child in
                guard child.observeExit(until: deadline) != .unconfirmed else { throw JournalLeaseError.busy }
            })
        let binding = attempt.binding
        try UninstallRecoveryJournal(directory: custody.directory, owner: 0).publish(
            UninstallRecoveryAuthority.capture(plan), as: .authority, verify: verifyHandoff)
        try custody.shortcut.reconcile(plan, verify: {
            try verifyHandoff()
            try UninstallRemovalPermission.requireFullDiskAccess()
        })
        try attempt.journal.prepare(plan, binding: binding, source: sourceJournal, verify: verifyHandoff)
        let ready = try UninstallFinalizerProcess.spawn(installation: installation, binding: binding, custody: custody.descriptor,
            until: deadline, verify: verifyHandoff, retainChild: { pid in
                try attempt.retainChild(RetainedSetupProcessIdentity.observeSpawnedChild(pid), verify: verifyHandoff)
            })
        return .init(attempt: binding.attempt, pid: ready.pid, channel: ready.channel, publishDelivery: {
            try attempt.journal.advance(to: .mayHaveBeenDelivered, plan: plan, binding: binding, verify: {
                try custody.validate()
                guard ContinuousClock.now < deadline, let child = try attempt.childIdentity(),
                      child == (try RetainedSetupProcessIdentity.observeSpawnedChild(ready.pid)),
                      try validateProtectedRoot(plan) == root else {
                    throw UninstallFinalizerExecution.Failure.wrongAttempt
                }
                try custody.shortcut.verifyRetired(plan, verifying: custody.validate)
            })
        })
    }

    static func canPrepare(_ plan: UninstallRemovalPlan) throws -> Bool {
        try requireSetupRegistered()
        let directory: ProtectedSetupDirectory
        do {
            directory = try UninstallFinalizerCustody.openDirectory(installation: plan.drain.installationID, create: false)
        } catch JournalLeaseError.system(ENOENT) {
            return true
        }
        let root = try validateProtectedRoot(plan)
        let deadline = ContinuousClock.now + .seconds(2)
        return try UninstallFinalizerAttempts(directory: directory, owner: 0).canPrepare(plan: plan, protectedRoot: root) {
            $0.observeExit(until: deadline) != .unconfirmed
        }
    }

    /// The caller can reach this only through Setup's fixed child mode. Every effect still requires inherited custody.
    struct Child {
        let started: ContinuousClock.Instant
        let session: UninstallFinalizerExecution.Session
        let channel: UninstallFinalizerChannel
        let custody: UninstallFinalizerCustody
        let plan: UninstallRemovalPlan
        let binding: UninstallFinalizerBinding
        let journal: UninstallFinalizerJournal
        let profile: PackageBootstrapProfile
        let appIdentifier: String
        let authority: UninstallRecoveryAuthority

        static func accept() throws -> Child {
            let process = try UninstallFinalizerProcess.beginChild()
            let deadline = process.started + UninstallFinalizerExecution.maximumLifetime
            guard case let .prepare(installation, binding) = try process.channel.receive(until: deadline),
                  binding.daemonPID == process.parent, getppid() == process.parent else {
                throw UninstallFinalizerExecution.Failure.wrongAttempt
            }
            let custody = try UninstallFinalizerCustody.inherit(installation: installation, binding: binding)
            let plans = UninstallRemovalJournal(directory: custody.directory, owner: 0)
            guard let plan = try plans.plan(), plan.drain.installationID == installation,
                  try UninstallFinalizerHandoff.validateProtectedRoot(plan) == binding.protectedRoot else { throw UninstallDrainError.invalidRecord }
            let attempt = try custody.attempts.current(plan: plan, binding: binding)
            guard try attempt.journal.phase(plan, binding: binding) == .unregisterIntent else {
                throw UninstallDrainError.invalidRecord
            }
            let (profile, appIdentifier) = try UninstallFinalizerHandoff.validateChildSignature(plan)
            try UninstallDrainCoordinator.verifyLegacyFinalizerPlan(plan)
            let authority = try UninstallRecoveryAuthority.capture(plan)
            try authority.verifyCarrier(profile)
            try custody.validate()
            guard getppid() == process.parent else { throw UninstallFinalizerExecution.Failure.wrongAttempt }
            return .init(started: process.started, session: process.session, channel: process.channel,
                custody: custody, plan: plan, binding: binding, journal: attempt.journal,
                profile: profile, appIdentifier: appIdentifier, authority: authority)
        }

        func finish(verifyJobsAbsent: @escaping () throws -> Void,
                    inspectRetirement: @escaping () throws -> UninstallFinalizerExecution.Retirement,
                    retire: @escaping () throws -> Void,
                    enter: @escaping (UninstallFinalizerEntry.Step) -> Void) throws {
            let deadline = started + UninstallFinalizerExecution.maximumLifetime
            let execution = UninstallFinalizerExecution(journal: journal, plan: plan, binding: binding,
                session: session, started: started, now: { .now }, verifyOwnership: custody.validate,
                verifyJobsAbsent: verifyJobsAbsent, inspectRetirement: inspectRetirement, retire: retire, enter: enter)
            try execution.verifyLive()
            enter(.awaitUnregistration)
            try channel.send(.ready(attempt: binding.attempt, pid: session.pid), until: deadline)
            guard case .serviceManagementCleared(let attempt) = try channel.receive(until: deadline) else {
                throw UninstallFinalizerExecution.Failure.registrationUnverified
            }
            try execution.complete(.init(attempt: attempt, registration: .notRegistered))
        }

        func finishNatively(enter: @escaping (UninstallFinalizerEntry.Step) -> Void) throws {
            enter(.checkFiles)
            let root = URL(fileURLWithPath: plan.preview.protectedRootPath)
            let parent = try ProtectedSetupDirectory(anchor: "/",
                relativePath: String(root.deletingLastPathComponent().path.dropFirst()),
                owner: 0, visibility: .sharedMetadata, createIfMissing: false)
            defer { parent.close() }
            let retirement = UninstallFinalizerRetirement(source: parent, sourceName: root.lastPathComponent,
                quarantine: custody.directory, quarantineName: binding.attempt.uuidString.lowercased(),
                identity: binding.protectedRoot, owner: 0)
            try custody.shortcut.verifyRetired(plan, verifying: custody.validate)
            guard try retirement.inspect() == .exact else { throw UninstallFinalizerExecution.Failure.retirementUnverified }
            let deadline = started + UninstallFinalizerExecution.maximumLifetime
            var fullDiskAccessReset = false
            try finish(verifyJobsAbsent: {
                enter(.checkSetupExit)
                try Self.requireDaemonAbsent(binding.daemonPID)
                enter(.checkJobs)
                try UninstallFinalizerJobAbsence.verify(plan: plan)
                enter(.checkShortcut)
                try custody.shortcut.verifyRetired(plan, verifying: custody.validate)
            }, inspectRetirement: retirement.inspect, retire: {
                try retirement.retire(beforeMove: {
                    fullDiskAccessReset = resetFullDiskAccess(until: deadline)
                }, verifying: {
                    try custody.validate()
                    try UninstallDrainCoordinator.verifyLegacyFinalizerPlan(plan)
                    try custody.shortcut.verifyRetired(plan, verifying: custody.validate)
                    guard ContinuousClock.now < deadline else {
                        throw UninstallFinalizerExecution.Failure.expired
                    }
                    guard try UninstallFinalizerHandoff.validateProtectedRoot(plan) == binding.protectedRoot else {
                        throw UninstallDrainError.wrongInstallation
                    }
                })
            }, enter: enter)
            enter(.deleteFiles)
            try UninstallPackageRecovery.completeFromFinalizer(plan: plan, profile: profile, authority: authority,
                custody: custody, binding: binding, deadline: deadline) {
                    try channel.send(.completed(attempt: binding.attempt, fullDiskAccessReset: fullDiskAccessReset), until: deadline)
                }
        }

        private func resetFullDiskAccess(until deadline: ContinuousClock.Instant) -> Bool {
            guard ContinuousClock.now + .seconds(4) < deadline else { return false }
            return (try? BoundedNativeCommand.run(executable: "/usr/bin/tccutil",
                arguments: ["reset", "SystemPolicyAllFiles", appIdentifier], timeoutMilliseconds: 3_000).exitCode) == 0
        }

        static func requireDaemonAbsent(_ pid: pid_t) throws {
            guard pid > 1 else { throw UninstallFinalizerExecution.Failure.wrongSession }
            guard Darwin.kill(pid, 0) == -1 else { throw JournalLeaseError.busy }
            guard errno == ESRCH else { throw JournalLeaseError.system(errno) }
        }
    }

    private static func validateProtectedRoot(_ plan: UninstallRemovalPlan) throws -> UninstallPreview.FileIdentity {
        let directory = URL(fileURLWithPath: MachineBootstrap.machineDirectory).deletingLastPathComponent()
        guard plan.preview.protectedRootPath == directory.path, plan.preview.bundlePath == MachineBootstrap.bundlePath else {
            throw UninstallDrainError.wrongInstallation
        }
        let parent = try ReleaseDestinationLease.acquire(path: directory.deletingLastPathComponent().path)
        defer { parent.close() }
        let bundle = URL(fileURLWithPath: MachineBootstrap.bundlePath)
        let appParent = try ReleaseDestinationLease.acquire(path: bundle.deletingLastPathComponent().path)
        defer { appParent.close() }
        guard try UninstallPreview.FileIdentity(appParent.preparationCopyIdentity(name: bundle.lastPathComponent)) == plan.preview.bundleIdentity else {
            throw UninstallDrainError.wrongInstallation
        }
        try appParent.validate()
        return try .init(parent.preparationCopyIdentity(name: directory.lastPathComponent))
    }

    private static func requireSetupRegistered() throws {
        let label = AdministrativeSetupConfiguration.serviceName
        let target = "system/" + label
        let executable = MachineBootstrap.bundlePath + "/" + AdministrativeSetupConfiguration.executablePath
        let plist = MachineBootstrap.bundlePath + "/Contents/Library/LaunchDaemons/" + AdministrativeSetupConfiguration.plistName
        guard getppid() == 1, try DynamicCodeValidation.selfPath() == executable else {
            throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", target],
            timeoutMilliseconds: 3_000)
        guard result.exitCode == 0, result.errorOutput.isEmpty else {
            throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
        let observation = try LaunchdJobObservation.decode(result.output, target: target)
        guard observation.kind == "LaunchDaemon", observation.path == plist, observation.program == executable,
              observation.processID == getpid(), observation.endpoints == [label] else {
            throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
    }

    private static func validateChildSignature(_ plan: UninstallRemovalPlan) throws -> (PackageBootstrapProfile, String) {
        let configuration = try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath)
        guard configuration.macID == plan.drain.macID, configuration.installationID == plan.drain.installationID,
              configuration.releaseDigest == plan.drain.releaseDigest,
              configuration.machineDirectory == MachineBootstrap.machineDirectory,
              let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              let app = configuration.codePolicy.entries.first(where: { $0.role == .app && $0.active }) else {
            throw UninstallDrainError.wrongInstallation
        }
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        try DynamicCodeValidation.validateSelf(requirement: policy.requirement
            + " and info[\"RemozioSecurityGeneration\"] = \"\(setup.installedGeneration)\"")
        let release = try SignedReleaseInspection.inspect(URL(fileURLWithPath: MachineBootstrap.bundlePath),
            teamID: app.teamID, appIdentifier: app.identifier)
        try configuration.validate(release: release)
        let profile = try PackageBootstrapProfile(teamID: setup.teamID, setupHash: setup.codeDirectoryHash,
            releaseDigest: configuration.releaseDigest)
        return (profile, app.identifier)
    }
}
