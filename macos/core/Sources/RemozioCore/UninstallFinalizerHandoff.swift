import Darwin
import Foundation

/// Authenticated Setup code supplies the verified plan and keeps admission closed while arming the child.
struct UninstallFinalizerHandoff {
    struct Armed {
        let attempt: UUID
        let pid: pid_t
        let channel: UninstallFinalizerChannel

        /// The outgoing reply holds its own descriptor. This original cannot keep the child alive after app exit.
        func takeReplyEndpoint() throws -> FileHandle {
            let descriptor = fcntl(channel.handle.fileDescriptor, F_DUPFD_CLOEXEC, 32)
            guard descriptor >= 0 else { throw JournalLeaseError.system(errno) }
            let outgoing = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            try channel.handle.close()
            return outgoing
        }
    }

    static func arm(plan: UninstallRemovalPlan, sourceJournal: UninstallRemovalJournal,
                    until deadline: ContinuousClock.Instant, verify: () throws -> Void) throws -> Armed {
        guard getuid() == 0, geteuid() == 0, sourceJournal.owner == 0 else { throw JournalLeaseError.rootRequired }
        try verify()
        let root = try validateProtectedRoot(plan)
        let binding = UninstallFinalizerBinding(attempt: UUID(), planDigest: try plan.digest,
            protectedRoot: root, daemonPID: getpid())
        let installation = plan.drain.installationID
        let custody = try UninstallFinalizerCustody.acquire(installation: installation, binding: binding, verifying: verify)
        func verifyHandoff() throws {
            try verify()
            try custody.validate()
            guard try validateProtectedRoot(plan) == root else { throw UninstallDrainError.wrongInstallation }
        }
        try custody.journal.prepare(plan, binding: binding, source: sourceJournal, verify: verifyHandoff)
        let ready = try UninstallFinalizerProcess.spawn(installation: installation, binding: binding, custody: custody.descriptor,
            until: deadline, verify: verifyHandoff)
        return .init(attempt: binding.attempt, pid: ready.pid, channel: ready.channel)
    }

    /// The caller can reach this only through Setup's fixed child mode. Every effect still requires inherited custody.
    struct Child {
        let started: ContinuousClock.Instant
        let session: UninstallFinalizerExecution.Session
        let channel: UninstallFinalizerChannel
        let custody: UninstallFinalizerCustody
        let plan: UninstallRemovalPlan
        let binding: UninstallFinalizerBinding

        static func accept() throws -> Child {
            let process = try UninstallFinalizerProcess.beginChild()
            let deadline = process.started + UninstallFinalizerExecution.maximumLifetime
            guard case let .prepare(installation, binding) = try process.channel.receive(until: deadline),
                  binding.daemonPID == process.parent, getppid() == process.parent else {
                throw UninstallFinalizerExecution.Failure.wrongAttempt
            }
            let custody = try UninstallFinalizerCustody.inherit(installation: installation, binding: binding)
            let journal = UninstallRemovalJournal(directory: custody.directory, owner: 0)
            guard let plan = try journal.plan(), plan.drain.installationID == installation,
                  try custody.journal.phase(plan, binding: binding) == .unregisterIntent,
                  try UninstallFinalizerHandoff.validateProtectedRoot(plan) == binding.protectedRoot else { throw UninstallDrainError.invalidRecord }
            try UninstallFinalizerHandoff.validateChildSignature(plan)
            try custody.validate()
            guard getppid() == process.parent else { throw UninstallFinalizerExecution.Failure.wrongAttempt }
            return .init(started: process.started, session: process.session, channel: process.channel,
                custody: custody, plan: plan, binding: binding)
        }

        func finish(verifyJobsAbsent: @escaping () throws -> Void,
                    inspectRetirement: @escaping () throws -> UninstallFinalizerExecution.Retirement,
                    retire: @escaping () throws -> Void) throws {
            let deadline = started + UninstallFinalizerExecution.maximumLifetime
            let execution = UninstallFinalizerExecution(journal: custody.journal, plan: plan, binding: binding,
                session: session, started: started, now: { .now }, verifyOwnership: custody.validate,
                verifyJobsAbsent: verifyJobsAbsent, inspectRetirement: inspectRetirement, retire: retire)
            try execution.verifyLive()
            try channel.send(.ready(attempt: binding.attempt, pid: session.pid), until: deadline)
            guard case .serviceManagementCleared(let attempt) = try channel.receive(until: deadline) else {
                throw UninstallFinalizerExecution.Failure.registrationUnverified
            }
            try execution.complete(.init(attempt: attempt, registration: .notRegistered))
        }

        func finishNatively() throws {
            let root = URL(fileURLWithPath: plan.preview.protectedRootPath)
            let parent = try ProtectedSetupDirectory(anchor: "/",
                relativePath: String(root.deletingLastPathComponent().path.dropFirst()),
                owner: 0, visibility: .sharedMetadata, createIfMissing: false)
            defer { parent.close() }
            let retirement = UninstallFinalizerRetirement(source: parent, sourceName: root.lastPathComponent,
                quarantine: custody.directory, quarantineName: binding.attempt.uuidString.lowercased(),
                identity: binding.protectedRoot, owner: 0)
            guard try retirement.inspect() == .exact else { throw UninstallFinalizerExecution.Failure.retirementUnverified }
            try finish(verifyJobsAbsent: {
                try Self.requireDaemonAbsent(binding.daemonPID)
                try UninstallFinalizerJobAbsence.verify(plan: plan)
                try PackageBootstrap.requireApplicationEntryAbsentForUninstall()
            }, inspectRetirement: retirement.inspect, retire: {
                try retirement.retire {
                    try custody.validate()
                    guard ContinuousClock.now < started + UninstallFinalizerExecution.maximumLifetime else {
                        throw UninstallFinalizerExecution.Failure.expired
                    }
                    guard try UninstallFinalizerHandoff.validateProtectedRoot(plan) == binding.protectedRoot else {
                        throw UninstallDrainError.wrongInstallation
                    }
                }
            })
        }

        static func requireDaemonAbsent(_ pid: pid_t) throws {
            guard pid > 1 else { throw UninstallFinalizerExecution.Failure.wrongSession }
            guard Darwin.kill(pid, 0) == -1 else { throw JournalLeaseError.busy }
            guard errno == ESRCH else { throw JournalLeaseError.system(errno) }
        }
    }

    private static func validateProtectedRoot(_ plan: UninstallRemovalPlan) throws -> UninstallPreview.FileIdentity {
        let directory = URL(fileURLWithPath: MachineBootstrap.machineDirectory).deletingLastPathComponent()
        guard plan.preview.protectedRootPath == directory.path, plan.preview.bundlePath == MachineBootstrap.bundlePath,
              plan.preview.applicationEntryIdentity == nil else {
            throw UninstallDrainError.wrongInstallation
        }
        try PackageBootstrap.requireApplicationEntryAbsentForUninstall()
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

    private static func validateChildSignature(_ plan: UninstallRemovalPlan) throws {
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
    }
}
