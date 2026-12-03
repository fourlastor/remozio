import Darwin
import Foundation

/// Package recovery can purge only quarantine produced by a completed, authorized retirement.
enum UninstallPackageRecovery {
    private static let support = "/Library/Application Support"
    private static let recordDirectory = "RemozioRecoveryReceipts"

    static func withOuterFence<T>(_ use: (ProtectedSetupDirectory) throws -> T) throws -> T {
        let parent = try ProtectedSetupDirectory(anchor: "/", relativePath: String(support.dropFirst()),
            owner: 0, visibility: .sharedMetadata, createIfMissing: false)
        return try parent.withSharedDirectory { fd in
            guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
                if errno == EWOULDBLOCK { throw JournalLeaseError.busy }
                throw JournalLeaseError.system(errno)
            }
            defer { _ = flock(fd, LOCK_UN) }
            return try use(parent)
        }
    }

    static func withInstallAdmission<T>(_ perform: () throws -> T) throws -> T {
        try withOuterFence { parent in
            try requireInstallAdmission(parent: parent, owner: 0)
            return try perform()
        }
    }

    static func requireInstallAdmission(parent: ProtectedSetupDirectory, owner: uid_t) throws {
        try requireNoClosing(parent: parent, owner: owner)
        if let root = try openOptional(parent: parent, name: UninstallFinalizerCustody.retainedName, owner: owner) {
            guard try root.withPrivateDirectory(UninstallFinalizerJobAbsence.readDirectory).isEmpty else {
                throw PackageBootstrapError.uninstallRecoveryRequired
            }
        }
    }

    static func requireNoClosing(parent: ProtectedSetupDirectory, owner: uid_t) throws {
        if let receipts = try openOptional(parent: parent, name: recordDirectory, owner: owner) {
            try receipts.withPrivateDirectory { fd in
                guard try UninstallRecoveryFiles.named(fd, UninstallRecoveryJournal.Record.closing.name) == nil else {
                    throw PackageBootstrapError.uninstallRecoveryRequired
                }
            }
        }
    }

    static func run(profile: PackageBootstrapProfile) throws -> Bool {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        return try withOuterFence { parent in
            let deadline = ContinuousClock.now + .seconds(90)
            if let receipts = try openOptional(parent: parent, name: recordDirectory, owner: 0) {
                let records = UninstallRecoveryJournal(directory: receipts, owner: 0)
                if let closure = try records.read(.closing, as: UninstallRecoveryClosure.self) {
                    try requirePackage(profile, for: closure.scope)
                    try closure.authority.verifyCarrier(profile)
                    try closure.finish(outer: parent, records: records) {
                        guard ContinuousClock.now < deadline else { throw UninstallFinalizerExecution.Failure.expired }
                        try parent.validate()
                    }
                    return true
                }
            }
            guard let root = try openOptional(parent: parent, name: UninstallFinalizerCustody.retainedName, owner: 0) else {
                return false
            }
            let names = try root.withPrivateDirectory(UninstallFinalizerJobAbsence.readDirectory)
            guard !names.isEmpty else { return false }
            guard names.count == 1, let installation = names.first,
                  UninstallRecoveryJournal.Record.isInstallationName(installation) else {
                throw PackageBootstrapError.uninstallRecoveryRequired
            }
            let directory = try ProtectedSetupDirectory(anchor: root.path, relativePath: installation, owner: 0,
                createIfMissing: false)
            let (plan, authority) = try retainedPlan(directory: directory, installation: installation, owner: 0)
            try authority.verifyCarrier(profile)
            let history = try UninstallFinalizerAttempts(directory: directory, owner: 0).recoveryHistory(plan: plan)
            guard let completed = history.last, let child = try completed.childIdentity() else {
                throw UninstallDrainError.invalidRecord
            }
            let binding = completed.binding
            let custody = try UninstallFinalizerCustody.openForRecovery(directory: directory, binding: binding)
            try requireFinalizerProcessesExited(child.observeExit(until: deadline)) {
                try UninstallFinalizerHandoff.Child.requireDaemonAbsent(binding.daemonPID)
            }
            try purgeAndClose(plan: plan, profile: profile, authority: authority, parent: parent, root: root,
                custody: custody, history: history, binding: binding, deadline: deadline)
            return true
        }
    }

    static func retainedPlan(directory: ProtectedSetupDirectory, installation: String, owner: uid_t)
        throws -> (UninstallRemovalPlan, UninstallRecoveryAuthority) {
        guard let plan = try UninstallRemovalJournal(directory: directory, owner: owner).plan(),
              installation == LowercaseHexadecimal.encode(plan.drain.installationID),
              let authority = try UninstallRecoveryJournal(directory: directory, owner: owner)
                .read(.authority, as: UninstallRecoveryAuthority.self),
              try authority.planDigest == plan.digest else { throw UninstallDrainError.invalidRecord }
        return (plan, authority)
    }

    /// The detached child enters with its existing lease after authenticating the carrier and retiring the root.
    static func completeFromFinalizer(plan: UninstallRemovalPlan, profile: PackageBootstrapProfile,
                                      authority: UninstallRecoveryAuthority, custody: UninstallFinalizerCustody,
                                      binding: UninstallFinalizerBinding, deadline: ContinuousClock.Instant,
                                      completed: () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try withOuterFence { parent in
            try requireNoClosing(parent: parent, owner: 0)
            let installation = LowercaseHexadecimal.encode(plan.drain.installationID)
            let directory = custody.directory
            try custody.validate()
            guard let root = try openOptional(parent: parent, name: UninstallFinalizerCustody.retainedName, owner: 0),
                  directory.path == root.path + "/" + installation,
                  try root.withPrivateDirectory({ try UninstallRecoveryFiles.named($0, installation) })
                    == directory.withPrivateDirectory(UninstallRecoveryFiles.held),
                  try UninstallRecoveryJournal(directory: directory, owner: 0)
                    .read(.authority, as: UninstallRecoveryAuthority.self) == authority,
                  try authority.planDigest == plan.digest else { throw UninstallDrainError.invalidRecord }
            let history = try custody.attempts.recoveryHistory(plan: plan)
            guard let terminal = history.last, terminal.binding == binding,
                  let child = try terminal.childIdentity(), child == (try RetainedSetupProcessIdentity.observeSpawnedChild(getpid())) else {
                throw UninstallFinalizerExecution.Failure.wrongAttempt
            }
            try purgeAndClose(plan: plan, profile: profile, authority: authority, parent: parent, root: root,
                custody: custody, history: history, binding: binding, deadline: deadline)
            try UninstallFinalizerJobAbsence.verify(plan: plan)
            try completed()
        }
    }

    private static func purgeAndClose(plan: UninstallRemovalPlan, profile: PackageBootstrapProfile,
                                      authority: UninstallRecoveryAuthority, parent: ProtectedSetupDirectory,
                                      root: ProtectedSetupDirectory, custody: UninstallFinalizerCustody,
                                      history: [UninstallFinalizerAttempts.Attempt], binding: UninstallFinalizerBinding,
                                      deadline: ContinuousClock.Instant) throws {
        let directory = custody.directory
        let installation = LowercaseHexadecimal.encode(plan.drain.installationID)
        let journal = UninstallRecoveryJournal(directory: directory, owner: 0)
        let scope = try UninstallRecoveryPurge.Scope(installation: plan.drain.installationID, planDigest: plan.digest,
            attempt: binding.attempt, packageHash: profile.setupHash, packageRelease: profile.releaseDigest,
            root: binding.protectedRoot, shortcut: plan.preview.applicationEntryIdentity)
        func verify() throws {
            try verifyClosure()
            try root.validate()
            try custody.validate()
        }
        func verifyClosure() throws {
            guard ContinuousClock.now < deadline else { throw UninstallFinalizerExecution.Failure.expired }
            try parent.validate()
            try requireOriginalsAbsent(plan, parent: parent)
        }
        try verify()
        try UninstallFinalizerJobAbsence.verify(plan: plan)
        try custody.shortcut.verifyRecoveryEvidence(plan, verifying: verify)
        _ = try inventory(directory: directory, attempts: history, scope: scope, allowQuarantine: true)
        try UninstallRecoveryPurge(journal: journal, scope: scope).run(deadline: deadline, verify: verify)
        let entries = try inventory(directory: directory, attempts: history, scope: scope, allowQuarantine: false)
        let receipts = try ProtectedSetupDirectory(anchor: parent.path, relativePath: recordDirectory, owner: 0)
        let records = UninstallRecoveryJournal(directory: receipts, owner: 0)
        let closure = try UninstallRecoveryClosure(
            receipt: .init(installation: installation, planDigest: plan.digest, attempt: binding.attempt),
            authority: authority, scope: scope, parent: root.withPrivateDirectory(UninstallRecoveryFiles.held),
            installation: directory.withPrivateDirectory(UninstallRecoveryFiles.held), entries: entries)
        try records.publish(closure, as: .closing, verify: verify)
        // The outer fence keeps new openers out while closure removes the per-installation fence.
        try withExtendedLifetime(custody) {
            try closure.finish(outer: parent, records: records, verify: verifyClosure)
        }
        try verifyClosure()
        guard try records.read(.receipt(installation), as: UninstallRecoveryClosure.Receipt.self) == closure.receipt else {
            throw UninstallDrainError.invalidRecord
        }
        try requireNoClosing(parent: parent, owner: 0)
        if let remaining = try openOptional(parent: parent, name: UninstallFinalizerCustody.retainedName, owner: 0) {
            guard try remaining.withPrivateDirectory({ try UninstallRecoveryFiles.named($0, installation) }) == nil else {
                throw JournalLeaseError.identityChanged
            }
        }
    }

    static func requireFinalizerProcessesExited(_ childExit: RetainedSetupProcessIdentity.ExitObservation,
                                                requireDaemonAbsent: () throws -> Void) throws {
        switch childExit {
        case .previousBoot:
            // The daemon recorded this child at spawn, so both belonged to the previous boot.
            return
        case .missingPID, .replacedPID:
            try requireDaemonAbsent()
        case .unconfirmed:
            throw JournalLeaseError.busy
        }
    }

    private static func requirePackage(_ profile: PackageBootstrapProfile, for scope: UninstallRecoveryPurge.Scope) throws {
        guard profile.setupHash == scope.packageHash, profile.releaseDigest == scope.packageRelease else {
            throw PackageBootstrapError.wrongRelease
        }
    }

    private static func requireOriginalsAbsent(_ plan: UninstallRemovalPlan, parent: ProtectedSetupDirectory) throws {
        guard plan.preview.protectedRootPath == support + "/Remozio", plan.preview.bundlePath == MachineBootstrap.bundlePath,
              plan.preview.applicationEntryPath == "/Applications/Remozio.app" else { throw UninstallDrainError.wrongInstallation }
        try parent.withSharedDirectory { fd in
            guard try UninstallRecoveryFiles.named(fd, "Remozio") == nil else { throw JournalLeaseError.identityChanged }
        }
        try PackageBootstrap.withApplicationDirectory(parent: "/Applications", owner: 0) { fd in
            guard try UninstallRecoveryFiles.named(fd, "Remozio.app") == nil else { throw PackageBootstrapError.shortcutConflict }
        }
    }

    private static func openOptional(parent: ProtectedSetupDirectory, name: String,
                                     owner: uid_t) throws -> ProtectedSetupDirectory? {
        guard let object = try parent.withSharedDirectory({ try UninstallRecoveryFiles.named($0, name) }) else { return nil }
        guard object.kind == S_IFDIR else { throw JournalLeaseError.unsafeMetadata }
        let directory = try ProtectedSetupDirectory(anchor: parent.path, relativePath: name, owner: owner, createIfMissing: false)
        guard try directory.withPrivateDirectory(UninstallRecoveryFiles.held) == object else {
            throw JournalLeaseError.identityChanged
        }
        return directory
    }

    private static func inventory(directory: ProtectedSetupDirectory, attempts: [UninstallFinalizerAttempts.Attempt],
                                  scope: UninstallRecoveryPurge.Scope, allowQuarantine: Bool) throws -> [UninstallRecoveryClosure.Entry] {
        let attemptNames = Set(attempts.map { URL(fileURLWithPath: $0.journal.directory.path).lastPathComponent })
        let rootFiles = Set([UninstallRemovalJournal.planName, UninstallDrainJournal.fenceLockName,
                             UninstallFinalizerAttempts.Record.first.rawValue + ".cbor",
                             UninstallShortcutRetirement.Record.intent.rawValue + ".cbor",
                             UninstallShortcutRetirement.Record.complete.rawValue + ".cbor"]
            + [UninstallRecoveryJournal.Record.authority, .purgeIntent, .rootRemoval, .shortcutRemoval, .purgeComplete].map(\.name))
        let attemptFiles = Set([UninstallRemovalJournal.planName]
            + [UninstallFinalizerAttempts.Record.child, .retired, .successor].map { $0.rawValue + ".cbor" }
            + UninstallFinalizerJournal.Phase.allCases.map(\.fileName))
        let treeName = scope.attempt.uuidString.lowercased()
        let shortcutName = UninstallShortcutRetirement.quarantineName
        let allowed = allowQuarantine ? rootFiles.union(attemptNames).union([treeName, shortcutName]) : rootFiles.union(attemptNames)
        return try directory.withPrivateDirectory { fd in
            let names = try UninstallFinalizerJobAbsence.readDirectory(fd).sorted()
            guard Set(names).isSubset(of: allowed) else { throw UninstallDrainError.invalidRecord }
            var entries: [UninstallRecoveryClosure.Entry] = []
            for name in names {
                guard let object = try UninstallRecoveryFiles.named(fd, name) else { throw JournalLeaseError.identityChanged }
                if name == treeName || name == shortcutName { continue }
                if attemptNames.contains(name) {
                    let leaves = try UninstallRecoveryFiles.withDirectory(fd, name, expected: object) { child in
                        let files = try UninstallFinalizerJobAbsence.readDirectory(child).sorted()
                        guard Set(files).isSubset(of: attemptFiles) else { throw UninstallDrainError.invalidRecord }
                        return try files.map { file in
                            guard let leaf = try UninstallRecoveryFiles.named(child, file), leaf.kind == S_IFREG else {
                                throw JournalLeaseError.unsafeMetadata
                            }
                            return UninstallRecoveryClosure.Leaf(name: file, object: leaf)
                        }
                    }
                    entries.append(.init(name: name, object: object, children: leaves))
                } else {
                    guard object.kind == S_IFREG else { throw JournalLeaseError.unsafeMetadata }
                    entries.append(.init(name: name, object: object, children: []))
                }
            }
            return entries
        }
    }
}
