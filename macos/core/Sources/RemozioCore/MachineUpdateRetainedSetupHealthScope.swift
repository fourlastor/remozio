import Darwin
import Foundation

/// The only supported live stage is the activation read before registration.
enum MachineUpdateRetainedSetupHealthStage: Equatable, Sendable {
    case activation, completion, recovery, promotionReadiness

    func requireActivation() throws {
        guard self == .activation else { throw MachineUpdateRoleChallengeError.changedScope }
    }
}

/// The connection gets its expected job, UID, signing policy, and public key from protected metadata.
struct MachineUpdateRetainedSetupHealthPin: Sendable {
    typealias Requirement = MachineUpdateRetainedSetupHealthEvidence.Requirement
    let requirement: Requirement
    let job: InstalledAccountJobManifest
    var declaration: InstallationService { job.declaration }
    var executablePath: String { job.executablePath }
    let policy: XPCPeerPolicy

    init(requirement: Requirement, job: InstalledAccountJobManifest) throws {
        try requirement.validate()
        guard requirement.completionBoundaryDigest == nil, requirement.promotionDigest == nil else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        try self.init(validated: requirement, job: job)
    }

    private init(validated requirement: Requirement, job: InstalledAccountJobManifest) throws {
        let declaration = job.declaration
        guard declaration.accountID == requirement.binding.accountID,
              declaration.role == requirement.role, declaration.executionUID == requirement.executionUID else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        let code = requirement.code
        policy = try XPCPeerPolicy(teamID: code.teamID, componentIdentifier: code.identifier,
            approvedCodeDirectoryHashes: [code.codeDirectoryHash], expectedUserID: declaration.executionUID)
        self.requirement = requirement
        self.job = job
    }

    fileprivate static func completion(requirement: Requirement, job: InstalledAccountJobManifest) throws -> Self {
        try MachineUpdateRetainedSetupHealthEvidence.requireCompletion(requirement)
        return try .init(validated: requirement, job: job)
    }

    #if DEBUG
    static func completionOwned(requirement: Requirement, job: InstalledAccountJobManifest) throws -> Self {
        try RuntimeMaintenanceOwnedControl.require()
        return try completion(requirement: requirement, job: job)
    }
    #endif
}

struct MachineUpdateRetainedSetupHealthScope: Sendable {
    let authority: MachineUpdateRetainedSetupHealthPin
    let transport: MachineUpdateRetainedSetupHealthPin

    /// The caller supplies the live read custody check. This path opens a read-only database and closes it before peer exchange.
    static func captureNative(stage: MachineUpdateRetainedSetupHealthStage,
        expected: MachineUpdateRetainedSetupActivationSnapshot, candidate: SignedReleaseEvidence,
        requireReadScope: () throws -> Void) throws -> Self {
        try stage.requireActivation()
        try requireReadScope()
        let setup = expected.runtime.setup
        let result = try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
            try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: expected.runtime.preparation.macID,
                opening: .retainedPolicyVerification)
        }, perform: { machine in
            let actual = try machine.retainedSetupActivationSnapshot(owner: setup.owner, candidate: candidate)
            try actual.requireSame(as: expected)
            try setup.requireOwner(LocalAccountDirectory.lookup(uid: setup.owner.uid))
            let result = try Self(snapshot: actual, candidate: candidate)
            try actual.requireCurrent(machine: machine, candidate: candidate)
            return result
        })
        try requireReadScope()
        return result
    }

    init(snapshot: MachineUpdateRetainedSetupActivationSnapshot, candidate: SignedReleaseEvidence) throws {
        guard !snapshot.state.jobsRegistered else { throw PreparationStoreError.staleRevision }
        try self.init(registration: snapshot, candidate: candidate)
    }

    #if DEBUG
    /// Verifies the prepared row against the actual paired startup records before making a fixture pin.
    static func completionAuthorityOwned(snapshot: MachineUpdateRetainedSetupCompletionSnapshot,
        pair: AuthorityJournal.MachineUpdatePolicyBoundary, candidate: SignedReleaseEvidence) throws -> MachineUpdateRetainedSetupHealthPin {
        try RuntimeMaintenanceOwnedControl.require()
        return try completionAuthority(snapshot: snapshot, pair: pair, candidate: candidate)
    }
    #endif

    fileprivate static func completionAuthority(snapshot: MachineUpdateRetainedSetupCompletionSnapshot,
        pair: AuthorityJournal.MachineUpdatePolicyBoundary, candidate: SignedReleaseEvidence) throws -> MachineUpdateRetainedSetupHealthPin {
        guard let prepared = snapshot.intent, prepared.phase == .prepared,
              prepared.formatVersion == MachineUpdateRetainedSetupCompletionIntentRecord.incarnationFormatVersion else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        try prepared.requireSource(pair)
        try prepared.requireSnapshot(snapshot.activation, candidate: candidate)
        let authority = try Self(registration: snapshot.activation, candidate: candidate).authority
        let current = authority.requirement
        guard current.binding == prepared.binding, current.activationPlanDigest == prepared.activationPlanDigest,
              current.inventoryDigest == prepared.inventoryDigest else { throw MachineUpdateRoleChallengeError.changedScope }
        // The canonical prepared bytes include both row identifiers and the validated startup policy and checkpoint.
        let digest = try completionBoundaryDigest(prepared)
        let requirement = MachineUpdateRetainedSetupHealthEvidence.Requirement(binding: current.binding,
            activationPlanDigest: current.activationPlanDigest, inventoryDigest: current.inventoryDigest, role: current.role,
            executionUID: current.executionUID, code: current.code, publicKey: current.publicKey, completionBoundaryDigest: digest)
        return try .completion(requirement: requirement, job: authority.job)
    }

    static func completionBoundaryDigest(_ prepared: MachineUpdateRetainedSetupCompletionIntentRecord) throws -> Data {
        guard prepared.phase == .prepared else { throw MachineUpdateRoleChallengeError.changedScope }
        return try MachineUpdateActivationRecord.digest(Data("Remozio/RetainedSetupCompletionBoundary/v1\0".utf8)
            + prepared.encoded)
    }

    /// Setup verifies the same job and code pins after registration, when activation health cannot be selected.
    init(registration snapshot: MachineUpdateRetainedSetupActivationSnapshot, candidate: SignedReleaseEvidence) throws {
        let actual = snapshot.runtime.setup.source.actual
        guard actual.schemaVersion == RuntimeMaintenanceWindowStorage.schemaVersion,
              let plan = snapshot.state.plan else { throw RuntimeActivationError.incomplete }
        try snapshot.requireExactEnrolledInventory(plan)
        let reference = plan.reference
        let authorityKey = reference.services.authorityPublicKey
        let transportKey = try reference.transportPublicKeyX963
        guard plan.host.command.presence.wake.request.authorityPublicKey == authorityKey,
              plan.transport.transport.identityPublicKeyInfo == reference.transportPublicKeyInfo,
              authorityKey != transportKey else { throw MachineUpdateRoleChallengeError.changedScope }
        let digests = try RetainedSetupTransportHealthDigests(plan: plan, inventory: actual.inventory)

        func pin(_ job: InstalledAccountJobManifest, key: Data) throws -> MachineUpdateRetainedSetupHealthPin {
            let role = job.declaration.role
            guard actual.inventory.services.contains(job.declaration),
                  let code = plan.host.codePolicy.entries.first(where: { $0.role == role && $0.active }),
                  let component = candidate.manifest.components.first(where: { $0.role == role }),
                  component.identifier == code.identifier,
                  component.teamID == code.teamID,
                  component.generation == code.installedGeneration,
                  candidate.codeDirectoryHashes[role] == code.codeDirectoryHash,
                  job.executablePath == plan.bundlePath + "/" + component.relativePath else {
                throw MachineUpdateRoleChallengeError.changedScope
            }
            return try .init(requirement: .init(binding: plan.retainedSetupBinding, activationPlanDigest: digests.activationPlan,
                inventoryDigest: digests.inventory, role: role, executionUID: job.declaration.executionUID,
                code: code, publicKey: key), job: job)
        }

        authority = try pin(plan.authorityJob, key: authorityKey)
        transport = try pin(plan.transportJob, key: transportKey)
    }
}

/// Read-only native custody. Only the protected machine and account stores supply the current completion scope.
struct NativeRetainedSetupCompletionHealthScope: Sendable {
    enum Side: Sendable {
        case setup, authority

        func validateSelf(_ transaction: JournalTransaction) throws {
            if self == .authority { try AuthoritySelfValidation.validate(transaction: transaction) }
        }
    }

    let side: Side
    let pin: MachineUpdateRetainedSetupHealthPin
    let setup: AuthorityCodeEntry
    private let candidate: SignedReleaseEvidence

    static func capture(expected: MachineUpdateRetainedSetupCompletionSnapshot,
        candidate: SignedReleaseEvidence, side: Side) throws -> Self {
        let owner = expected.activation.runtime.setup.owner
        let macID = expected.activation.runtime.setup.source.actual.inventory.macID
        let current = try readMachine(macID: macID, ownerUID: owner.uid, candidate: candidate)
        try current.requireSame(as: expected)
        let pair = try readPair(current, side: side)
        let authority = try MachineUpdateRetainedSetupHealthScope.completionAuthority(snapshot: current, pair: pair, candidate: candidate)
        let scope = try Self(side: side, pin: authority, setup: setupCode(in: current, candidate: candidate), candidate: candidate)
        try scope.requireCurrent()
        return scope
    }

    func requireCurrent() throws {
        let binding = pin.requirement.binding
        let before = try Self.readMachine(macID: binding.macID, ownerUID: binding.ownerUID, candidate: candidate)
        let pair = try Self.readPair(before, side: side)
        let after = try Self.readMachine(macID: binding.macID, ownerUID: binding.ownerUID, candidate: candidate)
        try after.requireSame(as: before)
        let actual = try MachineUpdateRetainedSetupHealthScope.completionAuthority(snapshot: after, pair: pair, candidate: candidate)
        guard actual.requirement == pin.requirement, actual.declaration == pin.declaration,
              actual.job.bytes == pin.job.bytes, try Self.setupCode(in: after, candidate: candidate) == setup else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        let installedJob = try ProtectedServiceConfiguration.readPublic(path: pin.job.path)
        try pin.job.validate(installedJob, inventory: after.activation.runtime.setup.source.actual.inventory, release: candidate)
    }

    static func readMachine(macID: Data, ownerUID: UInt32, candidate: SignedReleaseEvidence)
        throws -> MachineUpdateRetainedSetupCompletionSnapshot {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let owner = try LocalAccountDirectory.lookup(uid: ownerUID)
        return try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
            try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: macID, opening: .retainedPolicyVerification)
        }, perform: {
            let snapshot = try $0.retainedSetupCompletionSnapshot(owner: owner, candidate: candidate)
            try snapshot.activation.runtime.setup.requireOwner(owner)
            return snapshot
        })
    }

    static func readPair(_ snapshot: MachineUpdateRetainedSetupCompletionSnapshot, side: Side)
        throws -> AuthorityJournal.MachineUpdatePolicyBoundary {
        try withPair(snapshot, side: side) { journal, initial in
            try journal.captureRetainedSetupPolicyBoundary(expected: initial)
        }
    }

    static func withPair<Value>(_ snapshot: MachineUpdateRetainedSetupCompletionSnapshot, side: Side,
        mutable: Bool = false,
        _ body: (AuthorityJournal, AuthorityInitializationIntent) throws -> Value) throws -> Value {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard !mutable || side == .authority else { throw JournalDatabaseError.readOnly }
        guard let initial = snapshot.activation.runtime.setup.account?.initialization else {
            throw RuntimeActivationError.incomplete
        }
        let paths = try MachineUpdateRetainedSetupPromotionNativeSupport.Paths(accountID: initial.accountID,
            journalPath: initial.journalPath, continuityPath: initial.continuityPath)
        // Both sides take short pair leases. Authority checks its running code before lending the pair.
        // Setup verifies the Authority peer on its authenticated connection.
        let openJournal: @Sendable () throws -> sending ProtectedJournalLease = {
            try ProtectedJournalLease.acquire(directoryPath: paths.journalDirectory)
        }
        let openContinuity: @Sendable (ProtectedStorageLease.DirectoryIdentity) throws -> sending ProtectedContinuityLease = {
            try ProtectedContinuityLease.acquire(directoryPath: paths.continuityDirectory, excludingDirectory: $0)
        }
        let journal: AuthorityJournal
        if mutable {
            journal = try MachineUpdateRetainedSetupPolicyNativeEntry.openCompletionJournal(initial: initial,
                openJournalLease: openJournal, openContinuityLease: openContinuity)
        } else {
            journal = try MachineUpdateRetainedSetupPolicyNativeEntry.openJournal(access: .readOnly, initial: initial,
                openJournalLease: openJournal, openContinuityLease: openContinuity, verifySelf: side.validateSelf)
        }
        defer { try? journal.close() }
        let result = try body(journal, initial)
        try journal.close()
        return result
    }

    private static func setupCode(in snapshot: MachineUpdateRetainedSetupCompletionSnapshot,
        candidate: SignedReleaseEvidence) throws -> AuthorityCodeEntry {
        guard let code = snapshot.activation.state.plan?.host.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              let component = candidate.manifest.components.first(where: { $0.role == .setupController }),
              component.teamID == code.teamID, component.identifier == code.identifier,
              component.generation == code.installedGeneration, candidate.codeDirectoryHashes[.setupController] == code.codeDirectoryHash else {
            throw XPCPeerPolicyError.wrongPeer
        }
        return code
    }
}
