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
        let declaration = job.declaration
        guard requirement.completionBoundaryDigest == nil, requirement.promotionDigest == nil,
              declaration.accountID == requirement.binding.accountID,
              declaration.role == requirement.role, declaration.executionUID == requirement.executionUID else {
            throw MachineUpdateRoleChallengeError.changedScope
        }
        let code = requirement.code
        policy = try XPCPeerPolicy(teamID: code.teamID, componentIdentifier: code.identifier,
            approvedCodeDirectoryHashes: [code.codeDirectoryHash], expectedUserID: declaration.executionUID)
        self.requirement = requirement
        self.job = job
    }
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
