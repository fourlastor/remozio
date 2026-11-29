import CryptoKit
import Darwin
import Foundation

/// Publishes the three activation files for an exact committed enrollment. Registration remains a separate operation.
enum MachineUpdateRetainedSetupActivationPublication {
    typealias Snapshot = MachineUpdateRetainedSetupActivationSnapshot
    typealias Native = MachineUpdateRetainedSetupRuntimeNativeContext
    typealias Authority = MachineUpdateRetainedSetupRuntimeNativeAuthority
    typealias Files = MachineUpdateRetainedSetupRuntimeNativeFiles
    typealias Pair = AuthorityJournal.MachineUpdatePolicyBoundary
    typealias Artifact = RuntimePublishedArtifactValidation.Artifact
    enum Stage { case leaf(Int, AdministrativeSetupPublication.Stage), beforeReadback }

    static func publishNative(expected: Snapshot, inputs: MachineUpdateRetainedSetupRuntimeInputs,
        candidate: SignedReleaseEvidence, currentAuthorityAccountID: Data, verifyInvocation: @escaping () throws -> Void = {}) throws -> Snapshot {
        try verifyInvocation()
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard let plan = expected.state.plan else { throw RuntimeActivationError.incomplete }
        try expected.requireExactInventoryEnrollment(plan)
        let runtime = expected.runtime
        return try Authority.withInventoryEnrollmentScope(activation: expected, inputs: inputs, candidate: candidate,
            currentAuthorityAccountID: currentAuthorityAccountID) { authority, custody in
            try custody.withResources { directory, admission in
                try Authority.withTargetPair(scope: authority, runtime: runtime, intent: expected.intent) { readPair in
                    func current() throws {
                        try verifyInvocation()
                        try authority.verifyCode()
                        try admission.validateMachineBoundary(directory: directory, expected: runtime.setup.source.actual.admission.machine)
                    }
                    func readSnapshot() throws -> Snapshot {
                        try Native.readInventoryCustodyFrame(activation: expected, inputs: inputs, candidate: candidate,
                            openMachine: { try Native.openNativeMachine(macID: runtime.preparation.macID, opening: .retainedPolicyVerification) },
                            lookupOwner: LocalAccountDirectory.lookup).activation
                    }
                    let material = try Files.readMaterial(runtime: runtime, verifyCurrent: current)
                    let paths = try RuntimePreparationPaths(accountID: plan.accountID)
                    let privateState = try ProtectedSetupDirectory(anchor: "/", relativePath: String(paths.privateDirectory.dropFirst()),
                        owner: 0, createIfMissing: false)
                    defer { privateState.close() }
                    let jobs = try ProtectedSetupDirectory(anchor: "/", relativePath: String(InstalledAccountJobManifest.directory.dropFirst()),
                        owner: 0, visibility: .sharedMetadata, createIfMissing: false)
                    defer { jobs.close() }
                    return try publish(expected: expected, candidate: candidate, material: material, privateState: privateState, jobs: jobs,
                        owner: 0, group: 0, readSnapshot: readSnapshot, readPair: readPair, verifyCurrent: current,
                        verifyBoundary: { try authority.verifyRelease(runtime: runtime, candidate: candidate) },
                        verifyActivity: { try Files.verifyActivity($0, runtime: runtime, verifyCurrent: current) },
                        readArtifact: RuntimePublishedArtifactValidation.nativeRead, didStage: { _ in })
                }
            }
        }
    }

    /// Ordinary-owner tests supply real directories and observed snapshots. This cannot enter the native path.
    static func publishOwned(expected: Snapshot, candidate: SignedReleaseEvidence, material: RuntimePreparationMaterial,
        privateState: ProtectedSetupDirectory, jobs: ProtectedSetupDirectory, group: gid_t,
        readSnapshot: () throws -> Snapshot, readPair: () throws -> Pair, verifyCurrent: () throws -> Void = {},
        verifyActivity: (ServiceReleaseActivityReference) throws -> Void, readArtifact: (Artifact) throws -> Data,
        didStage: (Stage) throws -> Void = { _ in }) throws -> Snapshot {
        guard getuid() > 0, getuid() == geteuid() else { throw JournalLeaseError.unsafeMetadata }
        return try publish(expected: expected, candidate: candidate, material: material, privateState: privateState, jobs: jobs,
            owner: getuid(), group: group, readSnapshot: readSnapshot, readPair: readPair, verifyCurrent: verifyCurrent,
            verifyBoundary: {}, verifyActivity: verifyActivity, readArtifact: readArtifact, didStage: didStage)
    }

    private static func publish(expected: Snapshot, candidate: SignedReleaseEvidence, material: RuntimePreparationMaterial,
        privateState: ProtectedSetupDirectory, jobs: ProtectedSetupDirectory, owner: uid_t, group: gid_t,
        readSnapshot: () throws -> Snapshot, readPair: () throws -> Pair, verifyCurrent: () throws -> Void,
        verifyBoundary: () throws -> Void, verifyActivity: (ServiceReleaseActivityReference) throws -> Void,
        readArtifact: (Artifact) throws -> Data, didStage: (Stage) throws -> Void) throws -> Snapshot {
        guard let plan = expected.state.plan, let activity = material.serviceActivity else { throw RuntimeActivationError.incomplete }
        try expected.requireExactInventoryEnrollment(plan)
        let planDigest = try Data(SHA256.hash(data: plan.encoded))
        let metadata = AdministrativeSetupPublication.RetainedActivationMetadata(group: group)
        func verify() throws -> Snapshot {
            try verifyCurrent()
            let actual = try readSnapshot()
            try actual.requireSame(as: expected)
            try actual.requireExactInventoryEnrollment(plan)
            guard let actualPlan = actual.state.plan, try Data(SHA256.hash(data: actualPlan.encoded)) == planDigest else {
                throw RuntimeActivationError.conflictingPlan
            }
            try actual.requirePair(readPair())
            try privateState.validate(); try jobs.validate(); try verifyCurrent()
            return actual
        }
        func leaves(_ value: RuntimeRetainedSetupActivationPlan)
            -> [(bytes: Data, file: AdministrativeSetupPublication.File, directory: ProtectedSetupDirectory)] {
            [(value.host.canonicalBytes, .commandHost, privateState),
             (value.authorityJob.bytes, .accountJob(accountID: value.accountID, role: .authority), jobs),
             (value.transportJob.bytes, .accountJob(accountID: value.accountID, role: .transport), jobs)]
        }
        let before = try verify()
        try verifyActivity(activity)
        try before.validateRuntime(plan: plan, material: material, readPolicyBoundary: readPair, candidate: candidate,
            verifyCurrent: verifyCurrent, read: readArtifact)
        for (index, leaf) in leaves(plan).enumerated() {
            _ = try AdministrativeSetupPublication.publish(leaf.bytes, file: leaf.file, directory: leaf.directory, owner: owner,
                retainedActivation: metadata, verify: { _ = try verify() }, verifyBoundary: verifyBoundary,
                didStage: { try didStage(.leaf(index, $0)) })
        }
        try didStage(.beforeReadback)
        let retained = try verify()
        guard let retainedPlan = retained.state.plan else { throw RuntimeActivationError.incomplete }
        for (bytes, file, destination) in leaves(retainedPlan) {
            let actual = try AdministrativeSetupPublication.retainedActivationDigest(bytes, file: file, directory: destination,
                owner: owner, metadata: metadata)
            guard actual == Data(SHA256.hash(data: bytes)) else { throw RuntimeActivationError.changedScope }
        }
        return try verify()
    }
}
