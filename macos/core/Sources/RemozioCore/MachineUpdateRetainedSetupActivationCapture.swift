import Darwin
import Foundation

/// Captures a v6 proposal under the existing owner and file custody. The proposal carries no writer or registration authority.
enum MachineUpdateRetainedSetupActivationCapture {
    typealias Native = MachineUpdateRetainedSetupRuntimeNativeContext
    typealias Authority = MachineUpdateRetainedSetupRuntimeNativeAuthority
    typealias Files = MachineUpdateRetainedSetupRuntimeNativeFiles
    typealias Frame = PreparationIntentStore.RetainedImportFrame
    typealias Plan = RuntimeRetainedSetupActivationPlan
    typealias Boundary = AuthorityJournal.MachineUpdatePolicyBoundary
    typealias ReadBoundary = () throws -> Boundary
    typealias UsePair = ((ReadBoundary) throws -> Plan) throws -> Plan

    static func capture(context: Native.NativeContext, authority: Authority.HeldScope,
        expected: Frame, candidate: SignedReleaseEvidence, retention: MachineUpdateRetainedSetupActivationSnapshot? = nil) throws -> Plan {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let runtime = expected.entry.runtime
        return try context.withResources { directory, admission in
            func verify() throws {
                try context.verification.verifyFrame(expected)
                try admission.validateMachineBoundary(directory: directory,
                    expected: runtime.setup.source.actual.admission.machine)
            }
            return try propose(expected: expected, candidate: candidate, retention: retention, verifyCurrent: verify, readFrame: {
                try context.withMachine(expected: expected.entry, opening: .retainedPolicyVerification, closing: .owner) { machine in
                    try Native.readCustodyFrame(expected: expected, candidate: candidate, retention: retention,
                        openMachine: { machine }, lookupOwner: LocalAccountDirectory.lookup)
                }
            }, usePair: { body in
                try Authority.withTargetPair(scope: authority, expected: expected.entry) { read in try body(read) }
            }, readMaterial: { try Files.readMaterial(runtime: runtime, verifyCurrent: verify) },
                verifyActivity: { try Files.verifyActivity($0, runtime: runtime, verifyCurrent: verify) },
                readArtifact: RuntimePublishedArtifactValidation.nativeRead)
        }
    }

    /// Owned controls exercise the same read sequence. Machine reads finish before the pair opens and resume after it closes.
    static func propose(expected: Frame, candidate: SignedReleaseEvidence,
        retention: MachineUpdateRetainedSetupActivationSnapshot? = nil, verifyCurrent: @escaping () throws -> Void,
        readFrame: () throws -> Frame, usePair: UsePair, readMaterial: @escaping () throws -> RuntimePreparationMaterial,
        verifyActivity: @escaping (ServiceReleaseActivityReference) throws -> Void,
        readArtifact: @escaping (RuntimePublishedArtifactValidation.Artifact) throws -> Data) throws -> Plan {
        let runtime = expected.entry.runtime
        guard runtime.setup.source.actual.schemaVersion == RuntimeMaintenanceWindowStorage.schemaVersion else {
            throw PreparationStoreError.incompatibleStore
        }
        guard let snapshot = expected.entry.policy, let record = snapshot.intent, record.phase == .recorded,
              runtime.state.configurationPublished, snapshot.activation.state.plan == nil,
              !snapshot.activation.state.jobsRegistered, runtime.setup.account?.inInventory == false,
              expected.inputs.intent == nil || expected.inputs.intent?.phase == .runtimePublished else {
            throw RuntimeActivationError.incomplete
        }
        try Plan.requireFormats(candidate)
        try expected.inputs.requireSource(runtime)
        try retention?.retentionProposalEntry(candidate: candidate).requireSame(as: expected.entry)

        func requireFrame() throws {
            try verifyCurrent()
            let actual = try readFrame()
            try actual.entry.requireSame(as: expected.entry); try actual.inputs.requireSame(as: expected.inputs)
            try verifyCurrent()
        }

        try requireFrame()
        var usedPair = false
        var capturedBytes: Data?
        let plan = try usePair { read in
            guard !usedPair else { throw JournalLeaseError.invalidated }
            usedPair = true
            let before = try read()
            try record.requireRecorded(before); try verifyCurrent()
            let material = try readMaterial()
            try Files.requireMaterial(material, runtime: runtime)
            guard let activity = material.serviceActivity else { throw RuntimePreparationError.incomplete }
            try verifyActivity(activity); try verifyCurrent()
            let selected = try RuntimeRetainedSetupPublishedSelection.capture(snapshot: snapshot, readPolicyBoundary: read,
                material: material, candidate: candidate, currentCodePolicy: before.policy.policy,
                verifyCurrent: verifyCurrent, read: readArtifact)
            let result = try Plan.retainingRetainedSetup(snapshot: snapshot, selection: selected,
                current: before, candidate: candidate)
            try retention?.requirePlan(result, candidate: candidate)
            guard try readMaterial().encoded == material.encoded, try read() == before else {
                throw PreparationStoreError.staleRevision
            }
            try verifyCurrent()
            capturedBytes = try result.encoded
            return result
        }
        guard let capturedBytes, try plan.encoded == capturedBytes else { throw JournalLeaseError.invalidated }
        try requireFrame()
        return plan
    }
}
