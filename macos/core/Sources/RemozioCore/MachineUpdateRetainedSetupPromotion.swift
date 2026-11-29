import Foundation

/// Setup owns promotion after the Authority receipt and before either ordinary service can start.
enum MachineUpdateRetainedSetupPromotion {
    typealias Snapshot = MachineUpdateRetainedSetupPromotionSnapshot
    typealias Record = MachineUpdateRetainedSetupPromotionIntentRecord
    typealias Context = MachineUpdateRetainedSetupPromotionNativeContext
    typealias Files = MachineUpdateRetainedSetupPromotionFiles
    typealias Native = MachineUpdateRetainedSetupRuntimeNativeContext
    typealias Verify = () throws -> Void

    static func publishNative(registered: MachineUpdateRetainedSetupActivationSnapshot,
        candidate: SignedReleaseEvidence, directory: ReleaseDestinationLease, admission: UpdateOrdinaryAdmissionLease,
        verify: @escaping Verify, verifyJobs: Verify) throws -> (Snapshot, published: Bool) {
        let runtime = registered.runtime
        let accountID = runtime.preparation.accountID
        func withMachine<Value>(_ mode: PreparationIntentStore.Opening, _ body: (PreparationIntentStore) throws -> Value) throws -> Value {
            try verify()
            return try Native.withOpenedMachine(open: { try Native.openNativeMachine(macID: runtime.preparation.macID, opening: mode) },
                perform: body)
        }
        let original = try withMachine(.retainedPolicyVerification) {
            try $0.retainedSetupPromotionSnapshot(owner: runtime.setup.owner, candidate: candidate)
        }
        try original.completion.activation.requireSame(as: registered)
        guard runtime.setup.source.actual.schemaVersion == RuntimeMaintenanceWindowStorage.schemaVersion,
              let policy = try original.completion.intent?.committedPolicy?.snapshot().policy else {
            throw RuntimeActivationError.incomplete
        }
        try verifyJobs()
        if let published = original.intent, published.phase == .filesPublished {
            try Files.requireSelectedNative(published.publication(), verify: verify)
            try verifyJobs()
            return (original, false)
        }
        return try Context.withNativeScope(machineDirectory: MachineBootstrap.machineDirectory, expected: original.completion,
            candidate: candidate, currentCodePolicy: policy) { native in
            try Context.withHeldPair(original.completion, native: native) { pair in
                let boundary = try pair.read(accountID: accountID, native: native)
                try original.completion.intent?.requireRecorded(boundary)
                func pinned() throws {
                    try verify()
                    guard try pair.read(accountID: accountID, native: native) == boundary else {
                        throw PreparationStoreError.staleRevision
                    }
                }

                let record: Record
                if let retained = original.intent {
                    record = retained
                } else {
                    let paths = try RuntimePreparationPaths(accountID: accountID)
                    let material = try RuntimePreparationMaterial.decode(ProtectedServiceConfiguration.read(
                        path: paths.privateDirectory + "/" + AdministrativeSetupPublication.File.runtimeRecord.name))
                    let publication = try MachineUpdateRetainedSetupPromotionSourceValidation.captureOnNativePair(
                        expected: original.completion, material: material, candidate: candidate,
                        readPolicyBoundary: { try pair.read(accountID: accountID, native: native) },
                        verifyCurrent: pinned)
                    try native.verify(original.completion)
                    record = try .init(publication: publication, snapshot: original.completion, current: boundary, candidate: candidate)
                }

                return try Files.withNativeOperations(record.publication(), native: native, verify: pinned) { operations in
                    var current = original
                    func write(_ next: Record, expected: Snapshot) throws -> Snapshot {
                        try verifyJobs()
                        return try withMachine(.mutable) { machine in
                            if expected.intent == nil {
                                return try machine.retainRetainedSetupPromotionIntent(next, boundary: boundary, expected: expected,
                                    candidate: candidate, directory: directory, admission: admission, native: native, heldPair: pair,
                                    observation: operations.observation, verifyScoped: { _, _ in try pinned() })
                            }
                            return try machine.changeRetainedSetupPromotionIntent(next, boundary: boundary, expected: expected,
                                candidate: candidate, directory: directory, admission: admission, native: native, heldPair: pair,
                                observation: operations.observation, verifyScoped: { _, _ in try pinned() })
                        }
                    }
                    if record.phase == .prepared {
                        guard try record.publication().progress(observation: operations.observation) == .source else {
                            throw RuntimeActivationError.changedScope
                        }
                        if current.intent == nil { current = try write(record, expected: current) }
                        let next = try record.beginningPublication(snapshot: current.completion, current: boundary, candidate: candidate)
                        current = try write(next, expected: current)
                    }
                    guard let publishing = current.intent, publishing.phase == .publishing else {
                        throw PreparationStoreError.invalidTransition
                    }
                    let publication = try publishing.publication()
                    try native.verify(current.completion)
                    try publication.resume(operations: operations)
                    try native.verify(current.completion)
                    let finished = try publishing.recordingPublishedFiles(snapshot: current.completion, current: boundary,
                        candidate: candidate, observation: operations.observation)
                    current = try write(finished, expected: current)
                    try pinned()
                    try verifyJobs()
                    return (current, true)
                }
            }
        }
    }
}
