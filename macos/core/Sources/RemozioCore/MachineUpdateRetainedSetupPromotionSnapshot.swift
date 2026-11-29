import Foundation

/// Captures promotion metadata with its recorded completion. This value grants no file access or ordinary startup authority.
struct MachineUpdateRetainedSetupPromotionSnapshot {
    let completion: MachineUpdateRetainedSetupCompletionSnapshot
    let intent: MachineUpdateRetainedSetupPromotionIntentRecord?

    init(completion: MachineUpdateRetainedSetupCompletionSnapshot,
        intent: MachineUpdateRetainedSetupPromotionIntentRecord?, candidate: SignedReleaseEvidence) throws {
        let schema = completion.activation.runtime.setup.source.actual.schemaVersion
        guard (26...RuntimeMaintenanceWindowStorage.schemaVersion).contains(schema), completion.intent?.phase == .recorded else {
            throw RuntimeActivationError.incomplete
        }
        if schema == RuntimeMaintenanceWindowStorage.schemaVersion,
           completion.intent?.formatVersion != MachineUpdateRetainedSetupCompletionIntentRecord.incarnationFormatVersion {
            throw RuntimeActivationError.incomplete
        }
        try MachineUpdateRetainedSetupPromotionStorage.requireReaderFormats(candidate)
        try completion.requireSame(as: .init(activation: completion.activation, intent: completion.intent, candidate: candidate))
        if let intent {
            guard (27...RuntimeMaintenanceWindowStorage.schemaVersion).contains(schema) else { throw PreparationStoreError.corruptRecord }
            try intent.requireSnapshot(completion, candidate: candidate)
        }
        self.completion = completion; self.intent = intent
    }
    /// Confirms the input used by this process. A pending process can never select an ordinary owner.
    func requireStartupInputs(scope: RetainedSetupTransportStartupScope,
        authority: InstalledAuthorityCommandConfiguration?, verifySelected: (RuntimeRetainedSetupCompletionPublication) throws -> Void)
        throws -> Bool {
        guard let plan = completion.activation.state.plan else { throw RuntimeActivationError.incomplete }
        try scope.require(plan)
        if let intent {
            let publication = try intent.publication()
            let configuration = publication.configuration
            let acceptsSelected = intent.phase != .prepared
            if let binding = scope.completedBinding {
                guard acceptsSelected, binding == configuration.archive.binding,
                      try configuration.transport.settingsHost?.encoded == scope.hostBytes else {
                    throw RuntimeActivationError.changedScope
                }
            }
            let published = intent.phase == .filesPublished
            if let authority {
                let actual = authority.canonicalBytes
                guard (acceptsSelected && actual == configuration.host.canonicalBytes)
                    || (!published && actual == plan.host.canonicalBytes) else {
                    throw RuntimeActivationError.changedScope
                }
            }
            if published {
                guard scope.completedBinding != nil else { throw RuntimeActivationError.changedScope }
                try verifySelected(publication)
            }
            return published
        }
        guard scope.completedBinding == nil,
              authority == nil || authority?.canonicalBytes == plan.host.canonicalBytes else {
            throw RuntimeActivationError.changedScope
        }
        return false
    }

    func requireSame(as other: Self) throws {
        try completion.requireSame(as: other.completion)
        guard intent == other.intent else { throw PreparationStoreError.staleRevision }
    }
    func requireRetention(_ record: MachineUpdateRetainedSetupPromotionIntentRecord, from before: Self) throws {
        guard before.intent == nil, intent == record, record.phase == .prepared,
              (27...RuntimeMaintenanceWindowStorage.schemaVersion).contains(completion.activation.runtime.setup.source.actual.schemaVersion) else {
            throw PreparationStoreError.staleRevision
        }
        try completion.requirePromotionMetadataChange(from: before.completion)
    }
    func requireTransition(_ record: MachineUpdateRetainedSetupPromotionIntentRecord, from before: Self) throws {
        guard let previous = before.intent, intent == record,
              (27...RuntimeMaintenanceWindowStorage.schemaVersion).contains(completion.activation.runtime.setup.source.actual.schemaVersion) else {
            throw PreparationStoreError.staleRevision
        }
        guard (27...RuntimeMaintenanceWindowStorage.schemaVersion).contains(before.completion.activation.runtime.setup.source.actual.schemaVersion) else {
            throw PreparationStoreError.staleRevision
        }
        try completion.requirePromotionMetadataChange(from: before.completion)
        try record.requireTransition(from: previous)
    }
}
