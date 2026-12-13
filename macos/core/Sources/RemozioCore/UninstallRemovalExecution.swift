import Foundation

/// One bounded effect after commit. The owner supplies native adapters built from the authenticated plan.
struct UninstallRemovalExecution {
    enum TargetState: Equatable { case exact, absent }
    enum Progress: Equatable { case advanced(Int), readyForFinalizer }
    enum Failure: Error, Equatable { case directoryPermissionDenied, effectNotVerified }

    let journal: UninstallRemovalJournal
    let verify: () throws -> Void
    let requirePermission: () throws -> Void
    let inspect: (UninstallRemovalPlan.Effect, _ resuming: Bool) throws -> TargetState
    let perform: (UninstallRemovalPlan.Effect, _ resuming: Bool) throws -> Void

    /// A permission failure keeps the same intent. Recovery observes the exact target again.
    func advance(_ plan: UninstallRemovalPlan, willStage: (SetupUninstallDiagnostics.Stage) -> Void = { _ in }) throws -> Progress {
        try verify()
        // Only a previously retained intent can authorize a retry-specific inspection.
        let position = try journal.position(for: plan)
        let index = position.next
        guard plan.effects.indices.contains(index) else { throw UninstallDrainError.invalidRecord }
        let effect = plan.effects[index]
        if effect == .unregisterSetup { return .readyForFinalizer }
        guard effect != .removeProtectedFiles else { throw UninstallDrainError.invalidRecord }
        SetupUninstallDiagnostics.recordEffect(effect, index: index)
        // Retaining an existing intent flushes it again after an interrupted publication.
        willStage(.effectIntent)
        try journal.retainIntent(for: plan, at: index, verify: verify)
        try verify()
        willStage(.effectInspect)
        if try inspect(effect, position.hasIntent) == .exact {
            willStage(.effectPerform)
            try verify()
            try requirePermission()
            do {
                try perform(effect, position.hasIntent)
            } catch let error as NSError where error.domain == "com.apple.OpenDirectory" && error.code == 4001 {
                throw Failure.directoryPermissionDenied
            }
            try verify()
        }
        willStage(.effectVerify)
        guard try inspect(effect, position.hasIntent) == .absent else { throw Failure.effectNotVerified }
        willStage(.effectCompletion)
        try journal.retainCompletion(for: plan, at: index, verify: verify)
        return .advanced(index)
    }
}
