import Foundation

/// Orders the checks around one short read of the machine store. The caller holds the shared release activity.
struct AuthorityProtectedMachineAccess {
    /// Checks this process, its configuration and the held release activity.
    let validate: () throws -> Void
    /// Inspects the signature of the whole installed bundle.
    let inspect: () throws -> SignedReleaseEvidence
    let open: () throws -> PreparationIntentStore

    func withMachine<T>(_ operation: (PreparationIntentStore, SignedReleaseEvidence) throws -> T) throws -> T {
        try validate()
        let release = try inspect()
        return try read { try operation($0, release) }
    }

    /// Without a selected candidate there is nothing to offer, so the bundle is not inspected (#1200). This first read
    /// only decides whether to continue: the operation reads the candidate again, after the full inspection. A store
    /// that cannot be opened or read throws its own error and never counts as a missing candidate.
    func withSelectedCandidate<T>(requirePlan: (PreparationIntentStore) throws -> Void,
                                  _ operation: (PreparationIntentStore, SignedReleaseEvidence) throws -> T) throws -> T {
        try validate()
        try read { store in
            try requirePlan(store)
            guard try store.updateCandidate()?.selected == true else { throw UpdateSchedulingJournalError.notOffered }
        }
        return try withMachine(operation)
    }

    private func read<T>(_ body: (PreparationIntentStore) throws -> T) throws -> T {
        let current = try open()
        do {
            try validate()
            let result = try body(current)
            try current.close(); try validate()
            return result
        } catch { try? current.close(); throw error }
    }
}
