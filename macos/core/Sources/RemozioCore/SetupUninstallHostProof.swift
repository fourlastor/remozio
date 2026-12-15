import Foundation

final class SetupUninstallHostProof {
    typealias Snapshot = ProtectedReleaseTreeInspection.Snapshot

    struct Scope: Equatable {
        let session: UUID
        let caller: UninstallDrainCoordinator.Caller
        let plan: UninstallRemovalPlan
    }

    // The exported uninstall connection owns this proof. Its lock serializes all access.
    private var retained: (scope: Scope, tree: Snapshot)?
    var hasEvidence: Bool { retained != nil }

    func retain(_ tree: Snapshot, scope: Scope) {
        retained = (scope, tree)
    }

    func revalidate(scope: Scope?, snapshot: () throws -> Snapshot, verifyExecutable: () throws -> Void) throws {
        try clearingOnFailure {
            guard let retained, scope == retained.scope, try snapshot() == retained.tree else {
                throw JournalLeaseError.identityChanged
            }
            try verifyExecutable()
        }
    }

    func clear() { retained = nil }

    func clearingOnFailure<Value>(_ body: () throws -> Value) rethrows -> Value {
        do { return try body() }
        catch {
            clear()
            throw error
        }
    }
}

