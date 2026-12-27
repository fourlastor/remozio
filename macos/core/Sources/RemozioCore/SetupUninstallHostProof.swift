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

    func tryReuse(scope: () throws -> Scope?, verify: (Scope) throws -> Void) throws -> Bool {
        guard hasEvidence else { return false }
        do {
            guard let scope = try scope() else {
                clear()
                return false
            }
            try verify(scope)
            return true
        } catch {
            clear()
            guard UninstallDrainStatus.readFailure(error) == .retry else { throw error }
            return false
        }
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

