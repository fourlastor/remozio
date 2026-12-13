/// The retained claim authorizes one record. The other half can already be absent on retry.
struct UninstallServiceAccountRecord {
    let wasPresent: Bool
    let readState: () throws -> ServiceDirectoryState
    let verifyAbsent: () throws -> Void
    let verifyRetained: () throws -> Void
    let deleteRetained: () throws -> Void

    func inspect() throws -> UninstallRemovalExecution.TargetState {
        if try readState() == .absent {
            try verifyAbsent()
            return .absent
        }
        guard wasPresent else { throw ServiceAccountProvisioningError.conflictingRecord }
        try verifyRetained()
        return .exact
    }

    func remove(verifyForDeletion: () throws -> Void) throws {
        guard try inspect() == .exact else { return }
        try verifyForDeletion()
        guard try inspect() == .exact else { return }
        try deleteRetained()
        guard try inspect() == .absent else { throw ServiceAccountProvisioningError.conflictingRecord }
    }
}
