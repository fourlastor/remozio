import Foundation

/// Negative admission metadata only. It cannot release a live hold, acquire a drain or admit a request.
/// Consume at protected startup or the explicit native command, never through per-request polling.
struct RuntimeMaintenanceAdmissionProjection: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    let requiresLocalHold: Bool
    let needsOwnerRecovery: Bool
    let attemptID: Data?, revision: Data?
    let startupMacID: Data?, startupInstallationID: Data?
    let startupAccount: RuntimeMaintenanceWindowRecord.Account?
    let startupRecord: RuntimeMaintenanceWindowRecord?
    var description: String { "RuntimeMaintenanceAdmissionProjection(redacted)" }
    var debugDescription: String { description }
    private init() {
        requiresLocalHold = true; needsOwnerRecovery = true; attemptID = nil; revision = nil
        startupMacID = nil; startupInstallationID = nil; startupAccount = nil; startupRecord = nil
    }
    /// A changed startup scope retains closure and exposes recovery without terminating the host.
    static func startup(record: RuntimeMaintenanceWindowRecord?, macID: Data, installationID: Data,
        account: RuntimeMaintenanceWindowRecord.Account, registration: UpdateAdmissionRegistrationRecord) -> Self {
        startup { try .init(record: record, macID: macID, installationID: installationID,
            account: account, registration: registration) }
    }
    /// Includes store opening and reads in the startup boundary. Uncertain metadata keeps admission closed.
    static func startup(_ read: () throws -> Self) -> Self {
        do { return try read() } catch { return .init() }
    }
    init(record: RuntimeMaintenanceWindowRecord?, macID: Data, installationID: Data,
         account: RuntimeMaintenanceWindowRecord.Account, registration: UpdateAdmissionRegistrationRecord) throws {
        try registration.requirePersistentLocks()
        guard macID.count == 16, installationID.count == 16,
              registration.macID == macID, registration.installationID == installationID else {
            throw RuntimePreparationError.changedScope
        }
        startupMacID = macID; startupInstallationID = installationID; startupAccount = account
        guard let record else { startupRecord = nil; requiresLocalHold = false; needsOwnerRecovery = false; attemptID = nil; revision = nil; return }
        guard record.scope.macID == macID, record.scope.installationID == installationID else {
            throw RuntimePreparationError.changedScope
        }
        guard record.scope.authority.accountID == account.accountID else {
            startupRecord = nil; requiresLocalHold = false; needsOwnerRecovery = false; attemptID = nil; revision = nil; return
        }
        guard record.scope.authority == account,
              let gate = registration.accounts.first(where: { $0.accountID == account.accountID }),
              record.gate == nil || record.gate?.identity == gate.identity else { throw RuntimePreparationError.changedScope }
        startupRecord = record
        requiresLocalHold = record.phase != .restored
        needsOwnerRecovery = record.phase == .needsOwnerRecovery
        attemptID = record.id; revision = record.revision
    }
}
