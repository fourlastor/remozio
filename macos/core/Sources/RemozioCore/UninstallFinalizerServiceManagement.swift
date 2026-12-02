import Darwin
import Foundation
import ServiceManagement

/// The verified installed app forwards only two observed not-registered states to the detached finalizer.
enum UninstallFinalizerServiceManagement {
    @MainActor static func unregisterLoginItem(verifyInstalledApp: () throws -> Void) throws {
        guard getuid() > 0, getuid() == geteuid() else { throw UninstallDrainError.wrongPeer }
        try verifyInstalledApp()
        let login = SMAppService.mainApp
        switch login.status {
        case .enabled, .requiresApproval: try login.unregister()
        case .notRegistered: break
        default: throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
        guard login.status == .notRegistered else { throw UninstallFinalizerExecution.Failure.registrationUnverified }
    }

    @MainActor static func unregisterSetup(attempt: UUID, channel: UninstallFinalizerChannel, deadline: ContinuousClock.Instant,
                                          verifyInstalledApp: () throws -> Void) throws {
        guard getuid() > 0, getuid() == geteuid() else { throw UninstallDrainError.wrongPeer }
        try verifyInstalledApp()
        let login = SMAppService.mainApp
        guard login.status == .notRegistered, ContinuousClock.now < deadline else {
            throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
        let setup = SMAppService.daemon(plistName: AdministrativeSetupConfiguration.plistName)
        guard setup.status == .enabled else { throw UninstallFinalizerExecution.Failure.registrationUnverified }
        try setup.unregister()
        guard setup.status == .notRegistered, login.status == .notRegistered else {
            throw UninstallFinalizerExecution.Failure.registrationUnverified
        }
        try channel.send(.serviceManagementCleared(attempt: attempt), until: deadline)
    }
}
