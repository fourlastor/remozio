import Darwin
import Foundation

/// Queries and forgets only the two package receipts in the retained preview.
struct UninstallNativeReceipts {
    let plan: UninstallRemovalPlan
    let verify: () throws -> Void

    func inspect(_ identifier: String) throws -> UninstallRemovalExecution.TargetState {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard plan.preview.receiptIdentifiers.contains(identifier) else { throw UninstallDrainError.invalidRecord }
        try verify()
        let regex = "^" + NSRegularExpression.escapedPattern(for: identifier) + "$"
        let result = try BoundedNativeCommand.run(executable: "/usr/sbin/pkgutil",
            arguments: ["--volume", "/", "--pkgs=" + regex])
        guard result.exitCode == 0, result.errorOutput.isEmpty else { throw RuntimeActivationError.unavailable }
        if result.output.isEmpty { return .absent }
        guard result.output == Data((identifier + "\n").utf8) else { throw UninstallDrainError.invalidRecord }
        return .exact
    }

    func forget(_ identifier: String) throws {
        guard try inspect(identifier) == .exact else { return }
        try verify()
        try UninstallRemovalPermission.requireFullDiskAccess()
        _ = try BoundedNativeCommand.run(executable: "/usr/sbin/pkgutil",
            arguments: ["--volume", "/", "--forget", identifier])
        guard try inspect(identifier) == .absent else { throw RuntimeActivationError.unavailable }
    }
}
