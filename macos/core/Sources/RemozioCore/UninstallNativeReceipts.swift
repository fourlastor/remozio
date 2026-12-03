import Darwin
import Foundation

/// Queries and forgets only the two package receipts in the retained preview.
struct UninstallNativeReceipts {
    enum QueryFailure: Error, Equatable {
        case invalidResult(exitCode: Int32, hasStandardError: Bool)
    }

    let plan: UninstallRemovalPlan
    let verify: () throws -> Void

    func inspect(_ identifier: String) throws -> UninstallRemovalExecution.TargetState {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard plan.preview.receiptIdentifiers.contains(identifier) else { throw UninstallDrainError.invalidRecord }
        try verify()
        let regex = "^" + NSRegularExpression.escapedPattern(for: identifier) + "$"
        let result = try BoundedNativeCommand.run(executable: "/usr/sbin/pkgutil",
            arguments: ["--volume", "/", "--pkgs=" + regex])
        return try Self.classifyQuery(result, identifier: identifier)
    }

    static func classifyQuery(_ result: BoundedNativeCommand.Result, identifier: String) throws
        -> UninstallRemovalExecution.TargetState {
        // A filtered query with no matching receipt returns exit 1 and empty streams.
        if result.exitCode == 1, result.output.isEmpty, result.errorOutput.isEmpty { return .absent }
        guard result.exitCode == 0, !result.output.isEmpty, result.errorOutput.isEmpty else {
            throw QueryFailure.invalidResult(exitCode: result.exitCode, hasStandardError: !result.errorOutput.isEmpty)
        }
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
