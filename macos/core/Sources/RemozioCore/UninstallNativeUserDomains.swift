import Darwin
import Foundation

struct UninstallNativeUserDomains {
    let accounts: UninstallNativeAccountEffects
    let consoleUID: uid_t

    func inspect(_ account: UninstallPreview.DedicatedAccount) throws -> UninstallRemovalExecution.TargetState {
        guard accounts.plan.preview.dedicatedAccounts.contains(account), account.number > 0,
              consoleUID > 0, account.number != consoleUID else {
            throw UninstallDrainError.invalidRecord
        }
        try accounts.verify()
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["dumpstate"],
            timeoutMilliseconds: 10_000, maximumOutputBytes: BoundedNativeCommand.maximumLaunchdDumpBytes)
        let present = try Self.containsDomain(result, uid: account.number, consoleUID: consoleUID)
        try accounts.verify()
        return present ? .exact : .absent
    }

    /// The unscoped snapshot does not instantiate user domains. A targeted bootout can do so briefly.
    func retire(_ account: UninstallPreview.DedicatedAccount) throws {
        guard try inspect(account) == .exact else { return }
        guard try accounts.inspect(.deleteUser(account)) == .exact else {
            throw ServiceAccountProvisioningError.conflictingRecord
        }
        try accounts.verify()
        try UninstallRemovalPermission.requireFullDiskAccess()
        _ = try BoundedNativeCommand.run(executable: "/bin/launchctl",
            arguments: ["bootout", "user/" + String(account.number)], timeoutMilliseconds: 3_000)

        let clock = ContinuousClock()
        let deadline = clock.now + .seconds(5)
        repeat {
            if try inspect(account) == .absent { return }
            if clock.now < deadline { usleep(100_000) }
        } while clock.now < deadline
        throw JournalLeaseError.busy
    }

    static func containsDomain(_ result: BoundedNativeCommand.Result, uid: uid_t, consoleUID: uid_t) throws -> Bool {
        guard uid > 0, consoleUID > 0, uid != consoleUID, result.exitCode == 0, result.errorOutput.isEmpty,
              let text = String(data: result.output, encoding: .utf8), text.last == "\n", !text.utf8.contains(0) else {
            throw RuntimeActivationError.unavailable
        }
        let target = "user/" + String(uid)
        let consoleUser = "user/\(consoleUID) = {"
        let consoleGUI = "gui/\(consoleUID) = {"
        var sawSystem = false
        var sawConsole = false
        var sawTarget = false
        for line in text.split(separator: "\n") {
            if line == "system = {" { sawSystem = true }
            if line == consoleUser || line == consoleGUI { sawConsole = true }
            let trimmed = line.drop(while: { $0 == " " || $0 == "\t" })
            if trimmed == target || trimmed == target + " = {" { sawTarget = true }
        }
        guard sawSystem, sawConsole else { throw RuntimeActivationError.unavailable }
        return sawTarget
    }
}
