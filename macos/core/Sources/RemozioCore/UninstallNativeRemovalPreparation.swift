import Darwin
import Foundation

/// Native work that must finish while the signed Setup service stays registered.
struct UninstallNativeRemovalPreparation {
    let accounts: UninstallNativeAccountEffects
    let jobs: UninstallNativeJobEffects
    let receipts: UninstallNativeReceipts
    let domains: UninstallNativeUserDomains

    init(plan: UninstallRemovalPlan, policy: AuthorityCodePolicy, activity: ReleaseActivityToken, consoleUID: uid_t,
         verify: @escaping () throws -> Void) throws {
        let accounts = UninstallNativeAccountEffects(plan: plan, verify: verify)
        self.accounts = accounts
        jobs = try .init(plan: plan, policy: policy, activity: activity, verify: verify)
        receipts = .init(plan: plan, verify: verify)
        domains = .init(accounts: accounts, consoleUID: consoleUID)
    }

    func inspect(_ effect: UninstallRemovalPlan.Effect, resuming: Bool) throws -> UninstallRemovalExecution.TargetState {
        switch effect {
        case .stopJob, .removePlist:
            return try jobs.inspect(effect)
        case .retireDomain(let account):
            return try domains.inspect(account)
        case .verifyServiceProcesses:
            try jobs.requireRootAccountProcessesAbsent()
            return try accounts.inspect(effect)
        case .deleteUser, .deleteGroup:
            return try accounts.inspect(effect, resuming: resuming)
        case .forgetReceipt(let identifier):
            return try receipts.inspect(identifier)
        case .unregisterSetup, .removeProtectedFiles:
            throw UninstallDrainError.invalidRecord
        }
    }

    func perform(_ effect: UninstallRemovalPlan.Effect, resuming: Bool) throws {
        switch effect {
        case .stopJob, .removePlist:
            try jobs.perform(effect)
        case .retireDomain(let account):
            try domains.retire(account)
        case .deleteUser, .deleteGroup:
            try accounts.perform(effect, resuming: resuming)
        case .forgetReceipt(let identifier):
            try receipts.forget(identifier)
        case .verifyServiceProcesses, .unregisterSetup, .removeProtectedFiles:
            throw UninstallDrainError.invalidRecord
        }
    }
}
