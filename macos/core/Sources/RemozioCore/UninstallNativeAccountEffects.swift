import Darwin

/// Only a removal session can lend this adapter its live scope and quiescence verification.
struct UninstallNativeAccountEffects {
    let plan: UninstallRemovalPlan
    let verify: () throws -> Void

    func inspect(_ effect: UninstallRemovalPlan.Effect, resuming: Bool = false) throws -> UninstallRemovalExecution.TargetState {
        try verify()
        switch effect {
        case .verifyServiceProcesses:
            try requireDedicatedProcessesAbsent()
            return .absent
        case .deleteUser(let account):
            return try record(account, kind: .user, resuming: resuming).inspect()
        case .deleteGroup(let account):
            return try record(account, kind: .group, resuming: resuming).inspect()
        default:
            throw UninstallDrainError.invalidRecord
        }
    }

    func perform(_ effect: UninstallRemovalPlan.Effect, resuming: Bool) throws {
        switch effect {
        case .deleteUser(let account):
            try removeAccount(account, kind: .user, resuming: resuming)
        case .deleteGroup(let account):
            try removeAccount(account, kind: .group, resuming: resuming)
        default:
            throw UninstallDrainError.invalidRecord
        }
    }

    private func record(_ account: UninstallPreview.DedicatedAccount, kind: ServiceDirectoryKind, resuming: Bool) throws
        -> UninstallServiceAccountRecord {
        try verify()
        guard plan.preview.dedicatedAccounts.contains(account),
              let owner = plan.preview.accounts.first(where: { $0.accountID == account.accountID }),
              let role = ServiceAccountRole(rawValue: account.role) else {
            throw UninstallDrainError.invalidRecord
        }
        let claim = try ServiceAccountClaim(accountID: account.accountID, role: role, number: account.number,
            userID: account.userID, groupID: account.groupID)
        guard claim.name == account.name else { throw UninstallDrainError.invalidRecord }
        let directory = try NativeServiceAccountDirectory(accountID: account.accountID, ownerUID: owner.ownerUID)
        return directory.uninstallRecord(claim, kind: kind,
            wasPresent: kind == .user ? account.userPresent : account.groupPresent, resuming: resuming)
    }

    private func removeAccount(_ account: UninstallPreview.DedicatedAccount, kind: ServiceDirectoryKind, resuming: Bool) throws {
        try record(account, kind: kind, resuming: resuming).remove {
            try verify()
            try requireDedicatedProcessesAbsent()
            try UninstallRemovalPermission.requireFullDiskAccess()
        }
    }

    private func requireDedicatedProcessesAbsent() throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        for account in plan.preview.dedicatedAccounts {
            guard account.number > 0 else { throw UninstallDrainError.invalidRecord }
            for filter in [PROC_UID_ONLY, PROC_RUID_ONLY] {
                var pid: pid_t = 0
                errno = 0
                let bytes = proc_listpids(UInt32(filter), account.number, &pid, Int32(MemoryLayout<pid_t>.size))
                let code = errno
                guard bytes >= 0, code == 0 else { throw JournalLeaseError.system(code == 0 ? EIO : code) }
                guard bytes == 0 else { throw JournalLeaseError.busy }
            }
        }
        try verify()
    }
}
