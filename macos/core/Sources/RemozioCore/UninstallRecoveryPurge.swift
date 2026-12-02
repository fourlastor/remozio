import Darwin
import Foundation

/// The authorizing recovery code supplies only sealed quarantine identities and a checked journal.
struct UninstallRecoveryPurge {
    struct Scope: Codable, Equatable {
        let installation: Data
        let planDigest: Data
        let attempt: UUID
        let packageHash: Data
        let packageRelease: Data
        let root: UninstallPreview.FileIdentity
        let shortcut: UninstallPreview.FileIdentity?
    }

    let journal: UninstallRecoveryJournal
    let scope: Scope

    func run(deadline: ContinuousClock.Instant, verify: () throws -> Void) throws {
        let existing = try read(.purgeIntent)
        let complete = try read(.purgeComplete)
        let rootRemoval = try read(.rootRemoval)
        let shortcutRemoval = try read(.shortcutRemoval)
        guard existing || (!complete && !rootRemoval && !shortcutRemoval),
              !shortcutRemoval || (rootRemoval && scope.shortcut != nil),
              !complete || (rootRemoval && (scope.shortcut == nil || shortcutRemoval)) else {
            throw UninstallDrainError.invalidRecord
        }
        let rootName = scope.attempt.uuidString.lowercased()
        let shortcutName = UninstallShortcutRetirement.quarantineName
        try journal.directory.withPrivateDirectory { fd in
            let root = try validate(fd, name: rootName, identity: scope.root, kind: S_IFDIR, mayBeAbsent: rootRemoval)
            let shortcut = try validate(fd, name: shortcutName, identity: scope.shortcut, kind: S_IFLNK, mayBeAbsent: shortcutRemoval)
            if complete {
                guard root == nil, shortcut == nil else { throw UninstallDrainError.invalidRecord }
                return
            }
            if let shortcut {
                guard try PackageBootstrap.checkedApplicationLink(fd, name: shortcutName, owner: journal.owner,
                    requireOwnedEntry: true).map(UninstallPreview.FileIdentity.init) == shortcut.identity else {
                    throw PackageBootstrapError.shortcutConflict
                }
            }
            if !existing { try journal.publish(scope, as: .purgeIntent, verify: verify) }
            if let root {
                try UninstallRecoveryFiles.withDirectory(fd, rootName, expected: root) { tree in
                    if rootRemoval {
                        guard try UninstallFinalizerJobAbsence.readDirectory(tree).isEmpty else {
                            throw JournalLeaseError.identityChanged
                        }
                    } else {
                        try UninstallRecoveryFiles.emptyTree(tree, device: root.identity.device, deadline: deadline, verify: verify)
                        guard fsync(tree) == 0 else { throw JournalLeaseError.system(errno) }
                        try journal.publish(scope, as: .rootRemoval, verify: verify)
                    }
                }
                try UninstallRecoveryFiles.remove(fd, rootName, expected: root, verify: verify)
            }
            if let shortcut {
                if !shortcutRemoval { try journal.publish(scope, as: .shortcutRemoval, verify: verify) }
                try UninstallRecoveryFiles.remove(fd, shortcutName, expected: shortcut, verify: verify)
            }
            guard try UninstallRecoveryFiles.named(fd, rootName) == nil,
                  try UninstallRecoveryFiles.named(fd, shortcutName) == nil else { throw JournalLeaseError.identityChanged }
            try journal.publish(scope, as: .purgeComplete, verify: verify)
        }
    }

    private func read(_ record: UninstallRecoveryJournal.Record) throws -> Bool {
        guard let retained = try journal.read(record, as: Scope.self) else { return false }
        guard retained == scope else { throw UninstallDrainError.invalidRecord }
        return true
    }

    private func validate(_ fd: Int32, name: String, identity: UninstallPreview.FileIdentity?,
                          kind: mode_t, mayBeAbsent: Bool) throws -> UninstallRecoveryFiles.Object? {
        let current = try UninstallRecoveryFiles.named(fd, name)
        if let current {
            guard current.identity == identity, current.kind == kind else { throw JournalLeaseError.identityChanged }
        } else if identity != nil, !mayBeAbsent {
            throw JournalLeaseError.identityChanged
        }
        return current
    }
}
