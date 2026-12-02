import Darwin
import Foundation

/// Moves only the fixed Applications entry. Every observation is bound to the held plan and custody.
struct UninstallShortcutRetirement {
    enum Stage: Equatable { case aboutToRename, renamed }
    enum Record: String {
        case intent = "application-entry-retirement-intent"
        case complete = "application-entry-retirement-complete"
    }

    private struct Scope: Encodable {
        let version = 1
        let planDigest: Data
        let parent: UninstallPreview.FileIdentity
        let original: UninstallPreview.FileIdentity?
        let target = MachineBootstrap.bundlePath
    }

    private static let shortcut = "Remozio.app"
    static let quarantineName = "retired-application-entry"
    let parent: String
    let quarantine: ProtectedSetupDirectory
    let owner: uid_t

    func reconcile(_ plan: UninstallRemovalPlan, verify: () throws -> Void,
                   didStage: (Stage) throws -> Void = { _ in }) throws {
        try inspect(plan, verify: verify) { source, retained, bytes, reverify in
            let expected = plan.preview.applicationEntryIdentity
            let intent = try read(.intent)
            let complete = try read(.complete)
            if let intent {
                guard intent == bytes, complete == nil || complete == bytes else {
                    throw UninstallDrainError.invalidRecord
                }
            } else {
                guard complete == nil, try isOriginal(source, expected: expected),
                      try identity(retained, Self.quarantineName) == nil else {
                    throw PackageBootstrapError.shortcutConflict
                }
                try publish(bytes, .intent, verify: reverify)
            }
            if complete != nil {
                try requireRetired(source, retained: retained, expected: expected)
                return
            }

            if let expected, try identity(retained, Self.quarantineName) == nil {
                try reverify()
                guard try isOriginal(source, expected: expected) else { throw PackageBootstrapError.shortcutConflict }
                let pinned = openat(source, Self.shortcut, O_RDONLY | O_SYMLINK | O_NONBLOCK | O_CLOEXEC)
                guard pinned >= 0 else {
                    if errno == ENOENT { throw PackageBootstrapError.shortcutConflict }
                    throw JournalLeaseError.system(errno)
                }
                defer { _ = close(pinned) }
                var link = stat()
                guard fstat(pinned, &link) == 0 else { throw JournalLeaseError.system(errno) }
                guard link.st_mode & S_IFMT == S_IFLNK, link.st_uid == owner, link.st_nlink == 1,
                      UninstallPreview.FileIdentity(.init(device: UInt32(bitPattern: link.st_dev), inode: link.st_ino)) == expected else {
                    throw PackageBootstrapError.shortcutConflict
                }
                try didStage(.aboutToRename)
                guard renameatx_np(source, Self.shortcut, retained, Self.quarantineName, UInt32(RENAME_EXCL)) == 0 else {
                    if errno == EEXIST || errno == ENOENT { throw PackageBootstrapError.shortcutConflict }
                    throw JournalLeaseError.system(errno)
                }
                try sync(source, retained)
                try didStage(.renamed)
            }
            if let expected, let saved = try identity(retained, Self.quarantineName), saved != expected {
                try reverify()
                guard try identity(retained, Self.quarantineName) == saved else {
                    throw PackageBootstrapError.shortcutConflict
                }
                // Exclusive rollback preserves a concurrently replaced original name.
                if renameatx_np(retained, Self.quarantineName, source, Self.shortcut, UInt32(RENAME_EXCL)) == 0 {
                    try sync(source, retained)
                } else if errno != EEXIST {
                    throw JournalLeaseError.system(errno)
                }
                throw PackageBootstrapError.shortcutConflict
            }
            func verifyCompletion() throws {
                try reverify()
                try requireRetired(source, retained: retained, expected: expected)
            }
            try verifyCompletion()
            try sync(source, retained)
            try publish(bytes, .complete, verify: verifyCompletion)
        }
    }

    func verifyRetired(_ plan: UninstallRemovalPlan, verifying verify: () throws -> Void) throws {
        try inspect(plan, verify: verify) { source, retained, bytes, reverify in
            try reverify()
            guard try read(.intent) == bytes, try read(.complete) == bytes else {
                throw UninstallDrainError.invalidRecord
            }
            try requireRetired(source, retained: retained, expected: plan.preview.applicationEntryIdentity)
        }
    }

    func verifyRecoveryEvidence(_ plan: UninstallRemovalPlan, verifying verify: () throws -> Void) throws {
        try inspect(plan, verify: verify) { _, _, bytes, reverify in
            try reverify()
            guard try read(.intent) == bytes, try read(.complete) == bytes else {
                throw UninstallDrainError.invalidRecord
            }
        }
    }

    private func inspect(_ plan: UninstallRemovalPlan, verify: () throws -> Void,
                         _ use: (Int32, Int32, Data, () throws -> Void) throws -> Void) throws {
        try withoutActuallyEscaping(verify) { scopedVerify in
            try PackageBootstrap.withApplicationDirectory(parent: parent, owner: owner) { source in
                try quarantine.withPrivateDirectory { retained in
                    var original = stat(), destination = stat()
                    guard fstat(source, &original) == 0, fstat(retained, &destination) == 0 else {
                        throw JournalLeaseError.system(errno)
                    }
                    guard original.st_dev == destination.st_dev, original.st_ino != destination.st_ino else {
                        throw JournalLeaseError.unsafeMetadata
                    }
                    let scope = try Scope(planDigest: plan.digest,
                        parent: .init(.init(device: UInt32(bitPattern: original.st_dev), inode: original.st_ino)),
                        original: plan.preview.applicationEntryIdentity)
                    let encoder = JSONEncoder()
                    encoder.outputFormatting = .sortedKeys
                    func reverify() throws {
                        try scopedVerify()
                        try PackageBootstrap.validateApplicationDirectory(source, parent: parent, owner: owner)
                        try quarantine.validate()
                    }
                    try reverify()
                    try use(source, retained, encoder.encode(scope), reverify)
                    try reverify()
                }
            }
        }
    }

    private func requireRetired(_ source: Int32, retained: Int32, expected: UninstallPreview.FileIdentity?) throws {
        guard try identity(source, Self.shortcut) == nil,
              try PackageBootstrap.checkedApplicationLink(retained, name: Self.quarantineName, owner: owner,
                  requireOwnedEntry: true).map(UninstallPreview.FileIdentity.init) == expected else {
            throw PackageBootstrapError.shortcutConflict
        }
    }

    private func isOriginal(_ source: Int32, expected: UninstallPreview.FileIdentity?) throws -> Bool {
        try PackageBootstrap.checkedApplicationLink(source, name: Self.shortcut, owner: owner,
            requireOwnedEntry: true).map(UninstallPreview.FileIdentity.init) == expected
    }

    private func identity(_ fd: Int32, _ name: String) throws -> UninstallPreview.FileIdentity? {
        var value = stat()
        guard fstatat(fd, name, &value, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw JournalLeaseError.system(errno)
        }
        return .init(.init(device: UInt32(bitPattern: value.st_dev), inode: value.st_ino))
    }

    private func sync(_ source: Int32, _ retained: Int32) throws {
        guard fsync(retained) == 0, fsync(source) == 0 else { throw JournalLeaseError.system(errno) }
    }

    private func read(_ record: Record) throws -> Data? {
        try quarantine.validate()
        let result = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: quarantine.path,
            relativePath: record.rawValue + ".cbor", owner: owner)
        try quarantine.validate()
        return result
    }

    private func publish(_ bytes: Data, _ record: Record, verify: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(bytes, file: .uninstallShortcut(record), directory: quarantine,
            owner: owner, verify: verify)
        guard try read(record) == bytes else { throw UninstallDrainError.invalidRecord }
    }
}
