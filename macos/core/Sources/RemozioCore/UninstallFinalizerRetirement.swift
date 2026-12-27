import Darwin
import Foundation

/// Moves an already verified tree into protected custody. This operation never opens a file for writing.
struct UninstallFinalizerRetirement {
    let source: ProtectedSetupDirectory
    let sourceName: String
    let quarantine: ProtectedSetupDirectory
    let quarantineName: String
    let identity: UninstallPreview.FileIdentity
    let owner: uid_t

    func inspect() throws -> UninstallFinalizerExecution.Retirement {
        try withDirectories { original, retained in try inspect(original: original, retained: retained) }
    }

    func retire(beforeMove: () -> Void, verifying verify: () throws -> Void) throws {
        try withDirectories { original, retained in
            try verify()
            guard try inspect(original: original, retained: retained) == .exact else { throw UninstallDrainError.invalidRecord }
            beforeMove()
            try verify()
            try source.validate(); try quarantine.validate()
            guard try inspect(original: original, retained: retained) == .exact else { throw UninstallDrainError.invalidRecord }
            guard renameatx_np(original, sourceName, retained, quarantineName, UInt32(RENAME_EXCL)) == 0 else {
                throw JournalLeaseError.system(errno)
            }
            guard fsync(retained) == 0, fsync(original) == 0 else { throw JournalLeaseError.system(errno) }
            try source.validate(); try quarantine.validate()
            guard try inspect(original: original, retained: retained) == .retired else {
                throw UninstallFinalizerExecution.Failure.retirementUnverified
            }
        }
    }

    private func withDirectories<T>(_ body: (Int32, Int32) throws -> T) throws -> T {
        guard getuid() == owner, geteuid() == owner,
              [sourceName, quarantineName].allSatisfy({ !$0.isEmpty && $0 != "." && $0 != ".."
                  && !$0.contains("/") && !$0.utf8.contains(0) && $0.utf8.count <= 255 }),
              source.path != quarantine.path,
              quarantine.path != source.path + "/" + sourceName,
              !quarantine.path.hasPrefix(source.path + "/" + sourceName + "/") else {
            throw UninstallDrainError.invalidRecord
        }
        return try source.withDirectory { original in
            try quarantine.withDirectory { retained in
                var sourceStat = stat(), destinationStat = stat()
                guard fstat(original, &sourceStat) == 0, fstat(retained, &destinationStat) == 0 else {
                    throw JournalLeaseError.system(errno)
                }
                guard sourceStat.st_uid == owner, destinationStat.st_uid == owner,
                      sourceStat.st_dev == destinationStat.st_dev,
                      sourceStat.st_ino != destinationStat.st_ino else {
                    throw JournalLeaseError.unsafeMetadata
                }
                return try body(original, retained)
            }
        }
    }

    private func inspect(original: Int32, retained: Int32) throws -> UninstallFinalizerExecution.Retirement {
        let atSource = try readIdentity(original, name: sourceName)
        let atQuarantine = try readIdentity(retained, name: quarantineName)
        if atSource == identity, atQuarantine == nil { return .exact }
        if atSource == nil, atQuarantine == identity { return .retired }
        throw JournalLeaseError.identityChanged
    }

    private func readIdentity(_ fd: Int32, name: String) throws -> UninstallPreview.FileIdentity? {
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw JournalLeaseError.system(errno)
        }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == owner, info.st_mode & 0o022 == 0 else {
            throw JournalLeaseError.unsafeMetadata
        }
        return .init(.init(device: UInt32(bitPattern: info.st_dev), inode: info.st_ino))
    }
}
