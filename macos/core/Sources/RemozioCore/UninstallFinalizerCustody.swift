import Darwin
import Foundation

/// Holds exclusive custody outside the retired tree. The child retains the same open-file description across spawn.
final class UninstallFinalizerCustody {
    static let retainedName = "RemozioUninstall"
    private static let retainedRoot = "/Library/Application Support/" + retainedName
    private static let lockContents = Data([1])
    let directory: ProtectedSetupDirectory
    private let lock: FileHandle
    private let binding: UninstallFinalizerBinding

    var descriptor: Int32 { lock.fileDescriptor }
    var attempts: UninstallFinalizerAttempts { .init(directory: directory, owner: 0) }
    var shortcut: UninstallShortcutRetirement { .init(parent: "/Applications", quarantine: directory, owner: 0) }

    static func acquire(installation: Data, binding: UninstallFinalizerBinding,
                        verifying verify: () throws -> Void) throws -> UninstallFinalizerCustody {
        try UninstallPackageRecovery.withOuterFence { parent in
            try UninstallPackageRecovery.requireNoClosing(parent: parent, owner: 0)
            try verify()
            let root = try ProtectedSetupDirectory.createOrOpen(path: retainedRoot)
            defer { root.close() }
            let directory = try openDirectory(installation: installation, create: true)
            try requireExternal(directory, binding: binding)
            try verify()
            _ = try AdministrativeSetupPublication.publish(lockContents, file: .uninstallFenceLock,
                directory: directory, owner: 0, verify: verify)
            let custody = try openForRecovery(directory: directory, binding: binding)
            try verify()
            return custody
        }
    }

    static func openForRecovery(directory: ProtectedSetupDirectory, binding: UninstallFinalizerBinding) throws -> UninstallFinalizerCustody {
        let descriptor = try directory.withDirectory { parent in
            let fd = openat(parent, UninstallDrainJournal.fenceLockName, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { throw JournalLeaseError.system(errno) }
            return fd
        }
        return try UninstallFinalizerCustody(directory: directory, descriptor: descriptor, binding: binding)
    }

    static func inherit(installation: Data, binding: UninstallFinalizerBinding) throws -> UninstallFinalizerCustody {
        let directory = try openDirectory(installation: installation, create: false)
        let descriptor = UninstallFinalizerChannel.leaseDescriptor
        return try UninstallFinalizerCustody(directory: directory, descriptor: descriptor, binding: binding)
    }

    private init(directory: ProtectedSetupDirectory, descriptor: Int32, binding: UninstallFinalizerBinding) throws {
        self.directory = directory
        self.binding = binding
        lock = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        guard fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0 else { throw JournalLeaseError.system(errno) }
        try validate()
        // Reacquiring on the inherited descriptor retains the original exclusive lock.
        guard flock(descriptor, LOCK_EX | LOCK_NB) == 0 else {
            if errno == EWOULDBLOCK { throw JournalLeaseError.busy }
            throw JournalLeaseError.system(errno)
        }
        try validate()
    }

    func validate() throws {
        try Self.requireExternal(directory, binding: binding)
        try directory.withDirectory { parent in
            var held = stat(), named = stat()
            guard fstat(descriptor, &held) == 0,
                  fstatat(parent, UninstallDrainJournal.fenceLockName, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw JournalLeaseError.system(errno)
            }
            guard held.st_dev == named.st_dev, held.st_ino == named.st_ino,
                  held.st_size == Self.lockContents.count, held.st_mode & 0o777 == 0o600 else {
                throw JournalLeaseError.identityChanged
            }
            try ProtectedStorageMetadata.validate(descriptor, held, directory: false, privateObject: true, owner: 0, ancestorOwner: 0)
        }
    }

    private static func openDirectory(installation: Data, create: Bool) throws -> ProtectedSetupDirectory {
        guard getuid() == 0, geteuid() == 0, installation.count == 16 else { throw JournalLeaseError.unsafeMetadata }
        let path = retainedRoot + "/" + LowercaseHexadecimal.encode(installation)
        return try .init(anchor: "/", relativePath: String(path.dropFirst()), owner: 0, createIfMissing: create)
    }

    private static func requireExternal(_ directory: ProtectedSetupDirectory, binding: UninstallFinalizerBinding) throws {
        let root = binding.protectedRoot
        guard try !directory.containsRetainedIdentity(.init(device: root.device, inode: root.inode)) else {
            throw UninstallDrainError.wrongInstallation
        }
    }
}
