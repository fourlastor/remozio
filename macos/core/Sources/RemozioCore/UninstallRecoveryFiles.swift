import Darwin
import Foundation

/// Descriptor operations for an already authorized quarantine on one volume.
enum UninstallRecoveryFiles {
    struct Object: Codable, Equatable {
        let identity: UninstallPreview.FileIdentity
        let kind: mode_t

        init(_ value: stat) {
            identity = .init(.init(device: UInt32(bitPattern: value.st_dev), inode: value.st_ino))
            kind = value.st_mode & S_IFMT
        }
    }

    static func named(_ fd: Int32, _ name: String, allowRegularHardLinks: Bool = false) throws -> Object? {
        try validateName(name)
        var value = stat()
        guard fstatat(fd, name, &value, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw JournalLeaseError.system(errno)
        }
        let kind = value.st_mode & S_IFMT
        guard kind == S_IFDIR || value.st_nlink == 1 || (allowRegularHardLinks && kind == S_IFREG) else {
            throw JournalLeaseError.unsafeMetadata
        }
        return .init(value)
    }

    static func held(_ fd: Int32) throws -> Object {
        var value = stat()
        guard fstat(fd, &value) == 0 else { throw JournalLeaseError.system(errno) }
        return .init(value)
    }

    static func withDirectory<T>(_ fd: Int32, _ name: String, expected: Object,
                                 _ operation: (Int32) throws -> T) throws -> T {
        try validateName(name)
        guard expected.kind == S_IFDIR, try named(fd, name) == expected else {
            throw JournalLeaseError.identityChanged
        }
        let opened = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard opened >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = close(opened) }
        guard try held(opened) == expected else { throw JournalLeaseError.identityChanged }
        let result = try operation(opened)
        guard try named(fd, name) == expected else { throw JournalLeaseError.identityChanged }
        return result
    }

    static func remove(_ fd: Int32, _ name: String, expected: Object, allowRegularHardLinks: Bool = false,
                       verify: () throws -> Void) throws {
        try verify()
        guard try named(fd, name, allowRegularHardLinks: allowRegularHardLinks) == expected else {
            throw JournalLeaseError.identityChanged
        }
        let flags = expected.kind == S_IFDIR ? AT_REMOVEDIR : 0
        guard unlinkat(fd, name, flags) == 0 else { throw JournalLeaseError.system(errno) }
        guard fsync(fd) == 0 else { throw JournalLeaseError.system(errno) }
    }

    static func emptyTree(_ fd: Int32, device: UInt32, deadline: ContinuousClock.Instant,
                          verify: () throws -> Void) throws {
        try emptyTree(fd, device: device, depth: 0, deadline: deadline, verify: verify)
    }

    private static func emptyTree(_ fd: Int32, device: UInt32, depth: Int, deadline: ContinuousClock.Instant,
                                  verify: () throws -> Void) throws {
        guard depth < 64 else { throw JournalLeaseError.unsafeMetadata }
        while true {
            guard ContinuousClock.now < deadline else { throw UninstallFinalizerExecution.Failure.expired }
            let names = try UninstallFinalizerJobAbsence.readDirectoryPage(fd, size: 128)
            if names.isEmpty { return }
            for name in names {
                guard ContinuousClock.now < deadline else { throw UninstallFinalizerExecution.Failure.expired }
                guard let object = try named(fd, name, allowRegularHardLinks: true), object.identity.device == device else {
                    throw JournalLeaseError.identityChanged
                }
                switch object.kind {
                case S_IFDIR:
                    try withDirectory(fd, name, expected: object) {
                        try emptyTree($0, device: device, depth: depth + 1, deadline: deadline, verify: verify)
                    }
                case S_IFREG, S_IFLNK, S_IFSOCK, S_IFIFO: break
                default: throw JournalLeaseError.unsafeMetadata
                }
                try remove(fd, name, expected: object, allowRegularHardLinks: true, verify: verify)
            }
        }
    }

    private static func validateName(_ name: String) throws {
        guard !name.isEmpty, name != ".", name != "..", !name.utf8.contains(47), !name.utf8.contains(0),
              name.utf8.count <= 255 else { throw JournalLeaseError.invalidPath }
    }
}
