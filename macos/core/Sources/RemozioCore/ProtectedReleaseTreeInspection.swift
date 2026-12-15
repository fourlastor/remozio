import Darwin
import Foundation

/// Fixed labels for package diagnostics. It contains no object names or metadata values.
public struct InstalledTreeFailure {
    enum Point: String {
        case descriptorOpen = "descriptor_open"
        case descent
        case nameAfterWalk = "name_after_walk"
    }
    enum Field: String {
        case name, open, stat, entries, type, limit
        case deviceInode = "dev_ino"
        case mode, links, owner, size, flags, mtime, ctime
        case storageMetadata = "storage_metadata"
        case xattrNames = "xattr_names"
        case retryDeadline = "retry_deadline"
    }
    enum Object: String { case root, dir, file }

    let point: Point
    let field: Field
    let object: Object
}

/// Checks every copied object. This check grants no installation or activation authority.
enum ProtectedReleaseTreeInspection {
    struct Snapshot: Equatable {
        fileprivate struct Entry: Equatable {
            let info: stat
            let attributes: Set<String>
            let linkTarget: [CChar]?

            static func == (lhs: Self, rhs: Self) -> Bool {
                Walker.firstDifference(lhs.info, rhs.info) == nil && lhs.attributes == rhs.attributes &&
                    lhs.linkTarget == rhs.linkTarget
            }
        }

        fileprivate let entries: [[UInt8]: Entry]

        func matchesExceptForRootAttributes(_ other: Self) -> Bool {
            guard let root = entries[[]], let otherRoot = other.entries[[]], entries.count == other.entries.count,
                  Walker.firstDifference(root.info, otherRoot.info, compareChangeTime: false) == nil else { return false }
            return entries.allSatisfy { path, entry in path.isEmpty || other.entries[path] == entry }
        }
    }

    static func snapshotInstalledApplication(parent: Int32, name: String, owner: uid_t, limits: ReleaseCopyLimits) throws -> Snapshot {
        var originalRoot: stat?
        let walker = Walker(owner: owner, limits: limits, installedApplication: true, onFailure: nil)
        _ = try walker.inspectRoot(parent: parent, name: name, originalRoot: &originalRoot, snapshotPath: [])
        return Snapshot(entries: walker.snapshotEntries)
    }

    static func inspect(parent: Int32, name: String, owner: uid_t, limits: ReleaseCopyLimits, installedApplication: Bool = false,
        onFailure: ((InstalledTreeFailure) -> Void)? = nil) throws -> ReleaseCopyCounts {
        var originalRoot: stat?
        let walker = Walker(owner: owner, limits: limits, installedApplication: installedApplication, onFailure: onFailure)
        return try walker.inspectRoot(parent: parent, name: name, originalRoot: &originalRoot)
    }

    /// Retry an installed app walk only when the root ctime changes.
    static func inspectWithRootCTimeRetry(parent: Int32, name: String, owner: uid_t, limits: ReleaseCopyLimits,
        verifyPlacement: () throws -> Void,
        onFailure: (InstalledTreeFailure) -> Void, onRetry: (InstalledTreeFailure, Int) -> Void,
        visitOwnedObject: ((Int32, InstalledTreeFailure.Object) throws -> Void)? = nil) throws -> ReleaseCopyCounts {
        guard visitOwnedObject == nil || (getuid() != 0 && getuid() == geteuid() && owner == geteuid()) else {
            throw JournalLeaseError.unsafeMetadata
        }
        let deadline = ContinuousClock.now + .seconds(2)
        var originalRoot: stat?
        var retries = 0

        while true {
            var detail: InstalledTreeFailure?
            let walker = Walker(owner: owner, limits: limits, installedApplication: true, onFailure: { detail = $0 },
                deadline: retries == 0 ? nil : deadline, visitOwnedObject: visitOwnedObject)
            do {
                if retries != 0 { try verifyPlacement() }
                return try walker.inspectRoot(parent: parent, name: name, originalRoot: &originalRoot)
            } catch {
                guard let detail else { throw error }
                let pauseMilliseconds: Int64 = retries == 0 ? 250 : 750
                guard detail.object == .root, detail.field == .ctime, retries < 2,
                      ContinuousClock.now + .milliseconds(pauseMilliseconds) < deadline else {
                    onFailure(detail)
                    throw error
                }
                Thread.sleep(forTimeInterval: Double(pauseMilliseconds) / 1_000)
                guard ContinuousClock.now < deadline else {
                    onFailure(detail)
                    throw error
                }
                retries += 1
                onRetry(detail, retries)
            }
        }
    }

    private final class Walker {
        let owner: uid_t
        let limits: ReleaseCopyLimits
        var counts = ReleaseCopyCounts()
        var snapshotEntries: [[UInt8]: Snapshot.Entry] = [:]
        let installedApplication: Bool
        let onFailure: ((InstalledTreeFailure) -> Void)?
        let deadline: ContinuousClock.Instant?
        let visitOwnedObject: ((Int32, InstalledTreeFailure.Object) throws -> Void)?

        init(owner: uid_t, limits: ReleaseCopyLimits, installedApplication: Bool,
            onFailure: ((InstalledTreeFailure) -> Void)?, deadline: ContinuousClock.Instant? = nil,
            visitOwnedObject: ((Int32, InstalledTreeFailure.Object) throws -> Void)? = nil) {
            self.owner = owner
            self.limits = limits
            self.installedApplication = installedApplication
            self.onFailure = onFailure
            self.deadline = deadline
            self.visitOwnedObject = visitOwnedObject
        }

        func inspectRoot(parent: Int32, name: String, originalRoot: inout stat?, snapshotPath: [UInt8]? = nil) throws -> ReleaseCopyCounts {
            try requireTime(at: .descriptorOpen, object: .root)
            guard !name.isEmpty, name != ".", name != "..", !name.contains("/"),
                  !name.utf8.contains(0), name.utf8.count <= 255 else {
                throw failure(.descriptorOpen, .name, .root, ReleaseCopyError.invalidInput)
            }
            let before = try named(parent, name, at: .descriptorOpen, object: .root)
            if let originalRoot {
                // A replay may start with a new ctime, but all other fields must match the original root.
                if let field = Self.firstDifference(originalRoot, before), field != .ctime {
                    throw failure(.descriptorOpen, field, .root, JournalLeaseError.identityChanged)
                }
            } else { originalRoot = before }
            let root = openat(parent, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard root >= 0 else { throw failure(.descriptorOpen, .open, .root, JournalLeaseError.system(errno)) }
            defer { Darwin.close(root) }
            try inspect(fd: root, before: before, directory: true, depth: 0, snapshotPath: snapshotPath)
            try requireStable(before, named(parent, name, at: .nameAfterWalk, object: .root),
                at: .nameAfterWalk, object: .root)
            try requireTime(at: .nameAfterWalk, object: .root)
            return counts
        }

        private func requireTime(at point: InstalledTreeFailure.Point, object: InstalledTreeFailure.Object) throws {
            if let deadline, ContinuousClock.now >= deadline {
                throw failure(point, .retryDeadline, object, ReleaseCopyError.limit)
            }
        }

        func failure(_ point: InstalledTreeFailure.Point, _ field: InstalledTreeFailure.Field,
            _ object: InstalledTreeFailure.Object, _ error: Error) -> Error {
            onFailure?(.init(point: point, field: field, object: object))
            return error
        }

        func inspect(fd: Int32, before: stat, directory: Bool, depth: Int, snapshotPath: [UInt8]?) throws {
            let object: InstalledTreeFailure.Object = directory ? (depth == 0 ? .root : .dir) : .file
            try requireTime(at: .descriptorOpen, object: object)
            guard depth <= limits.depth else { throw failure(.descriptorOpen, .limit, object, ReleaseCopyError.limit) }
            let held = try status(fd, at: .descriptorOpen, object: object)
            try requireStable(before, held, at: .descriptorOpen, object: object)
            let context: CopiedReleaseMetadata.Context = installedApplication && object == .root
                ? .installedApplicationRoot : .copiedObject
            try validateStorage(fd, held, directory: directory, at: .descriptorOpen, object: object)
            let attributes = try validateCopied(fd, status(fd, at: .descriptorOpen, object: object), context: context,
                at: .descriptorOpen, object: object)
            try visitOwnedObject?(fd, object)
            if directory {
                let duplicate = dup(fd)
                guard duplicate >= 0 else { throw failure(.descent, .open, object, JournalLeaseError.system(errno)) }
                guard let stream = fdopendir(duplicate) else {
                    Darwin.close(duplicate)
                    throw failure(.descent, .open, object, JournalLeaseError.system(errno))
                }
                defer { closedir(stream) }
                while true {
                    try requireTime(at: .descent, object: object)
                    errno = 0
                    guard let entry = readdir(stream) else {
                        guard errno == 0 else { throw failure(.descent, .entries, object, JournalLeaseError.system(errno)) }
                        break
                    }
                    let name = withUnsafePointer(to: &entry.pointee.d_name) {
                        $0.withMemoryRebound(to: CChar.self, capacity: Int(entry.pointee.d_namlen) + 1) { String(validatingCString: $0) }
                    }
                    guard let name else { throw failure(.descent, .name, object, JournalLeaseError.unsafeMetadata) }
                    if name == "." || name == ".." { continue }
                    counts.entries += 1
                    guard counts.entries <= limits.entries else { throw failure(.descent, .limit, object, ReleaseCopyError.limit) }
                    let childPath = snapshotPath.map { $0 + [47] + Array(name.utf8) }
                    let child = try named(fd, name, at: .descent, object: object)
                    let type = child.st_mode & S_IFMT
                    let childObject: InstalledTreeFailure.Object = type == S_IFDIR ? .dir : .file
                    if type == S_IFLNK {
                        // The protected parent controls link replacement. Targets are checked by the copier and signature reader.
                        guard child.st_uid == owner else {
                            throw failure(.descriptorOpen, .owner, .file, JournalLeaseError.unsafeMetadata)
                        }
                        guard child.st_nlink == 1 else {
                            throw failure(.descriptorOpen, .links, .file, JournalLeaseError.unsafeMetadata)
                        }
                        guard child.st_mode & 0o7000 == 0 else {
                            throw failure(.descriptorOpen, .mode, .file, JournalLeaseError.unsafeMetadata)
                        }
                        let linkFD = openat(fd, name, O_RDONLY | O_SYMLINK | O_CLOEXEC)
                        guard linkFD >= 0 else {
                            throw failure(.descriptorOpen, .open, .file, JournalLeaseError.system(errno))
                        }
                        defer { Darwin.close(linkFD) }
                        let held = try status(linkFD, at: .descriptorOpen, object: .file)
                        try requireStable(child, held, at: .descriptorOpen, object: .file)
                        let attributes = try validateCopied(linkFD, held, context: .copiedObject, at: .descent, object: .file)
                        try requireStable(held, status(linkFD, at: .descent, object: .file), at: .descent, object: .file)
                        if let childPath {
                            var target = [CChar](repeating: 0, count: Int(PATH_MAX))
                            let count = readlinkat(fd, name, &target, target.count)
                            guard count > 0, count < target.count else {
                                throw failure(.descent, .type, .file, JournalLeaseError.identityChanged)
                            }
                            snapshotEntries[childPath] = .init(info: held, attributes: attributes,
                                linkTarget: Array(target.prefix(count)))
                        }
                        counts.links += 1
                    } else {
                        guard type == S_IFDIR || type == S_IFREG else {
                            throw failure(.descent, .type, childObject, JournalLeaseError.unsafeMetadata)
                        }
                        let isDirectory = type == S_IFDIR
                        let flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | (isDirectory ? O_DIRECTORY : 0)
                        let next = openat(fd, name, flags)
                        guard next >= 0 else {
                            throw failure(.descriptorOpen, .open, childObject, JournalLeaseError.system(errno))
                        }
                        do {
                            try inspect(fd: next, before: child, directory: isDirectory, depth: depth + (isDirectory ? 1 : 0),
                                snapshotPath: childPath)
                        } catch { Darwin.close(next); throw error }
                        Darwin.close(next)
                    }
                    try requireStable(child, named(fd, name, at: .nameAfterWalk, object: childObject),
                        at: .nameAfterWalk, object: childObject)
                }
            } else {
                guard held.st_size >= 0, UInt64(held.st_size) <= limits.bytes - counts.bytes else {
                    throw failure(.descent, .limit, object, ReleaseCopyError.limit)
                }
                counts.bytes += UInt64(held.st_size); counts.files += 1
            }
            try requireStable(held, status(fd, at: .descent, object: object), at: .descent, object: object)
            try validateStorage(fd, status(fd, at: .descent, object: object), directory: directory,
                at: .descent, object: object)
            let checkedAttributes = try validateCopied(fd, status(fd, at: .descent, object: object),
                context: context, at: .descent, object: object)
            if let snapshotPath {
                guard attributes == checkedAttributes else {
                    throw failure(.descent, .xattrNames, object, JournalLeaseError.identityChanged)
                }
                try requireStable(held, status(fd, at: .descent, object: object), at: .descent, object: object)
                snapshotEntries[snapshotPath] = .init(info: held, attributes: attributes, linkTarget: nil)
            }
        }

        func named(_ parent: Int32, _ name: String, at point: InstalledTreeFailure.Point,
            object: InstalledTreeFailure.Object) throws -> stat {
            var value = stat()
            guard fstatat(parent, name, &value, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw failure(point, .stat, object, JournalLeaseError.system(errno))
            }
            return value
        }

        func status(_ fd: Int32, at point: InstalledTreeFailure.Point, object: InstalledTreeFailure.Object) throws -> stat {
            var value = stat()
            guard fstat(fd, &value) == 0 else { throw failure(point, .stat, object, JournalLeaseError.system(errno)) }
            return value
        }

        func requireStable(_ before: stat, _ after: stat, at point: InstalledTreeFailure.Point,
            object: InstalledTreeFailure.Object) throws {
            guard let field = Self.firstDifference(before, after) else { return }
            throw failure(point, field, object, JournalLeaseError.identityChanged)
        }

        static func firstDifference(_ a: stat, _ b: stat, compareChangeTime: Bool = true) -> InstalledTreeFailure.Field? {
            if a.st_dev != b.st_dev || a.st_ino != b.st_ino { return .deviceInode }
            if a.st_mode != b.st_mode { return .mode }
            if a.st_nlink != b.st_nlink { return .links }
            if a.st_uid != b.st_uid || a.st_gid != b.st_gid { return .owner }
            if a.st_size != b.st_size { return .size }
            if a.st_flags != b.st_flags { return .flags }
            if a.st_mtimespec.tv_sec != b.st_mtimespec.tv_sec || a.st_mtimespec.tv_nsec != b.st_mtimespec.tv_nsec { return .mtime }
            if compareChangeTime && (a.st_ctimespec.tv_sec != b.st_ctimespec.tv_sec || a.st_ctimespec.tv_nsec != b.st_ctimespec.tv_nsec) {
                return .ctime
            }
            return nil
        }

        private func validateStorage(_ fd: Int32, _ info: stat, directory: Bool,
            at point: InstalledTreeFailure.Point, object: InstalledTreeFailure.Object) throws {
            do {
                try ProtectedStorageMetadata.validate(fd, info, directory: directory, privateObject: false,
                    owner: owner, ancestorOwner: owner)
            } catch { throw failure(point, .storageMetadata, object, error) }
        }

        private func validateCopied(_ fd: Int32, _ info: stat, context: CopiedReleaseMetadata.Context,
            at point: InstalledTreeFailure.Point, object: InstalledTreeFailure.Object) throws -> Set<String> {
            do { return try CopiedReleaseMetadata.checkedAttributeNames(fd, info, context: context) }
            catch {
                let field: InstalledTreeFailure.Field
                if info.st_flags != 0 { field = .flags }
                else if context == .installedApplicationRoot && info.st_mode & S_IFMT != S_IFDIR { field = .mode }
                else { field = .xattrNames }
                throw failure(point, field, object, error)
            }
        }
    }
}
