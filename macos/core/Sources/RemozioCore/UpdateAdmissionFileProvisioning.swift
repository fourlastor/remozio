import Darwin
import Foundation

/// Provisions empty lock files during an existing idle boundary. This result grants no activation or admission authority.
/// The setup owner must retain the exact identities before publishing runtime metadata.
enum UpdateAdmissionFileProvisioning {
    enum Mode { case createIfAbsent, requireExisting }
    enum Stage { case staged(UpdateAdmissionScope), published(UpdateAdmissionScope) }
    struct Result: Equatable, Sendable {
        let identities: [UpdateAdmissionScope: PreparationFileIdentity]
        let createdScopes: Set<UpdateAdmissionScope>
    }

    static func prepare(machineDirectory: String, accountID: Data, activity: ReleaseActivityToken,
        mode: Mode, expected: [UpdateAdmissionScope: PreparationFileIdentity]?,
        verifyCurrent: @escaping () throws -> Void) throws -> Result {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let directory = try ReleaseDestinationLease.acquire(path: machineDirectory)
        defer { directory.close() }
        return try prepare(directory: directory, owner: 0, accountID: accountID, activity: activity,
            mode: mode, expected: expected, verifyCurrent: verifyCurrent)
    }

    // Same-owner fixtures exercise the actual files. They cannot grant Root installation authority.
    static func prepare(directory: ReleaseDestinationLease, owner: uid_t, accountID: Data, activity: ReleaseActivityToken,
        mode: Mode, expected: [UpdateAdmissionScope: PreparationFileIdentity]?,
        verifyCurrent: @escaping () throws -> Void, didStage: (Stage) throws -> Void = { _ in }) throws -> Result {
        let scopes: [UpdateAdmissionScope] = [.machine, .account(accountID)]
        let names = try Dictionary(uniqueKeysWithValues: scopes.map { ($0, try $0.fileName) })
        guard getuid() == owner, geteuid() == owner,
              expected == nil || Set(expected!.keys).isSubset(of: Set(scopes)) else {
            throw UpdateAdmissionProvisioningError.invalidScope
        }
        let processID = getpid()
        func verify() throws {
            guard getpid() == processID, getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
            // The caller check runs first, so a token it closes is detected before the next side effect.
            try verifyCurrent(); try activity.validateExclusive(in: directory); try directory.validate()
        }
        try verify()
        // The loan keeps the exclusive lock through publication even if the token closes concurrently.
        return try activity.withExclusiveLoan(in: directory) { try directory.withDirectory { parent in
            var identities: [UpdateAdmissionScope: PreparationFileIdentity] = [:], created = Set<UpdateAdmissionScope>()
            for scope in scopes {
                let name = names[scope]!
                let fd = openat(parent, name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                if fd >= 0 {
                    defer { _ = Darwin.close(fd) }
                    let identity = try inspect(fd, parent: parent, name: name, owner: owner)
                    if let pinned = expected?[scope] {
                        guard pinned == identity else { throw JournalLeaseError.identityChanged }
                    } else {
                        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
                            throw errno == EWOULDBLOCK ? JournalLeaseError.busy : JournalLeaseError.system(errno)
                        }
                    }
                    try verify(); try synchronize(fd); try synchronize(parent)
                    guard try inspect(fd, parent: parent, name: name, owner: owner) == identity else { throw JournalLeaseError.identityChanged }
                    identities[scope] = identity; continue
                }
                guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
                guard mode == .createIfAbsent, expected?[scope] == nil else { throw UpdateAdmissionProvisioningError.missingFile }
                let staging = ".remozio-update-admission-" + UUID().uuidString
                let staged = openat(parent, staging, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
                guard staged >= 0 else { throw JournalLeaseError.system(errno) }
                var published = false
                defer {
                    if !published {
                        var held = stat(), named = stat()
                        if fstat(staged, &held) == 0, fstatat(parent, staging, &named, AT_SYMLINK_NOFOLLOW) == 0,
                           held.st_dev == named.st_dev, held.st_ino == named.st_ino { _ = unlinkat(parent, staging, 0) }
                    }
                    _ = Darwin.close(staged)
                }
                guard let acl = acl_init(0) else { throw JournalLeaseError.system(errno) }
                defer { acl_free(UnsafeMutableRawPointer(acl)) }
                guard acl_set_fd(staged, acl) == 0 else { throw JournalLeaseError.system(errno) }
                let identity = try inspect(staged, parent: parent, name: staging, owner: owner)
                guard flock(staged, LOCK_EX | LOCK_NB) == 0 else { throw JournalLeaseError.system(errno) }
                try synchronize(staged); try verify(); try didStage(.staged(scope)); try verify()
                guard try inspect(staged, parent: parent, name: staging, owner: owner) == identity else { throw JournalLeaseError.identityChanged }
                guard renameatx_np(parent, staging, parent, name, UInt32(RENAME_EXCL)) == 0 else { throw JournalLeaseError.system(errno) }
                published = true; try synchronize(parent); try didStage(.published(scope)); try verify()
                guard try inspect(staged, parent: parent, name: name, owner: owner) == identity else { throw JournalLeaseError.identityChanged }
                identities[scope] = identity; created.insert(scope)
            }
            for scope in scopes {
                let name = names[scope]!, fd = openat(parent, name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                guard fd >= 0 else { throw JournalLeaseError.system(errno) }
                defer { _ = Darwin.close(fd) }
                guard try inspect(fd, parent: parent, name: name, owner: owner) == identities[scope] else {
                    throw JournalLeaseError.identityChanged
                }
            }
            guard identities[.machine] != identities[.account(accountID)] else { throw JournalLeaseError.identityChanged }
            try verify(); return .init(identities: identities, createdScopes: created)
        } }
    }

    static func stageFirst(parent: Int32, owner: uid_t, inventory: InstallationInventory,
        verify: () throws -> Void, retain: (UpdateAdmissionRegistrationRecord) throws -> Void,
        didStage: (Stage) throws -> Void) throws -> UpdateAdmissionRegistrationRecord {
        let revision = UUID()
        let scopes = [UpdateAdmissionScope.machine] + inventory.accounts.map { UpdateAdmissionScope.account($0.accountID) }
        var staging: [(name: String, identity: PreparationFileIdentity)] = []
        var retaining = false
        defer {
            if !retaining {
                for file in staging {
                    var info = stat()
                    if fstatat(parent, file.name, &info, AT_SYMLINK_NOFOLLOW) == 0,
                       UInt32(bitPattern: info.st_dev) == file.identity.device, info.st_ino == file.identity.inode {
                        _ = unlinkat(parent, file.name, 0)
                    }
                }
                _ = fsync(parent)
            }
        }
        for (index, scope) in scopes.enumerated() {
            try verify()
            let name = stagingName(revision, index)
            let fd = openat(parent, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, 0o600)
            guard fd >= 0 else { throw JournalLeaseError.system(errno) }
            defer { _ = Darwin.close(fd) }
            var info = stat()
            guard fstat(fd, &info) == 0 else { throw JournalLeaseError.system(errno) }
            staging.append((name, .init(device: UInt32(bitPattern: info.st_dev), inode: info.st_ino)))
            guard let acl = acl_init(0) else { throw JournalLeaseError.system(errno) }
            defer { acl_free(UnsafeMutableRawPointer(acl)) }
            guard acl_set_fd(fd, acl) == 0 else { throw JournalLeaseError.system(errno) }
            guard try inspect(fd, parent: parent, name: name, owner: owner) == staging[index].identity else {
                throw JournalLeaseError.identityChanged
            }
            try synchronize(fd)
            try didStage(.staged(scope))
        }
        try synchronize(parent)
        try verify()
        let accounts = zip(inventory.accounts, staging.dropFirst()).map { account, file in
            UpdateAdmissionRegistrationRecord.Account(accountID: account.accountID, identity: file.identity)
        }
        let value = try UpdateAdmissionRegistrationRecord(macID: inventory.macID, installationID: inventory.installationID,
            machine: staging[0].identity, accounts: accounts, designatedOwner: nil, revision: revision)
        // A failed intent publication may already have reached the directory. Retain the staged files in that case.
        retaining = true
        try retain(value)
        return value
    }

    static func validateFirstNames(parent: Int32, allowed: Set<String>) throws {
        let names = try UninstallFinalizerJobAbsence.readDirectory(parent)
        guard names.allSatisfy({ name in
            (name != UpdateAdmissionBarrier.fileName && !UpdateAdmissionScope.isAccountFileName(name)) || allowed.contains(name)
        }) else { throw JournalLeaseError.identityChanged }
    }

    static func validateFirstFiles(_ value: UpdateAdmissionRegistrationRecord, parent: Int32, owner: uid_t,
        publish: Bool, verify: () throws -> Void, didStage: (Stage) throws -> Void = { _ in }) throws {
        let entries = [ (UpdateAdmissionScope.machine, value.machine) ] + value.accounts.map { (.account($0.accountID), $0.identity) }
        try validateFirstNames(parent: parent, allowed: Set(try entries.map { try $0.0.fileName }))
        func checkEntries(rename: Bool) throws {
            for (index, entry) in entries.enumerated() {
                try verify()
                let (scope, identity) = entry
                let target = try scope.fileName
                let staging = stagingName(value.revision, index)
                var named = stat()
                let exists = fstatat(parent, target, &named, AT_SYMLINK_NOFOLLOW) == 0
                if !exists, errno != ENOENT { throw JournalLeaseError.system(errno) }
                guard exists || publish else { throw UpdateAdmissionProvisioningError.missingFile }
                if exists {
                    guard fstatat(parent, staging, &named, AT_SYMLINK_NOFOLLOW) != 0 else { throw JournalLeaseError.identityChanged }
                    guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
                }
                let name = exists ? target : staging
                let fd = openat(parent, name, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
                guard fd >= 0 else { throw JournalLeaseError.system(errno) }
                defer { _ = Darwin.close(fd) }
                guard try inspect(fd, parent: parent, name: name, owner: owner) == identity else { throw JournalLeaseError.identityChanged }
                guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
                    throw errno == EWOULDBLOCK ? JournalLeaseError.busy : JournalLeaseError.system(errno)
                }
                try verify()
                if rename && !exists {
                    guard try inspect(fd, parent: parent, name: staging, owner: owner) == identity else { throw JournalLeaseError.identityChanged }
                    guard renameatx_np(parent, staging, parent, target, UInt32(RENAME_EXCL)) == 0 else { throw JournalLeaseError.system(errno) }
                }
                if rename {
                    try synchronize(fd)
                    try synchronize(parent)
                    if !exists { try didStage(.published(scope)) }
                }
                guard try inspect(fd, parent: parent, name: rename ? target : name, owner: owner) == identity else {
                    throw JournalLeaseError.identityChanged
                }
            }
        }
        // Refuse an inconsistent set before publishing any remaining file.
        try checkEntries(rename: false)
        if publish { try checkEntries(rename: true) }
        try verify()
    }

    private static func stagingName(_ revision: UUID, _ index: Int) -> String {
        ".remozio-first-admission-\(revision.uuidString)-\(index)"
    }

    private static func inspect(_ fd: Int32, parent: Int32, name: String, owner: uid_t) throws -> PreparationFileIdentity {
        var held = stat(), named = stat()
        guard fstat(fd, &held) == 0, fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW) == 0 else { throw JournalLeaseError.system(errno) }
        guard held.st_dev == named.st_dev, held.st_ino == named.st_ino, held.st_size == 0,
              held.st_mode & 0o7777 == 0o600 else { throw JournalLeaseError.unsafeMetadata }
        let flags = fcntl(fd, F_GETFD)
        guard flags >= 0, flags & FD_CLOEXEC != 0 else { throw JournalLeaseError.unsafeMetadata }
        try ProtectedStorageMetadata.validate(fd, held, directory: false, privateObject: true, owner: owner, ancestorOwner: owner)
        return .init(device: UInt32(bitPattern: held.st_dev), inode: held.st_ino)
    }
    private static func synchronize(_ fd: Int32) throws { guard fsync(fd) == 0 else { throw JournalLeaseError.system(errno) } }
}
