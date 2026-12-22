import CryptoKit
import Darwin
import Foundation
import RemozioProtocol

enum UninstallDrainError: Error, Equatable {
    case invalidRecord, stalePreview, activityTimedOut, wrongPeer, wrongInstallation, alreadyStarted
    case authorizationRequired, removalCommitted
}

/// A protected commitment to the reviewed scope. This record never stores the caller's authorization.
struct UninstallDrainRecord: Equatable, Sendable {
    static let formatName = "setup.registered-uninstall-drain"
    static let persistentVersion: UInt64 = 4
    private static let legacyActivityVersion: UInt64 = 5

    enum Phase: UInt64, Sendable {
        case admissionClosed = 0, activityQuiesced = 1

        var fileName: String {
            switch self {
            case .admissionClosed: "uninstall-admission-closed.cbor"
            case .activityQuiesced: "uninstall-activity-quiesced.cbor"
            }
        }
    }

    struct Owner: Equatable, Sendable {
        let uid: uid_t
        let directoryID: UUID
    }

    enum Boundary: Equatable, Sendable {
        case registered(UpdateAdmissionLockIdentity)
        case legacyActivity(PreparationFileIdentity)

        fileprivate var formatVersion: UInt64 {
            switch self {
            case .registered: UninstallDrainRecord.persistentVersion
            case .legacyActivity: UninstallDrainRecord.legacyActivityVersion
            }
        }

        fileprivate var canonicalIdentity: (volumeOrDevice: CBORValue, fileID: UInt64) {
            switch self {
            case .registered(let identity):
                (.bytes(identity.volumeBytes), identity.fileID)
            case .legacyActivity(let identity): (.unsigned(UInt64(identity.device)), identity.inode)
            }
        }

        fileprivate var isValid: Bool {
            switch self {
            case .registered(let identity): identity.isValid
            case .legacyActivity(let identity): identity.inode > 0
            }
        }
    }

    let phase: Phase
    let initiatingOwner: Owner
    let macID: Data
    let installationID: Data
    let releaseDigest: Data
    let previewDigest: Data
    let boundary: Boundary

    init(phase: Phase, preview: UninstallPreview, admission: UpdateAdmissionLockIdentity, initiatingOwner: Owner) throws {
        try self.init(phase: phase, preview: preview, boundary: .registered(admission), initiatingOwner: initiatingOwner)
    }

    init(phase: Phase, preview: UninstallPreview, boundary: Boundary, initiatingOwner: Owner) throws {
        self.init(phase: phase, initiatingOwner: initiatingOwner, macID: preview.macID, installationID: preview.installationID,
            releaseDigest: preview.releaseDigest, previewDigest: try Self.digest(preview), boundary: boundary)
        try validate()
    }

    private init(phase: Phase, initiatingOwner: Owner, macID: Data, installationID: Data, releaseDigest: Data, previewDigest: Data,
                 boundary: Boundary) {
        self.phase = phase; self.initiatingOwner = initiatingOwner; self.macID = macID; self.installationID = installationID
        self.releaseDigest = releaseDigest; self.previewDigest = previewDigest; self.boundary = boundary
    }

    static func previewBytes(_ preview: UninstallPreview) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(preview)
    }

    static func digest(_ preview: UninstallPreview) throws -> Data {
        Data(SHA256.hash(data: try previewBytes(preview)))
    }

    func recording(_ phase: Phase) -> Self {
        .init(phase: phase, initiatingOwner: initiatingOwner, macID: macID, installationID: installationID,
            releaseDigest: releaseDigest, previewDigest: previewDigest, boundary: boundary)
    }

    private func validate() throws {
        guard macID.count == 16, installationID.count == 16, releaseDigest.count == 32,
              previewDigest.count == 32, boundary.isValid,
              initiatingOwner.uid > 0, initiatingOwner.uid < UInt32.max else { throw UninstallDrainError.invalidRecord }
    }

    private static let limits = try! CBORLimits(maxBytes: 512, maxDepth: 1, maxItems: 21)

    var bytes: Data { get throws {
        try validate()
        return try DeterministicCBOR.encode(.map([0: .unsigned(boundary.formatVersion), 1: .unsigned(phase.rawValue),
            2: .bytes(macID), 3: .bytes(installationID), 4: .bytes(releaseDigest), 5: .bytes(previewDigest),
            6: boundary.canonicalIdentity.volumeOrDevice, 7: .unsigned(boundary.canonicalIdentity.fileID),
            8: .unsigned(UInt64(initiatingOwner.uid)),
            9: .bytes(ServiceAccountPlan.bytes(initiatingOwner.directoryID))]), limits: Self.limits)
    } }

    static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              Set(fields.keys) == Set(UInt64(0)...9), case .unsigned(let version) = fields[0],
              version == persistentVersion || version == legacyActivityVersion,
              case .unsigned(let raw) = fields[1], let phase = Phase(rawValue: raw),
              case .bytes(let mac) = fields[2], case .bytes(let installation) = fields[3],
              case .bytes(let release) = fields[4], case .bytes(let preview) = fields[5],
              case .unsigned(let fileID) = fields[7], case .unsigned(let rawUID) = fields[8],
              let uid = UInt32(exactly: rawUID), case .bytes(let ownerID) = fields[9], ownerID.count == 16 else {
            throw UninstallDrainError.invalidRecord
        }
        let directoryID = ownerID.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        let boundary: Boundary
        if version == persistentVersion, case .bytes(let volume) = fields[6],
           let identity = try? UpdateAdmissionLockIdentity(volumeBytes: volume, fileID: fileID) {
            boundary = .registered(identity)
        } else if version == legacyActivityVersion, case .unsigned(let rawDevice) = fields[6], let device = UInt32(exactly: rawDevice) {
            boundary = .legacyActivity(.init(device: device, inode: fileID))
        } else { throw UninstallDrainError.invalidRecord }
        let record = Self(phase: phase, initiatingOwner: .init(uid: uid, directoryID: directoryID), macID: mac, installationID: installation, releaseDigest: release,
            previewDigest: preview, boundary: boundary)
        guard try record.bytes == bytes else { throw UninstallDrainError.invalidRecord }
        return record
    }
}

/// The live machine drain owns every change to these two records.
struct UninstallDrainJournal {
    let directory: ProtectedSetupDirectory
    let owner: uid_t

    static func requireAbsent(parent: Int32) throws {
        // An unreadable, malformed or orphaned record closes the gate too.
        let names = [UninstallDrainRecord.Phase.admissionClosed.fileName,
                     UninstallDrainRecord.Phase.activityQuiesced.fileName, UninstallRemovalJournal.planName]
        for name in names {
            var info = stat()
            guard fstatat(parent, name, &info, AT_SYMLINK_NOFOLLOW) != 0 else {
                throw UpdateAdmissionBarrierError.busy
            }
            guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
        }
    }

    static let fenceLockName = "uninstall-fence.lock"
    private static let fenceBytes = Data([1])

    /// The kernel lock serializes even legacy activity readers with the final unlink and directory flush.
    /// If this installation has no lock yet, an existing record still refuses admission.
    static func requireOrdinaryAdmission(parent: Int32, owner: uid_t) throws {
        try withFence(parent: parent, owner: owner, mode: LOCK_SH, allowAbsent: true) {
            try requireAbsent(parent: parent)
        }
    }

    static func withFence<Value>(parent: Int32, owner: uid_t, mode: Int32, allowAbsent: Bool,
                                 _ body: () throws -> Value) throws -> Value {
        let fd = openat(parent, fenceLockName, O_RDWR | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
        if fd < 0, allowAbsent, errno == ENOENT {
            let value = try body()
            var named = stat()
            guard fstatat(parent, fenceLockName, &named, AT_SYMLINK_NOFOLLOW) != 0 else {
                throw UpdateAdmissionBarrierError.busy
            }
            guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
            return value
        }
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = Darwin.close(fd) }
        func verify() throws {
            var held = stat(), named = stat()
            guard fstat(fd, &held) == 0, fstatat(parent, fenceLockName, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw JournalLeaseError.system(errno)
            }
            guard held.st_dev == named.st_dev, held.st_ino == named.st_ino, held.st_size == fenceBytes.count,
                  held.st_mode & 0o777 == 0o600 else { throw JournalLeaseError.identityChanged }
            try ProtectedStorageMetadata.validate(fd, held, directory: false, privateObject: true, owner: owner, ancestorOwner: owner)
        }
        try verify()
        guard flock(fd, mode | LOCK_NB) == 0 else {
            if errno == EWOULDBLOCK { throw UpdateAdmissionBarrierError.busy }
            throw JournalLeaseError.system(errno)
        }
        try verify()
        let value = try body()
        try verify()
        return value
    }

    func withExclusiveFence(verifying verify: () throws -> Void, _ body: () throws -> Void) throws {
        try withExclusiveFence(verifyAt: { _ in try verify() }, body)
    }

    func withExclusiveFence(verifying verify: () throws -> Void, verifyingRetained verifyRetained: () throws -> Void,
                            _ body: () throws -> Void) throws {
        try withExclusiveFence(verifyAt: { point in
            switch point {
            case .preflight:
                let exists = try directory.withDirectory { parent in
                    var info = stat()
                    if fstatat(parent, Self.fenceLockName, &info, AT_SYMLINK_NOFOLLOW) == 0 { return true }
                    guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
                    return false
                }
                if exists { try verifyRetained() } else { try verify() }
            case .retainedReadback:
                try verifyRetained()
            case .beforePublication, .publishedReadback:
                try verify()
            }
        }, body)
    }

    private func withExclusiveFence(verifyAt: (AdministrativeSetupPublication.VerificationPoint) throws -> Void,
                                    _ body: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(Self.fenceBytes, file: .uninstallFenceLock,
            directory: directory, owner: owner, verifyAt: verifyAt)
        try directory.withDirectory { parent in
            try Self.withFence(parent: parent, owner: owner, mode: LOCK_EX, allowAbsent: false, body)
        }
    }

    func read() throws -> UninstallDrainRecord? {
        try directory.withDirectory { _ in try Self.read(anchor: directory.path, owner: owner) }
    }

    static func read(anchor: String, owner: uid_t) throws -> UninstallDrainRecord? {
        let initial = try read(.admissionClosed, anchor: anchor, owner: owner)
        let finished = try read(.activityQuiesced, anchor: anchor, owner: owner)
        guard finished == nil || finished == initial?.recording(.activityQuiesced) else {
            throw UninstallDrainError.invalidRecord
        }
        return finished ?? initial
    }

    private static func read(_ phase: UninstallDrainRecord.Phase, anchor: String, owner: uid_t) throws -> UninstallDrainRecord? {
        let bytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: anchor,
            relativePath: phase.fileName, owner: owner)
        guard let bytes else { return nil }
        let record = try UninstallDrainRecord.decode(bytes)
        guard record.phase == phase else { throw UninstallDrainError.invalidRecord }
        return record
    }

    func cancel(_ initial: UninstallDrainRecord, verifying verify: () throws -> Void,
                afterQuiescedRemoval: () throws -> Void = {}) throws {
        precondition(initial.phase == .admissionClosed)
        try verify()
        guard try UninstallRemovalJournal(directory: directory, owner: owner).plan() == nil else {
            throw UninstallDrainError.removalCommitted
        }
        if let retained = try read() {
            guard retained.recording(.admissionClosed) == initial else { throw UninstallDrainError.invalidRecord }
            if retained.phase == .activityQuiesced {
                try AdministrativeSetupPublication.removeUninstallDrain(retained, directory: directory,
                    owner: owner, verify: verify)
                try afterQuiescedRemoval()
                guard try read() == initial else { throw UninstallDrainError.invalidRecord }
            }
            try AdministrativeSetupPublication.removeUninstallDrain(initial, directory: directory, owner: owner, verify: verify)
        }
        // A retry can reach here after the second unlink succeeded but its durability check failed.
        try directory.withDirectory { parent in
            try verify()
            try Self.requireAbsent(parent: parent)
            guard fsync(parent) == 0 else { throw JournalLeaseError.system(errno) }
            try Self.requireAbsent(parent: parent)
        }
        try verify()
    }

    func append(_ record: UninstallDrainRecord, verifying verify: () throws -> Void,
                beforePublication: () throws -> Void = {}) throws {
        try verify()
        switch record.phase {
        case .admissionClosed:
            guard try read() == nil else { throw UninstallDrainError.alreadyStarted }
        case .activityQuiesced:
            let initial = try directory.withDirectory { _ in
                try Self.read(.admissionClosed, anchor: directory.path, owner: owner)
            }
            guard initial == record.recording(.admissionClosed) else {
                throw UninstallDrainError.invalidRecord
            }
        }
        _ = try AdministrativeSetupPublication.publish(record.bytes, file: .uninstallDrain(record.phase),
            directory: directory, owner: owner, verify: verify, didStage: { stage in
                if case .staged = stage { try beforePublication() }
            })
        guard try read() == record else { throw UninstallDrainError.invalidRecord }
        try verify()
    }
}
