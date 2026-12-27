import Darwin
import Foundation

public enum PackageBootstrapError: Error, Equatable {
    case invalidProfile, existingApplication, retainedState, wrongRelease, invalidState, shortcutConflict
    case uninstallRecoveryRequired
}

/// Public package pins. The builder obtains these from the verified app, not an installed candidate.
public struct PackageBootstrapProfile: Equatable, Sendable {
    public let teamID: String
    public let setupHash: Data
    public let releaseDigest: Data
    public init(teamID: String, setupHash: Data, releaseDigest: Data) throws {
        guard teamID.utf8.count == 10, teamID.utf8.allSatisfy({ (65...90).contains($0) || (48...57).contains($0) }),
              setupHash.count == 20, releaseDigest.count == 32 else { throw PackageBootstrapError.invalidProfile }
        self.teamID = teamID; self.setupHash = setupHash; self.releaseDigest = releaseDigest
    }
    public init(argument: String) throws {
        let parts = argument.split(separator: ":", omittingEmptySubsequences: false)
        guard parts.count == 3, argument.utf8.count == 116 else { throw PackageBootstrapError.invalidProfile }
        func bytes(_ text: Substring, count: Int) throws -> Data {
            let values = Array(text.utf8)
            guard values.count == count * 2, values.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }) else {
                throw PackageBootstrapError.invalidProfile
            }
            func digit(_ value: UInt8) -> UInt8 { value <= 57 ? value - 48 : value - 87 }
            return Data(stride(from: 0, to: values.count, by: 2).map { digit(values[$0]) * 16 + digit(values[$0 + 1]) })
        }
        try self.init(teamID: String(parts[0]), setupHash: bytes(parts[1], count: 20), releaseDigest: bytes(parts[2], count: 32))
    }
    public var argument: String {
        func hex(_ value: Data) -> String { LowercaseHexadecimal.encode(value) }
        return teamID + ":" + hex(setupHash) + ":" + hex(releaseDigest)
    }
    func validate(_ release: SignedReleaseEvidence) throws {
        guard try InstallationInventory.digest(release) == releaseDigest,
              release.codeDirectoryHashes[.setupController] == setupHash else { throw PackageBootstrapError.wrongRelease }
    }
}

/// Explicit package operations only. They grant no enrollment, execution or service registration.
public enum PackageBootstrap {
    public enum Plan: String, Equatable, Sendable { case bootstrap, retained }

    public enum Operation: String {
        case prepare = "--prepare-package"
        case inspect = "--inspect-package"
        case ensureEntry = "--ensure-app-entry"
        case previewUninstall = "--preview-uninstall"
        case recoverUninstall = "--recover-uninstall-package"

        public func failureMessage(stage: FailureStage, treeFailure: InstalledTreeFailure? = nil, error: (any Error)? = nil) -> String {
            let label: String
            switch self {
            case .prepare: label = "package_prepare_failed"
            case .inspect: label = "package_inspect_failed"
            case .ensureEntry: label = "package_ensure_entry_failed"
            case .previewUninstall: label = "uninstall_preview_failed"
            case .recoverUninstall: label = "uninstall_recovery_failed"
            }
            let message = "\(label) stage=\(stage.rawValue)" + (error.map(BootstrapFailureDetails.message(for:)) ?? "")
            guard let treeFailure, stage == .installedTree || stage == .installedTreeRecheck else { return message }
            return message + BootstrapFailureDetails.treeMessage(treeFailure)
        }
    }

    public static func installedTreeRetryMessage(stage: FailureStage, failure: InstalledTreeFailure, attempt: Int) -> String {
        "package_inspect_retry stage=\(stage.rawValue)" + BootstrapFailureDetails.treeMessage(failure) + " attempt=\(attempt)"
    }

    public enum FailureStage: String {
        case unclassified
        case profileArgument = "profile_argument"
        case callerIdentity = "caller_identity"
        case applicationEntry = "application_entry"
        case sharedDirectory = "shared_directory"
        case freshState = "fresh_state"
        case uninstallRecovery = "uninstall_recovery"
        case payloadDirectory = "payload_directory"
        case payloadState = "payload_state"
        case destinationLease = "destination_lease"
        case installedTree = "installed_tree"
        case signedRelease = "signed_release"
        case profilePins = "profile_pins"
        case installedState = "installed_state"
        case uninstallPreview = "uninstall_preview"
        case resultEncoding = "result_encoding"
        case sharedDirectoryRecheck = "shared_directory_recheck"
        case destinationLeaseRecheck = "destination_lease_recheck"
        case installedTreeRecheck = "installed_tree_recheck"
        case signedReleaseRecheck = "signed_release_recheck"
        case profilePinsRecheck = "profile_pins_recheck"
    }

    private static func atStage<Value>(_ stage: FailureStage, onFailure: (FailureStage) -> Void, tracePreview: Bool = false,
        _ body: () throws -> Value) throws -> Value {
        do { return try tracePreviewPhase(stage, enabled: tracePreview, body) }
        catch { onFailure(stage); throw error }
    }

    private static func tracePreviewPhase<Value>(_ stage: FailureStage, enabled: Bool,
                                                 _ body: () throws -> Value) rethrows -> Value {
        guard enabled else { return try body() }
        let started = DispatchTime.now()
        defer { SetupUninstallDiagnostics.recordPreviewPhase(stage, started: started) }
        return try body()
    }

    private static var sharedPath: String {
        URL(fileURLWithPath: AdministrativeSetupConfiguration.startupPath).deletingLastPathComponent().path
    }
    private static func verifyCaller(_ profile: PackageBootstrapProfile) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let requirement = try XPCPeerPolicy(teamID: profile.teamID, componentIdentifier: "dev.sebastiano.remozio.macos.setup-controller",
            approvedCodeDirectoryHashes: [profile.setupHash], expectedUserID: 0).requirement
        try DynamicCodeValidation.validateSelf(requirement: requirement)
    }
    /// The native package authorization covers this temporary helper and its pinned profile.
    /// This mode does not relax the installed service's protected-path startup checks.
    public static func preparePayload(_ profile: PackageBootstrapProfile,
        onFailure: (FailureStage) -> Void = { _ in }) throws {
        try atStage(.callerIdentity, onFailure: onFailure) { try verifyCaller(profile) }
        try UninstallPackageRecovery.withInstallAdmission {
            try prepareFreshPayload(onFailure: onFailure)
        }
    }

    public static func recoverUninstall(_ profile: PackageBootstrapProfile,
        onFailure: (FailureStage) -> Void = { _ in }) throws -> Bool {
        try atStage(.callerIdentity, onFailure: onFailure) { try verifyCaller(profile) }
        return try atStage(.uninstallRecovery, onFailure: onFailure) { try UninstallPackageRecovery.run(profile: profile) }
    }

    private static func prepareFreshPayload(onFailure: (FailureStage) -> Void) throws {
        try atStage(.applicationEntry, onFailure: onFailure) { try inspectEntry(parent: "/Applications", owner: 0) }
        let shared = try atStage(.sharedDirectory, onFailure: onFailure) {
            try ProtectedSetupDirectory.createOrOpen(path: sharedPath, visibility: .sharedMetadata)
        }
        defer { shared.close() }
        try atStage(.freshState, onFailure: onFailure) { try requireFreshState(shared) }
        let appsPath = URL(fileURLWithPath: MachineBootstrap.bundlePath).deletingLastPathComponent().path
        let applications = try atStage(.payloadDirectory, onFailure: onFailure) {
            try ProtectedSetupDirectory.createOrOpen(path: appsPath, visibility: .sharedMetadata)
        }
        defer { applications.close() }
        try atStage(.payloadState, onFailure: onFailure) { try preparePayload(shared: shared, applications: applications) }
    }
    static func requireFreshState(_ shared: ProtectedSetupDirectory) throws {
        try shared.withDirectory { fd in
            for name in ["Machine", AdministrativeSetupPublication.File.startup.name,
                         AdministrativeSetupPublication.File.bootstrapIntent.name, AdministrativeSetupPublication.File.bootstrapCompletion.name] {
                var info = stat()
                if fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 { throw PackageBootstrapError.retainedState }
                guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
            }
        }
    }
    static func preparePayload(shared: ProtectedSetupDirectory, applications: ProtectedSetupDirectory) throws {
        try requireFreshState(shared)
        try applications.withDirectory { fd in
            var info = stat()
            if fstatat(fd, "Remozio.app", &info, AT_SYMLINK_NOFOLLOW) == 0 { throw PackageBootstrapError.existingApplication }
            guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
            try shared.validate()
        }
    }
    public static func inspectInstalled(_ profile: PackageBootstrapProfile,
        onTreeFailure: ((FailureStage, InstalledTreeFailure) -> Void)? = nil,
        onTreeRetry: ((FailureStage, InstalledTreeFailure, Int) -> Void)? = nil,
        onFailure: (FailureStage) -> Void = { _ in }) throws -> Plan {
        try atStage(.callerIdentity, onFailure: onFailure) { try verifyCaller(profile) }
        try atStage(.uninstallRecovery, onFailure: onFailure) { try UninstallPackageRecovery.withInstallAdmission {} }
        try atStage(.applicationEntry, onFailure: onFailure) { try inspectEntry(parent: "/Applications", owner: 0) }
        return try withInstalled(profile, onTreeFailure: onTreeFailure, onTreeRetry: onTreeRetry, onFailure: onFailure) { shared, release, _ in
            try atStage(.installedState, onFailure: onFailure) {
                try inspectState(shared: shared, owner: 0, bundlePath: MachineBootstrap.bundlePath,
                    machinePath: MachineBootstrap.machineDirectory, release: release)
            }
        }
    }
    public static func previewUninstall(_ profile: PackageBootstrapProfile,
        onTreeFailure: ((FailureStage, InstalledTreeFailure) -> Void)? = nil,
        onFailure: (FailureStage) -> Void = { _ in }) throws -> UninstallPreview {
        try previewUninstall(profile, tracePreview: false, onTreeFailure: onTreeFailure, onFailure: onFailure)
    }

    static func previewUninstall(_ profile: PackageBootstrapProfile, tracePreview: Bool,
        releaseReuse: SignedReleaseReuse? = nil,
        onTreeFailure: ((FailureStage, InstalledTreeFailure) -> Void)? = nil,
        onFailure: (FailureStage) -> Void = { _ in }) throws -> UninstallPreview {
        try atStage(.callerIdentity, onFailure: onFailure) { try verifyCaller(profile) }
        return try withInstalled(profile, onTreeFailure: onTreeFailure, onTreeRetry: nil,
                                 tracePreview: tracePreview, releaseReuse: releaseReuse, snapshotsTree: true,
                                 onFailure: onFailure) { shared, release, placement in
            try atStage(.uninstallPreview, onFailure: onFailure, tracePreview: tracePreview) {
                guard try inspectState(shared: shared, owner: 0, bundlePath: MachineBootstrap.bundlePath,
                    machinePath: MachineBootstrap.machineDirectory, release: release) == .retained else {
                    throw UninstallPreviewError.unsupportedScope
                }
                let startup = try ProtectedServiceConfiguration.readIdentity(path: AdministrativeSetupConfiguration.startupPath)
                let configuration = try AdministrativeSetupConfiguration.decode(startup.bytes)
                let path = MachineBootstrap.machineDirectory
                guard configuration.machineDirectory == path else { throw UninstallPreviewError.unsupportedScope }
                let reader = try ServiceAccountDirectoryReader()
                let bundleName = URL(fileURLWithPath: MachineBootstrap.bundlePath).lastPathComponent
                let lease = try InstallationStorageLease.acquire(directoryPath: path, fileAccess: .readOnlySnapshot)
                return try UninstallPreview.readStableMachine(lease: lease, macID: configuration.macID) { scope in
                    try configuration.validate(inventory: scope.inventory, release: release)
                    guard try inspectState(shared: shared, owner: 0, bundlePath: MachineBootstrap.bundlePath,
                        machinePath: path, release: release) == .retained else { throw UninstallPreviewError.unstable }
                    try startup.requireSame(as: ProtectedServiceConfiguration.readIdentity(path: AdministrativeSetupConfiguration.startupPath))
                    return try UninstallPreview.capture(scope: scope, release: release,
                        bundle: placement.preparationCopyIdentity(name: bundleName),
                        shortcut: inspectEntryIdentity(parent: "/Applications", owner: 0, requireOwnedEntry: true),
                        directoryState: reader.state(claim:kind:),
                        listJobs: { try FileManager.default.contentsOfDirectory(atPath: InstalledAccountJobManifest.directory) },
                        readPlist: ProtectedServiceConfiguration.readOptionalInstalledJob)
                }
            }
        }
    }

    /// Holds signed evidence for previews inside a scope. Removal plan checks require an exact tree snapshot.
    final class SignedReleaseReuse: @unchecked Sendable {
        static let maximumAge: UInt64 = 300 * 1_000_000_000
        private let now: () -> UInt64
        private let lock = NSLock()
        let requiresSnapshot: Bool
        /// Status polls can open and close scopes on other threads while a drain poll's scope is still open.
        private var openScopes = 0
        private var held: (bundle: PreparationFileIdentity, tree: Tree, release: SignedReleaseEvidence, checkedAt: UInt64)?

        /// The default clock keeps counting while the Mac sleeps.
        init(requiresSnapshot: Bool = false, now: @escaping () -> UInt64 = { clock_gettime_nsec_np(CLOCK_MONOTONIC) }) {
            self.requiresSnapshot = requiresSnapshot
            self.now = now
        }

        enum Caller: String {
            case begin, status, drainPoll = "drain_poll", drainPublish = "drain_publish"
            case commitRemoval = "commit_removal"
        }
        enum Miss: String { case noScope = "no_scope", empty, bundle, tree, expired }
        enum Tree: Equatable {
            case counts(ReleaseCopyCounts)
            case snapshot(ProtectedReleaseTreeInspection.Snapshot)
        }

        /// `fresh` drops held evidence first, so the scope's first preview checks the signature again.
        func scoped<T>(fresh: Bool, caller: Caller, _ body: () throws -> T) rethrows -> T {
            let open = lock.withLock { openScopes += 1; if fresh { held = nil }; return openScopes }
            SetupUninstallDiagnostics.recordReleaseReuseScope(caller.rawValue, opened: true, fresh: fresh, openScopes: open)
            defer {
                let open = lock.withLock { openScopes -= 1; return openScopes }
                SetupUninstallDiagnostics.recordReleaseReuseScope(caller.rawValue, opened: false, fresh: fresh, openScopes: open)
            }
            return try body()
        }

        func evidence(bundle: PreparationFileIdentity, tree: Tree) -> SignedReleaseEvidence? {
            let result: (SignedReleaseEvidence?, Miss?, Int) = lock.withLock {
                guard openScopes > 0 else { return (nil, .noScope, openScopes) }
                guard let held else { return (nil, .empty, openScopes) }
                guard held.bundle == bundle else {
                    if requiresSnapshot { self.held = nil }
                    return (nil, .bundle, openScopes)
                }
                guard held.tree == tree else {
                    if requiresSnapshot { self.held = nil }
                    return (nil, .tree, openScopes)
                }
                let current = now()
                guard current >= held.checkedAt, current - held.checkedAt <= Self.maximumAge else {
                    self.held = nil
                    return (nil, .expired, openScopes)
                }
                return (held.release, nil, openScopes)
            }
            SetupUninstallDiagnostics.recordReleaseReuseLookup(miss: result.1?.rawValue, openScopes: result.2)
            return result.0
        }

        func recheck(_ reused: SignedReleaseEvidence,
                     original: (bundle: PreparationFileIdentity, tree: Tree),
                     current: (bundle: PreparationFileIdentity, tree: Tree),
                     inspect: () throws -> SignedReleaseEvidence) rethrows -> (release: SignedReleaseEvidence, fresh: Bool) {
            let confirmed = evidence(bundle: current.bundle, tree: current.tree) != nil
            if confirmed, original.bundle == current.bundle, original.tree == current.tree {
                return (reused, false)
            }
            return (try inspect(), true)
        }

        func store(_ release: SignedReleaseEvidence, bundle: PreparationFileIdentity, tree: Tree) {
            let stored = lock.withLock {
                guard openScopes > 0 else { return false }
                if requiresSnapshot, case .counts = tree { return false }
                held = (bundle, tree, release, now())
                return true
            }
            SetupUninstallDiagnostics.recordReleaseReuseStore(stored: stored)
        }
    }

    typealias InstalledCopy = (bundle: PreparationFileIdentity, tree: SignedReleaseReuse.Tree)

    /// One signature check covers a whole preview when exact snapshots from before that check and after the reads match.
    /// File counts alone never do. A process with root rights could still change a file without changing its metadata;
    /// the next full check would see that change (#1236).
    static func signatureCheckCovers(original: InstalledCopy?, current: InstalledCopy?) -> Bool {
        guard let original, let current, case .snapshot = original.tree else { return false }
        return original.bundle == current.bundle && original.tree == current.tree
    }

    static func requireRegisteredUninstallFormats(_ profile: PackageBootstrapProfile) throws {
        try verifyCaller(profile)
        try withInstalled(profile, onTreeFailure: nil, onTreeRetry: nil, onFailure: { _ in }) { _, release, _ in
            guard let setup = release.manifest.components.first(where: { $0.role == .setupController }),
                  let format = setup.formats.first(where: { $0.name == UninstallDrainRecord.formatName }),
                  format.readers.contains(UninstallDrainRecord.persistentVersion),
                  format.writers.contains(UninstallDrainRecord.persistentVersion) else {
                throw PreparationStoreError.incompatibleStore
            }
        }
    }

    private static func withInstalled<T>(_ profile: PackageBootstrapProfile,
        onTreeFailure: ((FailureStage, InstalledTreeFailure) -> Void)?,
        onTreeRetry: ((FailureStage, InstalledTreeFailure, Int) -> Void)?, tracePreview: Bool = false,
        releaseReuse: SignedReleaseReuse? = nil, snapshotsTree: Bool = false, onFailure: (FailureStage) -> Void,
        body: (ProtectedSetupDirectory, SignedReleaseEvidence, ReleaseDestinationLease) throws -> T) throws -> T {
        let bundle = URL(fileURLWithPath: MachineBootstrap.bundlePath)
        let placement = try atStage(.destinationLease, onFailure: onFailure) {
            try ReleaseDestinationLease.acquire(path: bundle.deletingLastPathComponent().path)
        }
        defer { placement.close() }
        func inspectTree(_ stage: FailureStage) throws -> SignedReleaseReuse.Tree {
            try tracePreviewPhase(stage, enabled: tracePreview) {
                if snapshotsTree,
                   let snapshot = try? placement.snapshotInstalledApplication(name: bundle.lastPathComponent) {
                    return .snapshot(snapshot)
                }
                var detail: InstalledTreeFailure?
                do {
                    return .counts(try placement.inspectInstalledApplicationWithRootCTimeRetry(name: bundle.lastPathComponent,
                        onFailure: { detail = $0 }, onRetry: { onTreeRetry?(stage, $0, $1) }))
                } catch {
                    if let onTreeFailure, let detail { onTreeFailure(stage, detail) }
                    else { onFailure(stage) }
                    throw error
                }
            }
        }
        let tree = try inspectTree(.installedTree)
        func inspectRelease() throws -> SignedReleaseEvidence {
            try SignedReleaseInspection.inspect(bundle, teamID: profile.teamID, appIdentifier: "dev.sebastiano.remozio.macos")
        }
        func bundleIdentity() throws -> PreparationFileIdentity {
            try placement.preparationCopyIdentity(name: bundle.lastPathComponent)
        }
        let original: InstalledCopy? = try snapshotsTree ? (bundleIdentity(), tree) : nil
        let reused = original.flatMap { releaseReuse?.evidence(bundle: $0.bundle, tree: $0.tree) }
        let release = try reused ?? atStage(.signedRelease, onFailure: onFailure, tracePreview: tracePreview, inspectRelease)
        try atStage(.profilePins, onFailure: onFailure) { try profile.validate(release) }
        let shared = try atStage(.sharedDirectory, onFailure: onFailure) {
            try ProtectedSetupDirectory(anchor: "/", relativePath: String(sharedPath.dropFirst()), owner: 0,
                visibility: .sharedMetadata, createIfMissing: false)
        }
        defer { shared.close() }
        let value = try body(shared, release, placement)
        try atStage(.sharedDirectoryRecheck, onFailure: onFailure) { try shared.validate() }
        try atStage(.destinationLeaseRecheck, onFailure: onFailure) { try placement.validate() }
        let rechecked = try inspectTree(.installedTreeRecheck)
        let current: InstalledCopy? = try snapshotsTree ? (bundleIdentity(), rechecked) : nil
        func recheckSignature() throws -> SignedReleaseEvidence {
            try atStage(.signedReleaseRecheck, onFailure: onFailure, tracePreview: tracePreview, inspectRelease)
        }
        let checked: (release: SignedReleaseEvidence, fresh: Bool)
        if let reused, let releaseReuse, let original, let current {
            checked = try releaseReuse.recheck(reused, original: original, current: current, inspect: recheckSignature)
        } else if signatureCheckCovers(original: original, current: current) {
            checked = (release, true)
        } else {
            checked = (try recheckSignature(), true)
        }
        try atStage(.profilePinsRecheck, onFailure: onFailure) { try profile.validate(checked.release) }
        if checked.fresh, let releaseReuse, let current, signatureCheckCovers(original: original, current: current),
           try inspectTree(.installedTreeRecheck) == tree, try bundleIdentity() == current.bundle {
            releaseReuse.store(checked.release, bundle: current.bundle, tree: tree)
        }
        return value
    }
    // Ordinary-owner fixtures inspect real private state. They do not establish package authorization or signatures.
    static func inspectState(shared: ProtectedSetupDirectory, owner: uid_t, bundlePath: String,
                             machinePath: String, release: SignedReleaseEvidence) throws -> Plan {
        let intent = try MachineBootstrap.read(.bootstrapIntent, directory: shared, owner: owner)
        let completion = try MachineBootstrap.read(.bootstrapCompletion, directory: shared, owner: owner)
        let startup = try MachineBootstrap.read(.startup, directory: shared, owner: owner)
        guard let intent else {
            guard completion == nil, startup == nil else { throw PackageBootstrapError.invalidState }
            try requireFreshState(shared); return .bootstrap
        }
        let seed = try MachineBootstrap.Seed.decode(intent)
        guard seed.inventory.bundlePath == bundlePath, seed.configuration.machineDirectory == machinePath,
              completion == nil || completion == intent, completion != nil || startup == nil else { throw PackageBootstrapError.invalidState }
        try seed.configuration.validate(inventory: seed.inventory, release: release)
        guard let startup else { return .bootstrap }
        let configuration = try AdministrativeSetupConfiguration.decode(startup)
        guard configuration.machineDirectory == machinePath, configuration.macID == seed.configuration.macID,
              configuration.installationID == seed.configuration.installationID,
              configuration.releaseDigest == seed.configuration.releaseDigest else { throw PackageBootstrapError.invalidState }
        try configuration.validate(release: release)
        let anchor = shared.path
        let relative = String(machinePath.dropFirst(anchor.count + 1))
        guard machinePath.hasPrefix(anchor + "/"), relative == "Machine" else { throw PackageBootstrapError.invalidState }
        let directory = try ProtectedSetupDirectory(anchor: anchor, relativePath: relative, owner: owner, createIfMissing: false)
        defer { directory.close() }
        try requireExistingDatabase(directory, owner: owner)
        return .retained
    }
    private static func requireExistingDatabase(_ directory: ProtectedSetupDirectory, owner: uid_t) throws {
        try directory.withPrivateDirectory { parent in
            let fd = openat(parent, "installation.sqlite", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC)
            guard fd >= 0 else { throw JournalLeaseError.system(errno) }
            defer { _ = Darwin.close(fd) }
            var held = stat(), named = stat()
            guard fstat(fd, &held) == 0, fstatat(parent, "installation.sqlite", &named, AT_SYMLINK_NOFOLLOW) == 0 else {
                throw JournalLeaseError.system(errno)
            }
            guard held.st_size > 0, held.st_dev == named.st_dev, held.st_ino == named.st_ino else {
                throw PackageBootstrapError.invalidState
            }
            try ProtectedStorageMetadata.validate(fd, held, directory: false, privateObject: true, owner: owner, ancestorOwner: owner)
        }
    }

    /// Creates a non-authoritative Applications shortcut without replacing any existing entry.
    public static func ensureApplicationEntry(_ profile: PackageBootstrapProfile,
        onTreeFailure: ((FailureStage, InstalledTreeFailure) -> Void)? = nil,
        onTreeRetry: ((FailureStage, InstalledTreeFailure, Int) -> Void)? = nil,
        onFailure: (FailureStage) -> Void = { _ in }) throws {
        try atStage(.callerIdentity, onFailure: onFailure) { try verifyCaller(profile) }
        try atStage(.uninstallRecovery, onFailure: onFailure) { try UninstallPackageRecovery.withInstallAdmission {} }
        try withInstalled(profile, onTreeFailure: onTreeFailure, onTreeRetry: onTreeRetry, onFailure: onFailure) { shared, release, placement in
            try atStage(.installedState, onFailure: onFailure) {
                guard try inspectState(shared: shared, owner: 0, bundlePath: MachineBootstrap.bundlePath,
                    machinePath: MachineBootstrap.machineDirectory, release: release) == .retained else {
                    throw PackageBootstrapError.invalidState
                }
            }
            try atStage(.applicationEntry, onFailure: onFailure) {
                let activity = try ReleaseActivityBarrier.open(machineDirectory: MachineBootstrap.machineDirectory).acquireShared()
                defer { activity.close() }
                try publishEntry(parent: "/Applications", owner: 0, staging: placement)
                try activity.validate()
            }
        }
    }
    // Ordinary-owner fixtures use their protected destination as the staging directory.
    static func publishEntry(parent: String, owner: uid_t) throws {
        guard owner > 0, getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
        let destination = URL(fileURLWithPath: parent)
        let staging = try ReleaseDestinationLease(anchor: destination.deletingLastPathComponent().path,
            relativeDirectory: destination.lastPathComponent, owner: owner)
        defer { staging.close() }
        try publishEntry(parent: parent, owner: owner, staging: staging)
    }
    static func publishEntry(parent: String, owner: uid_t, staging: ReleaseDestinationLease) throws {
        _ = try applicationEntry(parent: parent, owner: owner, createIfMissing: true, staging: staging)
    }
    static func inspectEntry(parent: String, owner: uid_t) throws {
        _ = try inspectEntryIdentity(parent: parent, owner: owner)
    }
    private static func inspectEntryIdentity(parent: String, owner: uid_t,
                                             requireOwnedEntry: Bool = false) throws -> PreparationFileIdentity? {
        try applicationEntry(parent: parent, owner: owner, createIfMissing: false, requireOwnedEntry: requireOwnedEntry)
    }
    // The UI entry conveys no authority. Its destination can permit administrator-group writes.
    static func withApplicationDirectory<T>(parent: String, owner: uid_t,
                                             _ body: (Int32) throws -> T) throws -> T {
        guard getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
        let fd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = Darwin.close(fd) }
        try validateApplicationDirectory(fd, parent: parent, owner: owner)
        let value = try body(fd)
        try validateApplicationDirectory(fd, parent: parent, owner: owner)
        return value
    }

    static func validateApplicationDirectory(_ fd: Int32, parent: String, owner: uid_t) throws {
        var held = stat(), named = stat(), mount = statfs()
        guard fstat(fd, &held) == 0, lstat(parent, &named) == 0, fstatfs(fd, &mount) == 0 else {
            throw JournalLeaseError.system(errno)
        }
        guard held.st_uid == owner, held.st_mode & S_IFMT == S_IFDIR, held.st_mode & 0o7002 == 0,
              held.st_dev == named.st_dev, held.st_ino == named.st_ino else { throw JournalLeaseError.unsafeMetadata }
        try ProtectedStorageMetadata.validateMount(mount)
    }

    static func checkedApplicationLink(_ fd: Int32, name: String, owner: uid_t,
                                       requireOwnedEntry: Bool) throws -> PreparationFileIdentity? {
        var info = stat()
        guard fstatat(fd, name, &info, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw JournalLeaseError.system(errno)
        }
        guard info.st_mode & S_IFMT == S_IFLNK else { throw PackageBootstrapError.shortcutConflict }
        var bytes = [UInt8](repeating: 0, count: Int(PATH_MAX))
        let count = readlinkat(fd, name, &bytes, bytes.count)
        guard count >= 0 else { throw JournalLeaseError.system(errno) }
        guard Data(bytes.prefix(Int(count))) == Data(MachineBootstrap.bundlePath.utf8) else { throw PackageBootstrapError.shortcutConflict }
        guard !requireOwnedEntry || (info.st_uid == owner && info.st_nlink == 1) else {
            throw PackageBootstrapError.shortcutConflict
        }
        var named = stat()
        guard fstatat(fd, name, &named, AT_SYMLINK_NOFOLLOW) == 0,
              named.st_dev == info.st_dev, named.st_ino == info.st_ino else { throw JournalLeaseError.identityChanged }
        return .init(device: UInt32(bitPattern: info.st_dev), inode: info.st_ino)
    }

    private static func applicationEntry(parent: String, owner: uid_t, createIfMissing: Bool,
                                         staging: ReleaseDestinationLease? = nil, requireOwnedEntry: Bool = false) throws -> PreparationFileIdentity? {
        try withApplicationDirectory(parent: parent, owner: owner) { fd in
            try applicationEntry(fd, owner: owner, createIfMissing: createIfMissing, staging: staging,
                requireOwnedEntry: requireOwnedEntry, validate: { try validateApplicationDirectory(fd, parent: parent, owner: owner) })
        }
    }

    private static func applicationEntry(_ fd: Int32, owner: uid_t, createIfMissing: Bool,
                                         staging: ReleaseDestinationLease?, requireOwnedEntry: Bool,
                                         validate: () throws -> Void) throws -> PreparationFileIdentity? {
        func matches() throws -> PreparationFileIdentity? {
            let identity = try checkedApplicationLink(fd, name: "Remozio.app", owner: owner, requireOwnedEntry: requireOwnedEntry)
            if createIfMissing, identity == nil { throw JournalLeaseError.system(ENOENT) }
            return identity
        }
        if createIfMissing {
            var existing = stat()
            if fstatat(fd, "Remozio.app", &existing, AT_SYMLINK_NOFOLLOW) == 0 {
                _ = try matches(); try validate(); return try matches()
            }
            guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
            guard let staging else { throw PackageBootstrapError.invalidState }
            try staging.withDirectory { source in
                let temporary = ".remozio-app-entry-" + UUID().uuidString
                guard symlinkat(MachineBootstrap.bundlePath, source, temporary) == 0 else { throw JournalLeaseError.system(errno) }
                var created = stat()
                guard fstatat(source, temporary, &created, AT_SYMLINK_NOFOLLOW) == 0 else { throw JournalLeaseError.system(errno) }
                guard created.st_mode & S_IFMT == S_IFLNK, created.st_uid == owner, created.st_nlink == 1 else {
                    throw JournalLeaseError.unsafeMetadata
                }
                defer {
                    var current = stat()
                    if fstatat(source, temporary, &current, AT_SYMLINK_NOFOLLOW) == 0,
                       current.st_dev == created.st_dev, current.st_ino == created.st_ino {
                        _ = unlinkat(source, temporary, 0)
                    }
                }
                let link = openat(source, temporary, O_RDONLY | O_SYMLINK | O_CLOEXEC)
                guard link >= 0 else { throw JournalLeaseError.system(errno) }
                defer { _ = Darwin.close(link) }
                var held = stat(), named = stat()
                guard fstat(link, &held) == 0 else { throw JournalLeaseError.system(errno) }
                guard held.st_dev == created.st_dev, held.st_ino == created.st_ino else { throw JournalLeaseError.identityChanged }
                guard fchmod(link, 0o755) == 0 else { throw JournalLeaseError.system(errno) }
                try validate()
                if renameatx_np(source, temporary, fd, "Remozio.app", UInt32(RENAME_EXCL)) != 0 {
                    guard errno == EEXIST else { throw JournalLeaseError.system(errno) }
                } else {
                    guard fstatat(fd, "Remozio.app", &named, AT_SYMLINK_NOFOLLOW) == 0 else { throw JournalLeaseError.system(errno) }
                    guard named.st_dev == held.st_dev, named.st_ino == held.st_ino,
                          named.st_mode & 0o777 == 0o755 else { throw JournalLeaseError.identityChanged }
                    guard fsync(source) == 0 else { throw JournalLeaseError.system(errno) }
                }
            }
        }
        let identity = try matches()
        if createIfMissing {
            guard fsync(fd) == 0 else { throw JournalLeaseError.system(errno) }
        }
        try validate()
        guard try matches() == identity else { throw JournalLeaseError.identityChanged }
        return identity
    }
}
