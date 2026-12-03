import Darwin
import Foundation
import RemozioProtocol
import Security

public enum MachineBootstrapError: Error, Equatable {
    case inconsistentState, existingStorage, wrongExecutable, randomFailure
}

// Format fixed error fields without reading the error's description or user info.
enum BootstrapFailureDetails {
    static func message(for error: any Error) -> String {
        let type = String(describing: Swift.type(of: error))
        let safeType = !type.isEmpty && type.utf8.count <= 80 && type.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 95
        }
        let label = " error_type=\(safeType ? type : "unknown")"
        if let lease = error as? JournalLeaseError {
            if case .system(let code) = lease { return label + " errno=\(code) error_case=system" }
            return label + " error_case=\(journalCase(lease))"
        }
        if case .security(let code)? = error as? DynamicCodeValidation.Failure { return label + " os_status=\(code)" }
        if case .storage(let code)? = error as? PreparationStoreError { return label + " sqlite_code=\(code)" }
        return label
    }

    static func treeMessage(_ failure: InstalledTreeFailure) -> String {
        " reason=\(failure.point.rawValue).\(failure.field.rawValue) object=\(failure.object.rawValue)"
    }

    private static func journalCase(_ error: JournalLeaseError) -> String {
        switch error {
        case .rootRequired: "root_required"
        case .serviceIdentityRequired: "service_identity_required"
        case .invalidPath: "invalid_path"
        case .busy: "busy"
        case .unsafeMetadata: "unsafe_metadata"
        case .identityChanged: "identity_changed"
        case .invalidated: "invalidated"
        case .closed: "closed"
        case .system: "system"
        }
    }
}

/// One explicit installer operation. It creates no account, key, grant or service registration.
public enum MachineBootstrap {
    public static let bundlePath = "/Library/Application Support/Remozio/Applications/Remozio.app"
    public static let machineDirectory = "/Library/Application Support/Remozio/Machine"

    public enum FailureStage: String {
        case callerIdentity = "caller_identity"
        case destinationLease = "destination_lease"
        case installedTree = "installed_tree"
        case signedRelease = "signed_release"
        case runningExecutable = "running_executable"
        case destinationRecheck = "destination_recheck"
        case sharedDirectory = "shared_directory"
        case retainedState = "retained_state"
        case retainIntent = "retain_intent"
        case prepareStoreFiles = "prepare_store_files"
        case openStore = "open_store"
        case retainInventory = "retain_inventory"
        case publishCompletion = "publish_completion"
        case publishConfiguration = "publish_configuration"
    }

    public static func failureMessage(stage: FailureStage, treeFailure: InstalledTreeFailure? = nil, error: any Error) -> String {
        let message = "machine_bootstrap_failed stage=\(stage.rawValue)" + BootstrapFailureDetails.message(for: error)
        guard stage == .installedTree, let treeFailure else { return message }
        return message + BootstrapFailureDetails.treeMessage(treeFailure)
    }

    public static func installedTreeRetryMessage(failure: InstalledTreeFailure, attempt: Int) -> String {
        "machine_bootstrap_inspect_retry stage=\(FailureStage.installedTree.rawValue)"
            + BootstrapFailureDetails.treeMessage(failure) + " attempt=\(attempt)"
    }

    /// The package supplies its configured publisher identity. Never infer that identity from a candidate manifest.
    public static func run(teamID: String, onTreeFailure: ((InstalledTreeFailure) -> Void)? = nil,
                           onTreeRetry: ((InstalledTreeFailure, Int) -> Void)? = nil,
                           willStage: (FailureStage) -> Void = { _ in }) throws -> AdministrativeSetupPublicationResult {
        willStage(.callerIdentity)
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let bundle = URL(fileURLWithPath: bundlePath)
        willStage(.destinationLease)
        let placement = try ReleaseDestinationLease.acquire(path: bundle.deletingLastPathComponent().path)
        defer { placement.close() }
        func inspect(willCheck: (FailureStage) -> Void = { _ in }) throws -> SignedReleaseEvidence {
            willCheck(.installedTree)
            var detail: InstalledTreeFailure?
            do {
                _ = try placement.inspectInstalledApplicationWithRootCTimeRetry(name: bundle.lastPathComponent,
                    onFailure: { detail = $0 }, onRetry: { onTreeRetry?($0, $1) })
            } catch {
                willStage(.installedTree)
                if let detail { onTreeFailure?(detail) }
                throw error
            }
            willCheck(.signedRelease)
            let release = try SignedReleaseInspection.inspect(bundle, teamID: teamID, appIdentifier: "dev.sebastiano.remozio.macos")
            guard let host = release.manifest.components.first(where: { $0.role == .setupController }),
                  host.identifier == "dev.sebastiano.remozio.macos.setup-controller", host.relativePath == AdministrativeSetupConfiguration.executablePath,
                  let hash = release.codeDirectoryHashes[.setupController] else { throw MachineBootstrapError.wrongExecutable }
            willCheck(.runningExecutable)
            let requirement = try XPCPeerPolicy(teamID: teamID, componentIdentifier: host.identifier,
                approvedCodeDirectoryHashes: [hash], expectedUserID: 0).requirement
                + " and info[\"RemozioSecurityGeneration\"] = \"\(host.generation)\""
            try DynamicCodeValidation.validateSelf(requirement: requirement)
            guard try DynamicCodeValidation.selfPath() == bundlePath + "/" + host.relativePath else {
                throw MachineBootstrapError.wrongExecutable
            }
            willCheck(.destinationRecheck)
            try placement.validate()
            return release
        }
        _ = try inspect(willCheck: willStage)
        willStage(.sharedDirectory)
        let parent = URL(fileURLWithPath: AdministrativeSetupConfiguration.startupPath).deletingLastPathComponent().path
        let directory = try ProtectedSetupDirectory.createOrOpen(path: parent, visibility: .sharedMetadata)
        defer { directory.close() }
        return try run(directory: directory, owner: 0, fresh: {
            let release = try inspect(), mac = try randomID(), installation = try randomID()
            let inventory = try InstallationInventory.machineBootstrap(macID: mac, installationID: installation,
                revision: randomID(), bundlePath: bundlePath, releaseDigest: InstallationInventory.digest(release))
            let configuration = try AdministrativeSetupConfiguration(machineDirectory: machineDirectory, macID: mac,
                installationID: installation, releaseDigest: inventory.releaseDigest, codePolicy: policy(release, teamID: teamID))
            return try Seed(configuration: configuration, inventory: inventory)
        }, requireFreshStorage: {
            try directory.withDirectory { fd in
                var value = stat()
                if fstatat(fd, "Machine", &value, AT_SYMLINK_NOFOLLOW) == 0 { throw MachineBootstrapError.existingStorage }
                guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
            }
        }, prepareStore: {
            _ = try SetupDatabaseFileProvisioning.prepare(directoryPath: machineDirectory, kind: .installation)
        }, openStore: { initialize, mac in
            try PreparationIntentStore.open(directoryPath: machineDirectory, macID: mac, initialize: initialize)
        }, verify: { seed in
            let release = try inspect()
            guard seed.inventory.bundlePath == bundlePath, seed.configuration.machineDirectory == machineDirectory,
                  seed.configuration.codePolicy == (try policy(release, teamID: teamID)) else { throw MachineBootstrapError.inconsistentState }
            try seed.configuration.validate(inventory: seed.inventory, release: release)
        }, willStage: willStage)
    }

    private static func policy(_ release: SignedReleaseEvidence, teamID: String) throws -> AuthorityCodePolicy {
        try AuthorityCodePolicy(entries: release.manifest.components.map { component in
            guard let hash = release.codeDirectoryHashes[component.role] else { throw MachineBootstrapError.inconsistentState }
            return try AuthorityCodeEntry(role: component.role, teamID: teamID, identifier: component.identifier,
                installedGeneration: component.generation, minimumGeneration: component.generation, codeDirectoryHash: hash, active: true)
        })
    }
    private static func randomID() throws -> Data {
        var bytes = Data(count: 16)
        guard bytes.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }) == errSecSuccess else {
            throw MachineBootstrapError.randomFailure
        }
        return bytes
    }

    struct Seed {
        let configuration: AdministrativeSetupConfiguration
        let inventory: InstallationInventory
        let bytes: Data
        init(configuration: AdministrativeSetupConfiguration, inventory: InstallationInventory) throws {
            guard inventory.formatVersion == 2, inventory.accounts.isEmpty,
                  inventory.macID == configuration.macID, inventory.installationID == configuration.installationID,
                  inventory.releaseDigest == configuration.releaseDigest else { throw MachineBootstrapError.inconsistentState }
            self.configuration = configuration; self.inventory = inventory
            bytes = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(configuration.canonicalBytes),
                2: .bytes(inventory.canonicalBytes)]), limits: Self.limits)
        }
        static func decode(_ bytes: Data) throws -> Self {
            guard case .map(let values) = try DeterministicCBOR.decode(bytes, limits: limits), Set(values.keys) == [0, 1, 2],
                  values[0] == .unsigned(1), case .bytes(let config) = values[1], case .bytes(let record) = values[2] else {
                throw MachineBootstrapError.inconsistentState
            }
            let configuration = try AdministrativeSetupConfiguration.decode(config)
            let value = try Self(configuration: configuration,
                inventory: InstallationInventory.decode(record, expectedMacID: configuration.macID))
            guard value.bytes == bytes else { throw MachineBootstrapError.inconsistentState }; return value
        }
        private static var limits: CBORLimits { get throws { try .init(maxBytes: 65536, maxDepth: 2, maxItems: 8) } }
    }
    enum Stage: CaseIterable { case intentRetained, filesPrepared, storeOpened, inventoryRetained, completionPublished, configurationPublished }

    // Same-owner controls retain actual private files and SQLite stores. Product callers cannot inject these factories.
    static func run(directory: ProtectedSetupDirectory, owner: uid_t, fresh: () throws -> Seed,
                    requireFreshStorage: () throws -> Void, prepareStore: () throws -> Void,
                    openStore: (Bool, Data) throws -> PreparationIntentStore, verify: (Seed) throws -> Void,
                    willStage: (FailureStage) -> Void = { _ in },
                    didStage: (Stage) throws -> Void = { _ in }) throws -> AdministrativeSetupPublicationResult {
        willStage(.callerIdentity)
        guard getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
        willStage(.retainedState)
        let completion = try read(.bootstrapCompletion, directory: directory, owner: owner)
        let startup = try read(.startup, directory: directory, owner: owner)
        let seed: Seed
        if let bytes = try read(.bootstrapIntent, directory: directory, owner: owner) { seed = try Seed.decode(bytes) }
        else {
            guard completion == nil, startup == nil else { throw MachineBootstrapError.inconsistentState }
            try requireFreshStorage()
            seed = try fresh(); try verify(seed)
        }
        guard completion == nil || completion == seed.bytes,
              startup == nil || startup == seed.configuration.canonicalBytes,
              completion != nil || startup == nil else { throw MachineBootstrapError.inconsistentState }
        willStage(.retainIntent)
        _ = try AdministrativeSetupPublication.publish(seed.bytes, file: .bootstrapIntent, directory: directory,
            owner: owner, verify: { try verify(seed) })
        var completed = completion != nil
        func verifyIntent() throws {
            try directory.validate()
            guard try read(.bootstrapIntent, directory: directory, owner: owner) == seed.bytes else {
                throw MachineBootstrapError.inconsistentState
            }
            let marker = try read(.bootstrapCompletion, directory: directory, owner: owner)
            guard marker == nil || marker == seed.bytes, !completed || marker != nil else {
                throw MachineBootstrapError.inconsistentState
            }
            if marker != nil { completed = true }
            try verify(seed)
        }
        try verifyIntent(); try didStage(.intentRetained); try verifyIntent()
        if !completed {
            willStage(.prepareStoreFiles)
            try prepareStore(); try didStage(.filesPrepared); try verifyIntent()
        }
        willStage(.openStore)
        let machine: PreparationIntentStore
        do { machine = try openStore(false, seed.configuration.macID) }
        catch PreparationStoreError.incompatibleStore {
            try verifyIntent()
            guard !completed else { throw MachineBootstrapError.inconsistentState }
            machine = try openStore(true, seed.configuration.macID)
        }
        defer { try? machine.close() }
        try didStage(.storeOpened); try verifyIntent()
        willStage(.retainInventory)
        if !completed {
            guard try machine.records().isEmpty else { throw MachineBootstrapError.inconsistentState }
            try machine.upgradeInventoryStorage()
        }
        let inventory: InstallationInventory
        if let retained = try machine.inventory() { inventory = retained }
        else {
            guard !completed else { throw MachineBootstrapError.inconsistentState }
            inventory = try machine.writeInventory(seed.inventory, expectedRevision: nil)
        }
        guard inventory.formatVersion >= seed.inventory.formatVersion,
              inventory.macID == seed.inventory.macID, inventory.installationID == seed.inventory.installationID,
              inventory.bundlePath == seed.inventory.bundlePath, inventory.releaseDigest == seed.inventory.releaseDigest,
              inventory.services.contains(where: { $0 == seed.inventory.services[0] }),
              completed || (inventory.formatVersion == 2 && inventory.accounts.isEmpty && inventory.services == seed.inventory.services) else {
            throw MachineBootstrapError.inconsistentState
        }
        func verifyCurrent() throws {
            try verifyIntent()
            guard try machine.inventory() == inventory else { throw MachineBootstrapError.inconsistentState }
        }
        try verifyCurrent(); try didStage(.inventoryRetained)
        willStage(.publishCompletion)
        _ = try AdministrativeSetupPublication.publish(seed.bytes, file: .bootstrapCompletion, directory: directory,
            owner: owner, verify: verifyCurrent)
        completed = true
        try didStage(.completionPublished)
        willStage(.publishConfiguration)
        let result = try AdministrativeSetupPublication.publish(seed.configuration, directory: directory,
            owner: owner, verify: verifyCurrent)
        try didStage(.configurationPublished)
        return result
    }

    static func read(_ file: AdministrativeSetupPublication.File, directory: ProtectedSetupDirectory, owner: uid_t) throws -> Data? {
        try directory.validate()
        do {
            let result = try ProtectedServiceConfiguration.read(anchor: directory.path, relativePath: file.name, owner: owner)
            try directory.validate(); return result
        } catch JournalLeaseError.system(ENOENT) { try directory.validate(); return nil }
    }
}
