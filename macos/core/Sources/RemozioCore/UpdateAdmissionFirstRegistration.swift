import Darwin
import Foundation

/// Prepares the first version 1 boundary. Setup does not invoke this operation at startup or enrollment yet.
enum UpdateAdmissionFirstRegistration {
    enum Stage {
        case file(UpdateAdmissionFileProvisioning.Stage)
        case intentRetained
        case rowWritten
    }

    static func prepare(machineDirectory: String, store: PreparationIntentStore, installedRelease: SignedReleaseEvidence,
        policy: AuthorityCodePolicy, verifyCurrent: () throws -> Void) throws -> UpdateAdmissionRegistrationRecord {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard machineDirectory.hasPrefix("/") else { throw JournalLeaseError.invalidPath }
        try store.validateStorageLease(nativeDirectory: machineDirectory)
        let directory = try ReleaseDestinationLease.acquire(path: machineDirectory)
        defer { directory.close() }
        let custody = try ProtectedSetupDirectory(anchor: "/", relativePath: String(machineDirectory.dropFirst()),
            owner: 0, createIfMissing: false)
        defer { custody.close() }
        let activity = try ReleaseActivityBarrier.open(machineDirectory: machineDirectory)
        let token = try activity.acquireFirstUpdateAdmissionProvisioning()
        defer { token.close() }
        return try prepareInLease(directory: directory, custody: custody, owner: 0, activity: token, store: store,
            installedRelease: installedRelease, policy: policy, verifyCurrent: verifyCurrent)
    }

    static func prepareInLease(directory: ReleaseDestinationLease, custody: ProtectedSetupDirectory, owner: uid_t,
        activity: ReleaseActivityToken, store: PreparationIntentStore, installedRelease: SignedReleaseEvidence,
        policy: AuthorityCodePolicy, verifyCurrent: () throws -> Void,
        didStage: (Stage) throws -> Void = { _ in }) throws -> UpdateAdmissionRegistrationRecord {
        guard getuid() == owner, geteuid() == owner else { throw UpdateAdmissionProvisioningError.invalidScope }
        try store.validateUpdateAdmissionDirectory(directory)
        try activity.validateExclusive(in: directory)
        return try activity.withExclusiveLoan(in: directory) { try directory.withDirectory { parent in
            func verify() throws {
                try verifyCurrent()
                try activity.validateExclusive(in: directory)
                try directory.validate()
                try custody.withDirectory { held in
                    guard try UninstallRecoveryFiles.held(parent) == UninstallRecoveryFiles.held(held) else {
                        throw JournalLeaseError.identityChanged
                    }
                }
                try UninstallDrainJournal.requireAbsent(parent: parent)
            }
            try verify()
            let compatibility = try RuntimeReleaseCompatibilitySnapshot.capture(machine: store)
            let runtime = compatibility.inputs
            guard (6...14).contains(runtime.schemaVersion) || runtime.schemaVersion == 16,
                  let inventoryBytes = runtime.inventory else { throw PreparationStoreError.invalidTransition }
            let inventory = try InstallationInventory.decode(inventoryBytes, expectedMacID: runtime.macID)
            guard (1...64).contains(inventory.accounts.count) else { throw RuntimePreparationError.incomplete }
            try inventory.compareRelease(installedRelease)
            try compatibility.validate(installedRelease, policy: policy, machine: store)
            try UpdateSchedulingCandidateRecord.validateReaders(installedRelease, policy: policy)
            try ReleaseCompatibilityPreflight.validate(installedRelease, policy: policy,
                requirements: .init(formats: UpdateAdmissionRegistrationRecord.requirements, requests: []))

            let file = AdministrativeSetupPublication.File.firstUpdateAdmissionIntent
            var intentObject = try UninstallRecoveryFiles.named(parent, file.name)
            var intentBytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: custody.path, relativePath: file.name, owner: owner)
            guard (intentObject == nil) == (intentBytes == nil),
                  try UninstallRecoveryFiles.named(parent, file.name) == intentObject else { throw JournalLeaseError.identityChanged }
            let retained = try intentBytes.map(UpdateAdmissionFirstRegistrationIntent.decode)
            let pending = try retained?.checkedRegistration()
            if let retained, let pending {
                guard retained.inventoryRevision == inventory.revision, retained.releaseDigest == inventory.releaseDigest,
                      retained.sourceSchema == runtime.schemaVersion || runtime.schemaVersion == 16 else {
                    throw PreparationStoreError.staleRevision
                }
                try verifyScope(pending, inventory: inventory)
            }
            func verifyIntent() throws {
                guard try UninstallRecoveryFiles.named(parent, file.name) == intentObject else { throw JournalLeaseError.identityChanged }
                if let intentBytes {
                    try AdministrativeSetupPublication.validateRetained(intentBytes, file: file, directory: custody, owner: owner)
                }
                guard try UninstallRecoveryFiles.named(parent, file.name) == intentObject else { throw JournalLeaseError.identityChanged }
            }
            func verifyFiles(_ value: UpdateAdmissionRegistrationRecord) throws {
                try verifyIntent()
                try UpdateAdmissionFileProvisioning.validateFirstFiles(value, parent: parent, owner: owner, publish: false, verify: verify)
                try verifyIntent()
            }

            let value: UpdateAdmissionRegistrationRecord
            if runtime.schemaVersion == 16 {
                guard let registered = try store.updateAdmissionRegistration(), pending == nil || pending == registered else {
                    throw PreparationStoreError.invalidTransition
                }
                try verifyScope(registered, inventory: inventory)
                try store.verifyCommittedFirstUpdateAdmissionRegistration(registered, directory: directory,
                    inventory: inventory, verifyFiles: verifyFiles)
                value = registered
            } else {
                value = try store.commitFirstUpdateAdmissionRegistration(directory: directory, runtime: runtime, inventory: inventory,
                    prepareFiles: { verifySource in
                        func verifyBeforeWrite() throws { try verifySource(); try verify() }
                        func retain(_ intent: UpdateAdmissionFirstRegistrationIntent) throws {
                            try verifyIntent()
                            let encoded = try intent.encoded
                            _ = try AdministrativeSetupPublication.publish(encoded, file: file, directory: custody, owner: owner,
                                verify: verifyBeforeWrite)
                            if intentObject == nil {
                                guard let owned = try UninstallRecoveryFiles.named(parent, file.name) else { throw JournalLeaseError.identityChanged }
                                intentObject = owned
                                intentBytes = encoded
                            }
                            try verifyIntent()
                        }
                        let prepared: UpdateAdmissionRegistrationRecord
                        if let retained, let pending {
                            try retain(retained)
                            prepared = pending
                        } else {
                            try UpdateAdmissionFileProvisioning.validateFirstNames(parent: parent, allowed: [])
                            prepared = try UpdateAdmissionFileProvisioning.stageFirst(parent: parent, owner: owner, inventory: inventory,
                                verify: verifyBeforeWrite, retain: { value in
                                    try retain(.init(schema: runtime.schemaVersion, inventory: inventory, registration: value))
                                    try didStage(.intentRetained)
                                }, didStage: { try didStage(.file($0)) })
                        }
                        try UpdateAdmissionFileProvisioning.validateFirstFiles(prepared, parent: parent, owner: owner,
                            publish: true, verify: { try verifyBeforeWrite(); try verifyIntent() }, didStage: { try didStage(.file($0)) })
                        return prepared
                    }, verifyFiles: verifyFiles, beforeCommit: { try didStage(.rowWritten) })
            }
            // Reconcile and retire only this attempt's exact intent after the committed row and files agree.
            try verify(); try verifyIntent()
            if let intentObject {
                try UninstallRecoveryFiles.remove(parent, file.name, expected: intentObject) {
                    try verify(); try verifyIntent()
                }
            }
            return value
        } }
    }

    private static func verifyScope(_ value: UpdateAdmissionRegistrationRecord, inventory: InstallationInventory) throws {
        guard value.macID == inventory.macID, value.installationID == inventory.installationID,
              value.designatedOwner == nil, value.accounts.map(\.accountID) == inventory.accounts.map(\.accountID) else {
            throw PreparationStoreError.staleRevision
        }
    }
}
