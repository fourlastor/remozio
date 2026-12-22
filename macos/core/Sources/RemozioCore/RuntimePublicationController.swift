import Darwin
import Foundation
import RemozioProtocol

/// Initial setup only. The endpoint establishes administrator authorization and current signed host scope.
/// Publication does not register jobs, activate pairing, or grant command admission.
enum RuntimePublicationController {
    enum Stage { case materialRestored, referenceRetained, filesPublished, completed }

    /// The Setup owner holds its lock and release activity for this operation. This type is not thread-safe.
    /// Protected placement excludes ordinary writers. Privileged MAP_SHARED writes can defer timestamp updates.
    final class HostCheck {
        enum Kind {
            case current, boundary
            case enrollmentCommit(previous: InstallationInventory, committed: InstallationInventory)

            var isCurrent: Bool {
                if case .current = self { return true }
                return false
            }
        }
        private var pinned: (inventory: InstallationInventory, tree: ProtectedReleaseTreeInspection.Snapshot)?
        private var requiresFullCheck = false

        func verify(inventory: InstallationInventory, kind: Kind, snapshot: () throws -> ProtectedReleaseTreeInspection.Snapshot,
                    verifySigned: () throws -> Void, verifyExecutable: () throws -> Void) throws {
            let started = SetupRunTimings.current.map { _ in DispatchTime.now() }
            var completed = false
            defer { if !completed { requiresFullCheck = true } }
            if kind.isCurrent, requiresFullCheck { throw AdministrativeSetupServiceError.wrongRelease }
            if case let .enrollmentCommit(previous, committed) = kind {
                guard pinned?.inventory == previous, inventory == committed else { throw JournalLeaseError.identityChanged }
            } else if let pinned {
                guard inventory == pinned.inventory else { throw JournalLeaseError.identityChanged }
            } else if kind.isCurrent {
                throw AdministrativeSetupServiceError.wrongRelease
            }
            let before = try snapshot()
            if let pinned {
                if before == pinned.tree {
                    if kind.isCurrent {
                        try SetupRunTimings.measure(.lightHost, since: started, verifyExecutable)
                        completed = true
                        return
                    }
                } else {
                    guard before.matchesExceptForRootAttributes(pinned.tree) else { throw JournalLeaseError.identityChanged }
                }
            }
            try SetupRunTimings.measure(.fullHost, since: started) {
                try verifySigned()
                guard try snapshot() == before else { throw JournalLeaseError.identityChanged }
            }
            pinned = (inventory, before)
            requiresFullCheck = false
            completed = true
        }
    }

    static func prepare(machine: PreparationIntentStore, account: AccountPreparationIntent,
                        expected: RuntimePreparationState, fileCustodyAccepted: Bool,
                        serviceActivityEnabled: Bool = false,
                        selectAuditDelivery: @escaping (RuntimeMaterialReference?) throws -> UInt64? = { _ in nil },
                        timings: SetupRuntimePreparationTimings = .init(),
                        verifyBoundary: () throws -> Void = {},
                        verifyCurrent: () throws -> Void) throws -> RuntimePreparationState {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard fileCustodyAccepted else { throw RuntimePreparationError.custodyNotAccepted }
        try verifyCurrent()
        return try withoutActuallyEscaping(verifyCurrent) { verify in
            try machine.withSharedImportJournal { journal in
                try SharedSetupImportRuntimePreparation.prepare(machine: machine, account: account, expected: expected,
                    journal: journal, verifyCurrent: verify, verifyBoundary: verifyBoundary) { imported, joinedVerify in
                    try withoutActuallyEscaping(joinedVerify) { current in
                        let relayPlan = try imported.flatMap { try machine.sharedImportRelayPlan(expected: $0) }
                        var runtimeFilesPublished = false
                        func verifyRelay() throws {
                            try current()
                            if let imported {
                                guard try machine.sharedImportRelayPlan(expected: imported) == relayPlan else { throw SharedSetupImportError.conflict }
                            }
                        }
                        return try prepare(machine: machine, account: account, expected: expected, importIntent: imported,
                            relayPlan: relayPlan, verifyCurrent: verifyRelay, verifyBoundary: verifyBoundary,
                            verifyServices: { services in
                                try timings.measure(.serviceAccounts) {
                                    let directory = try NativeServiceAccountDirectory(accountID: account.accountID, ownerUID: account.ownerUID)
                                    for claim in services.claims {
                                        try directory.validateGroup(claim)
                                        try directory.validateUser(claim, ownerUID: account.ownerUID)
                                    }
                                }
                            }, verifyAuthority: { services in
                                let authority = try AccountPreparationController.authorityDirectory(accountID: account.accountID)
                                try verifyRelay()
                                _ = try AuthorityKeyProvisioning.restoreOrCreate(directoryPath: authority + "/Key", macID: account.macID,
                                    accountID: account.accountID, expectedPublicKey: services.authorityPublicKey,
                                    verifyPublication: verifyBoundary)
                                try verifyRelay()
                            }, restoreMaterial: { services, reference, verify in
                                try timings.measure(.material) {
                                    try RuntimeMaterialPreparation.prepareFileIdentity(account: account, services: services, expected: reference,
                                        fileCustodyAccepted: fileCustodyAccepted, serviceActivityEnabled: serviceActivityEnabled,
                                        publicationChecks: runtimeFilesPublished ? .confirmedRuntimeReadback : .runtimePreparation,
                                        selectAuditDelivery: selectAuditDelivery, verifyBoundary: verifyBoundary, verifyCurrent: verify)
                                }
                            }, verifyActivity: { activity in
                                try RuntimeMaterialPreparation.validateServiceActivity(account: account, activity: activity, verifyCurrent: current)
                            }, publish: { bundle, material, verify in
                                try timings.measure(.publication) {
                                    try publishNative(bundle: bundle, material: material, verifyCurrent: verify, verifyBoundary: verifyBoundary)
                                    runtimeFilesPublished = true
                                }
                            }, validatePublishedImport: { bundle, material, verify in
                                try RuntimePublishedArtifactValidation.validate(bundle: bundle, material: material, verifyCurrent: verify,
                                    retainedColdDisable: expected.configurationPublished && imported?.phase != .retained ? {
                                        let activation = try machine.runtimeActivation(accountID: account.accountID)
                                        guard activation.jobsRegistered, let command = activation.plan?.host.command else { return nil }
                                        return (command, try PairingColdDisableIntent.read(accountID: account.accountID))
                                    } : nil)
                            })
                    }
                }
            }
        }
    }

    // Logical composition fixtures do not prove native Root ownership, account isolation, signing, or service registration.
    static func prepare(machine: PreparationIntentStore, account: AccountPreparationIntent,
                        expected: RuntimePreparationState, importIntent: SharedSetupImportIntent? = nil, relayPlan: SharedSetupImportRelayPlan? = nil,
                        verifyCurrent: @escaping () throws -> Void,
                        verifyBoundary: () throws -> Void = {},
                        verifyServices: @escaping (ServiceAccountPlan) throws -> Void,
                        verifyAuthority: (ServiceAccountPlan) throws -> Void,
                        restoreMaterial: (ServiceAccountPlan, RuntimeMaterialReference?, () throws -> Void) throws -> RuntimePreparationMaterial,
                        verifyActivity: @escaping (ServiceReleaseActivityReference) throws -> Void = { _ in throw RuntimePreparationError.incomplete },
                        publish: (RuntimeConfigurationBundle, RuntimePreparationMaterial, () throws -> Void) throws -> Void,
                        validatePublishedImport: (RuntimeConfigurationBundle, RuntimePreparationMaterial, () throws -> Void) throws -> Void = { _, _, _ in throw RuntimePreparationError.incomplete },
                        didStage: (Stage) throws -> Void = { _ in }) throws -> RuntimePreparationState {
        try verifyCurrent(); try machine.validateAccountPreparation(account)
        guard let inventory = try machine.inventory(), let initialization = try machine.initialization(accountID: account.accountID),
              initialization.complete else { throw RuntimePreparationError.incomplete }
        if let importIntent {
            guard importIntent.scope == (try SharedSetupImportIntent.Scope(account: account, inventory: inventory)) else {
                throw SharedSetupImportError.wrongScope
            }
        }
        if let importIntent, importIntent.recipe.cloudflare != nil {
            guard let relayPlan else { throw RuntimePreparationError.incomplete }
            try relayPlan.validate(expected: importIntent)
        } else { guard relayPlan == nil else { throw SharedSetupImportError.conflict } }
        let state = try machine.serviceAccountPlan(accountID: account.accountID)
        guard state.complete, let services = state.plan else { throw RuntimePreparationError.incomplete }
        try services.validate(account: account)
        guard try machine.runtimePreparation(accountID: account.accountID) == expected else { throw RuntimePreparationError.changedScope }
        var retainedReference = expected.reference
        func verify() throws {
            try verifyCurrent(); try machine.validateAccountPreparation(account); try services.validate(account: account)
            guard try machine.inventory() == inventory,
                  try machine.serviceAccountPlan(accountID: account.accountID) == state,
                  try machine.runtimePreparation(accountID: account.accountID).reference == retainedReference else {
                throw RuntimePreparationError.changedScope
            }
            try verifyServices(services)
            if let activity = retainedReference?.serviceActivity { try verifyActivity(activity) }
        }
        try verify(); try verifyAuthority(services); try verify()
        let material = try restoreMaterial(services, retainedReference, verify)
        try didStage(.materialRestored); try verify()
        let reference = try material.reference
        try reference.validate(account: account, services: services)
        if let retainedReference, retainedReference != reference { throw RuntimePreparationError.conflictingMaterial }
        if expected.configurationPublished {
            guard retainedReference != nil else { throw RuntimePreparationError.incomplete }
            if let importIntent {
                let bundle = try RuntimeConfigurationBundle.initial(account: account, initialization: initialization,
                    reference: reference, inventory: inventory, importIntent: importIntent, relayPlan: relayPlan)
                try validatePublishedImport(bundle, material, verify); try verify()
            }
            return expected
        }
        // Recheck the actual files after material recovery and immediately before retaining their identities.
        try verify()
        if let activity = reference.serviceActivity { try verifyActivity(activity) }
        try verifyBoundary()
        try machine.retainRuntimeMaterial(reference)
        try verifyCurrent()
        retainedReference = reference
        try didStage(.referenceRetained); try verify()
        let bundle = try RuntimeConfigurationBundle.initial(account: account, initialization: initialization,
            reference: reference, inventory: inventory, importIntent: importIntent, relayPlan: relayPlan)
        try publish(bundle, material, verify)
        try didStage(.filesPublished); try verify()
        if importIntent != nil { try validatePublishedImport(bundle, material, verify); try verify() }
        // Recheck the retained material after all outputs. An established reference never permits creation here.
        try verifyBoundary()
        let confirmed = try restoreMaterial(services, reference, verify)
        guard try confirmed.reference == reference else { throw RuntimePreparationError.conflictingMaterial }
        try verify(); try verifyBoundary()
        try machine.completeRuntimePublication(reference)
        try verifyCurrent()
        try didStage(.completed)
        let result = try machine.runtimePreparation(accountID: account.accountID)
        guard result.reference == reference, result.configurationPublished else { throw RuntimePreparationError.incomplete }
        return result
    }

    /// Publishes one fixed artifact from an active owner frame. The A11 caller supplies native custody.
    static func publishRetainedInitialNative(_ scope: MachineUpdateRetainedSetupInitialPublication.Scope,
        verifyCurrent: () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try scope.withActive {
            func verify() throws { try scope.requireActive(); try verifyCurrent(); try scope.requireActive() }
            try verify()
            guard let material = scope.material, let artifact = scope.artifact,
                  let transport = material.services.claims.first(where: { $0.role == .transport }) else {
                throw RuntimePreparationError.incomplete
            }
            let configuration = scope.selection.configuration, bundle = configuration.bundle, owner = material.services.ownerUID
            try configuration.binding.requireHistoricalRuntime(material.reference)
            let expected = try RuntimePublishedArtifactValidation.artifacts(bundle: bundle, material: material)
            guard expected.count == 8, expected.contains(where: {
                $0.path == artifact.path && $0.bytes == artifact.bytes && $0.access == artifact.access
            }) else { throw RuntimeActivationError.changedScope }
            let fixed: [(AdministrativeSetupPublication.File, String, ProtectedSetupDirectory.Visibility)] = [
                (.elevationPolicy, bundle.paths.privateDirectory, .privateState),
                (.commandConfiguration, bundle.paths.privateDirectory, .privateState),
                (.transportIdentity(ownerUID: transport.number, groupID: transport.number), bundle.paths.serviceDirectory, .sharedMetadata),
                (.transportConfiguration, bundle.paths.serviceDirectory, .sharedMetadata),
                (.gatewaySettingsHost, bundle.paths.serviceDirectory, .sharedMetadata),
                (.presenceClient(ownerUID: owner), RuntimePreparationPaths.sharedDirectory, .sharedMetadata),
                (.pairingClient(ownerUID: owner), RuntimePreparationPaths.sharedDirectory, .sharedMetadata),
                (.frontendClient(ownerUID: owner), RuntimePreparationPaths.sharedDirectory, .sharedMetadata)
            ]
            guard let (file, path, visibility) = fixed.first(where: { $0.1 + "/" + $0.0.name == artifact.path }) else {
                throw RuntimeActivationError.changedScope
            }
            let global = try ProtectedSetupDirectory.createOrOpen(path: RuntimePreparationPaths.sharedDirectory, visibility: .sharedMetadata)
            defer { global.close() }; try verify()
            let services = try ProtectedSetupDirectory.createOrOpen(path: RuntimePreparationPaths.sharedDirectory + "/Services", visibility: .sharedMetadata)
            defer { services.close() }; try verify()
            let destination = try ProtectedSetupDirectory.createOrOpen(path: path, visibility: visibility)
            defer { destination.close() }; try verify()
            _ = try AdministrativeSetupPublication.publish(artifact.bytes, file: file, directory: destination, owner: 0, verify: verify)
            try global.validate(); try services.validate(); try verify()
        }
    }

    private static func publishNative(bundle: RuntimeConfigurationBundle, material: RuntimePreparationMaterial,
                                      verifyCurrent: () throws -> Void, verifyBoundary: () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard let transport = material.services.claims.first(where: { $0.role == .transport }) else {
            throw RuntimePreparationError.incomplete
        }
        var directories: [ProtectedSetupDirectory] = []
        defer { for directory in directories.reversed() { directory.close() } }
        func open(_ path: String, _ visibility: ProtectedSetupDirectory.Visibility) throws -> ProtectedSetupDirectory {
            try verifyCurrent()
            let directory = try ProtectedSetupDirectory.createOrOpen(path: path, visibility: visibility,
                beforePublication: verifyBoundary)
            directories.append(directory); return directory
        }
        try verifyBoundary()
        let global = try open(RuntimePreparationPaths.sharedDirectory, .sharedMetadata)
        let privateState = try open(bundle.paths.privateDirectory, .privateState)
        _ = try open(RuntimePreparationPaths.sharedDirectory + "/Services", .sharedMetadata)
        let shared = try open(bundle.paths.serviceDirectory, .sharedMetadata)
        try verifyCurrent()
        func publish(_ bytes: Data, _ file: AdministrativeSetupPublication.File, _ directory: ProtectedSetupDirectory) throws {
            try AdministrativeSetupPublication.publishRuntimeFile(bytes, file: file, directory: directory, owner: 0,
                verifyCurrent: verifyCurrent, verifyBoundary: verifyBoundary)
        }
        try publish(bundle.elevationPolicy.canonicalBytes, .elevationPolicy, privateState)
        try publish(bundle.command.canonicalBytes, .commandConfiguration, privateState)
        try publish(material.transportIdentity, .transportIdentity(ownerUID: transport.number, groupID: transport.number), shared)
        try publish(bundle.transport.canonicalBytes, .transportConfiguration, shared)
        if let host = try bundle.gatewaySettingsHost { try publish(host.encoded, .gatewaySettingsHost, shared) }
        let owner = material.services.ownerUID
        try publish(bundle.presenceClient.canonicalBytes, .presenceClient(ownerUID: owner), global)
        try publish(bundle.pairingClient.canonicalBytes, .pairingClient(ownerUID: owner), global)
        try publish(bundle.frontendClient.canonicalBytes, .frontendClient(ownerUID: owner), global)
        for directory in directories { try directory.validate() }
        try verifyCurrent()
    }
}
