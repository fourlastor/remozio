import Darwin
import Foundation
import SQLite3

/// The caller echoes an opaque offer ID and the displayed preview commitment.
struct UninstallDrainRequest: Equatable, Sendable {
    let offerID: UUID
    let previewDigest: Data
}

public enum UninstallDrainStatus: UInt64, Sendable {
    case inactive = 0, admissionClosed = 1, activityQuiesced = 2, recoveryRequired = 3, retry = 4, cancelOnly = 5
    case removalCommitted = 6

    static func readFailure(_ error: Error) -> Self {
        if let lease = error as? JournalLeaseError {
            if lease == .busy { return .retry }
            if case .system(let code) = lease, [EAGAIN, EINTR, ETIMEDOUT].contains(code) { return .retry }
        }
        if let storage = error as? PreparationStoreError, case .storage(let code) = storage,
           [SQLITE_BUSY, SQLITE_LOCKED, SQLITE_INTERRUPT].contains(code & 0xff) { return .retry }
        if let native = error as? BoundedNativeCommand.Failure, native == .timedOut || native == .outputLimit {
            return .retry
        }
        if (error as? UninstallPreviewError) == .unstable { return .retry }
        return .recoveryRequired
    }

    static func isIOFailure(_ error: any Error) -> Bool {
        if (error as? JournalLeaseError) == .system(EIO) { return true }
        if let storage = error as? PreparationStoreError, case .storage(let code) = storage {
            return (code & 0xff) == SQLITE_IOERR
        }
        return false
    }
}

final class UninstallDrainCoordinator {
    struct Caller: Equatable {
        let peer: XPCPeerCredentials
        let incarnation: UUID
        let consoleUID: uid_t?
        let directoryID: UUID

        var owner: UninstallDrainRecord.Owner { .init(uid: peer.userID, directoryID: directoryID) }

        func requireConsoleUser() throws {
            guard peer.userID > 0, peer.userID < UInt32.max, peer.processID > 0,
                  peer.auditSessionID != 0, peer.userID == consoleUID else { throw UninstallDrainError.wrongPeer }
        }
    }

    final class Offer {
        let request: UninstallDrainRequest
        let preview: UninstallPreview
        fileprivate let coordinator: UUID
        fileprivate let caller: Caller
        private let observe: () throws -> Caller
        private let expires: ContinuousClock.Instant
        private let now: () -> ContinuousClock.Instant
        private let lock = NSLock()
        private var used = false

        fileprivate init(coordinator: UUID, preview: UninstallPreview, observe: @escaping () throws -> Caller,
                         now: @escaping () -> ContinuousClock.Instant) throws {
            self.coordinator = coordinator; self.preview = preview; self.observe = observe; self.now = now
            caller = try observe()
            try caller.requireConsoleUser()
            expires = now() + SetupUninstallWire.offerLifetime
            request = .init(offerID: UUID(), previewDigest: try UninstallDrainRecord.digest(preview))
        }

        fileprivate func requireCurrent() throws {
            guard now() < expires else { throw UninstallDrainError.offerExpired }
            guard try observe() == caller else { throw UninstallDrainError.wrongPeer }
            try caller.requireConsoleUser()
        }

        fileprivate func consume(_ request: UninstallDrainRequest, coordinator: UUID) throws {
            try lock.withLock {
                guard !used, self.request == request, self.coordinator == coordinator else {
                    throw UninstallDrainError.invalidOffer
                }
                used = true
            }
            try requireCurrent()
        }
    }

    private let id = UUID()
    private let journal: UninstallDrainJournal
    private let placement: ReleaseDestinationLease
    private let admission: Admission
    private let capture: () throws -> UninstallPreview
    private let requireRemovalPermission: () throws -> Void
    private let verifyInstalledScope: (UninstallDrainRecord) throws -> Void

    private enum Admission {
        case registered(UpdateActivationAdmission, PreparationFileIdentity)
        case legacy(UninstallLegacyActivity)

        var binding: UninstallDrainRecord.Boundary {
            switch self {
            case .registered(_, let identity): .registered(identity)
            case .legacy(let legacy): .legacyActivity(legacy.identity)
            }
        }
    }

    private var boundary: UninstallDrainRecord.Boundary { admission.binding }

    private init(journal: UninstallDrainJournal, placement: ReleaseDestinationLease,
                 admission: Admission, requireRemovalPermission: @escaping () throws -> Void,
                 verifyInstalledScope: @escaping (UninstallDrainRecord) throws -> Void,
                 capture: @escaping () throws -> UninstallPreview) {
        self.journal = journal; self.placement = placement
        self.admission = admission; self.requireRemovalPermission = requireRemovalPermission
        self.verifyInstalledScope = verifyInstalledScope; self.capture = capture
    }

    static func open(configuration: AdministrativeSetupConfiguration) throws -> Self {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let path = MachineBootstrap.machineDirectory
        guard configuration.machineDirectory == path,
              let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }),
              try DynamicCodeValidation.selfPath() == MachineBootstrap.bundlePath + "/" + AdministrativeSetupConfiguration.executablePath else {
            throw UninstallDrainError.wrongInstallation
        }
        let profile = try PackageBootstrapProfile(teamID: setup.teamID, setupHash: setup.codeDirectoryHash,
            releaseDigest: configuration.releaseDigest)
        let directory = try ProtectedSetupDirectory(anchor: "/", relativePath: String(path.dropFirst()),
            owner: 0, createIfMissing: false)
        let placement = try ReleaseDestinationLease.acquire(path: path)
        func registration() throws -> PreparationFileIdentity? {
            try readRegistration(placement: placement, macID: configuration.macID,
                installationID: configuration.installationID, releaseDigest: configuration.releaseDigest) {
                try InstallationStorageLease.acquire(directoryPath: path, fileAccess: .readOnlySnapshot)
            }
        }
        let admission: Admission
        let verifyBoundary: () throws -> Void
        if let expected = try registration() {
            admission = .registered(try UpdateActivationAdmission.open(machineDirectory: path, expected: expected), expected)
            verifyBoundary = {
                guard try registration() == expected else { throw UninstallDrainError.wrongInstallation }
            }
        } else {
            let legacy = try UninstallLegacyActivity(activity: ReleaseActivityBarrier.open(machineDirectory: path),
                directory: placement, verifyStore: {
                    guard try registration() == nil else { throw UninstallDrainError.wrongInstallation }
                })
            admission = .legacy(legacy)
            verifyBoundary = legacy.validate
        }
        return .init(journal: .init(directory: directory, owner: 0), placement: placement,
            admission: admission, requireRemovalPermission: UninstallRemovalPermission.requireFullDiskAccess,
            verifyInstalledScope: { record in
                guard record.macID == configuration.macID, record.installationID == configuration.installationID,
                      record.releaseDigest == configuration.releaseDigest, record.boundary == admission.binding,
                      try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath).canonicalBytes
                        == configuration.canonicalBytes else { throw UninstallDrainError.wrongInstallation }
                try verifyBoundary()
            }, capture: {
                let current = try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath)
                guard current.canonicalBytes == configuration.canonicalBytes else {
                    throw UninstallDrainError.wrongInstallation
                }
                try verifyBoundary()
                let preview = try PackageBootstrap.previewUninstall(profile)
                guard preview.macID == configuration.macID, preview.installationID == configuration.installationID,
                      preview.releaseDigest == configuration.releaseDigest,
                      try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath).canonicalBytes
                        == current.canonicalBytes else { throw UninstallDrainError.wrongInstallation }
                try verifyBoundary()
                return preview
            })
    }

    private static func readRegistration(placement: ReleaseDestinationLease, macID: Data, installationID: Data,
                                         releaseDigest: Data, open: () throws -> InstallationStorageLease) throws -> PreparationFileIdentity? {
        let lease = try open()
        defer { lease.close() }
        let store = try PreparationIntentStore(lease: lease, macID: macID, maximumRecords: 64,
            initialize: false, opening: .retainedPolicyVerification)
        defer { try? store.close() }
        return try store.uninstallAdmissionRegistration(in: placement, installationID: installationID,
            releaseDigest: releaseDigest)?.machine
    }

    func offer(invocation: XPCInvocationGuard, willStage: (SetupUninstallDiagnostics.Stage) -> Void) throws -> Offer {
        guard journal.owner == 0 else { throw JournalLeaseError.rootRequired }
        willStage(.console)
        let console = try SetupRunConsole(changed: {})
        return try offer(observe: { try Self.caller(invocation: invocation, console: console) }, now: { .now }, willStage: willStage)
    }

    private static func caller(invocation: XPCInvocationGuard, console: SetupRunConsole) throws -> Caller {
        let peer = try invocation.withRetainedConnection { _, _, peer in peer }
        let owner = try LocalAccountDirectory.lookup(uid: peer.userID)
        let result = Caller(peer: peer, incarnation: invocation.incarnation, consoleUID: console.userID,
            directoryID: owner.directoryID)
        try result.requireConsoleUser()
        return result
    }

    static func requireOperator(_ invocation: XPCInvocationGuard) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        _ = try caller(invocation: invocation, console: SetupRunConsole(changed: {}))
    }

    func status(invocation: XPCInvocationGuard, willStage: (SetupUninstallDiagnostics.Stage) -> Void) throws -> UninstallDrainStatus {
        guard journal.owner == 0 else { throw JournalLeaseError.rootRequired }
        willStage(.console)
        let console = try SetupRunConsole(changed: {})
        willStage(.operatorIdentity)
        let peer = try Self.caller(invocation: invocation, console: console)
        willStage(.readDrain)
        let status = readStatus()
        willStage(.operatorRecheck)
        guard try Self.caller(invocation: invocation, console: console) == peer else { throw UninstallDrainError.wrongPeer }
        return status
    }

    func statusOwned() throws -> UninstallDrainStatus {
        try RuntimeMaintenanceOwnedControl.require()
        guard journal.owner == getuid() else { throw UninstallDrainError.wrongPeer }
        return readStatus()
    }

    func removalScope(invocation: XPCInvocationGuard) throws -> UninstallPreview? {
        guard journal.owner == 0 else { throw JournalLeaseError.rootRequired }
        let console = try SetupRunConsole(changed: {})
        let peer = try Self.caller(invocation: invocation, console: console)
        guard let record = try journal.read(), record.phase == .activityQuiesced,
              record.initiatingOwner == peer.owner else { return nil }
        let preview: UninstallPreview
        if let plan = try verifiedRemovalPlan(record) {
            guard try UninstallFinalizerHandoff.canPrepare(plan) else { return nil }
            preview = plan.preview
        } else {
            preview = try capture()
        }
        guard try UninstallDrainRecord.digest(preview) == record.previewDigest,
              try journal.read() == record else { throw UninstallDrainError.stalePreview }
        guard try Self.caller(invocation: invocation, console: console) == peer else {
            throw UninstallDrainError.wrongPeer
        }
        return preview
    }

    private func readStatus() -> UninstallDrainStatus {
        do {
            guard let record = try journal.read() else {
                if case .legacy(let legacy) = admission {
                    try legacy.validate()
                    guard try removalJournal.plan() == nil else { throw UninstallDrainError.invalidRecord }
                }
                return .inactive
            }
            do {
                if try verifiedRemovalPlan(record) != nil { return .removalCommitted }
                try requireCurrent(record)
            }
            catch UninstallDrainError.stalePreview {
                try requireInstallation(record)
                return .cancelOnly
            }
            switch record.phase {
            case .admissionClosed: return .admissionClosed
            case .activityQuiesced: return .activityQuiesced
            }
        } catch { return .readFailure(error) }
    }

    func begin(_ request: UninstallDrainRequest, offer: Offer, authorization: Data,
               invocation: XPCInvocationGuard) throws -> Session {
        guard journal.owner == 0, offer.caller.incarnation == invocation.incarnation,
              offer.caller.peer == (try invocation.withRetainedConnection { _, _, peer in peer }) else { throw UninstallDrainError.wrongPeer }
        return try begin(request, offer: offer, authorize: {
            try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
        })
    }

    // Ordinary-owner tests can drive consent checks but cannot mint a native caller or use the installed store.
    static func openOwned(anchor: String, relativeDirectory: String, expected: PreparationFileIdentity,
                          requireRemovalPermission: @escaping () throws -> Void = {},
                          capture: @escaping () throws -> UninstallPreview) throws -> Self {
        try RuntimeMaintenanceOwnedControl.require()
        let owner = getuid()
        let journal = try ProtectedSetupDirectory(anchor: anchor, relativePath: relativeDirectory,
            owner: owner, createIfMissing: false)
        let placement = try ReleaseDestinationLease(anchor: anchor, relativeDirectory: relativeDirectory, owner: owner)
        let admission = try UpdateActivationAdmission(anchor: anchor, relativeDirectory: relativeDirectory,
            owner: owner, expected: expected)
        return .init(journal: .init(directory: journal, owner: owner), placement: placement,
            admission: .registered(admission, expected), requireRemovalPermission: requireRemovalPermission,
            verifyInstalledScope: { record in
                guard record.boundary == .registered(expected) else { throw UninstallDrainError.wrongInstallation }
            }, capture: capture)
    }

    static func openLegacyOwned(anchor: String, relativeDirectory: String, macID: Data, installationID: Data,
                                releaseDigest: Data, capture: @escaping () throws -> UninstallPreview) throws -> Self {
        try RuntimeMaintenanceOwnedControl.require()
        let owner = getuid()
        let directory = try ProtectedSetupDirectory(anchor: anchor, relativePath: relativeDirectory,
            owner: owner, createIfMissing: false)
        let placement = try ReleaseDestinationLease(anchor: anchor, relativeDirectory: relativeDirectory, owner: owner)
        let activity = try ReleaseActivityBarrier(
            directory: ReleaseDestinationLease(anchor: anchor, relativeDirectory: relativeDirectory, owner: owner), owner: owner)
        let legacy = try UninstallLegacyActivity(activity: activity, directory: placement, verifyStore: {
            guard try readRegistration(placement: placement, macID: macID, installationID: installationID, releaseDigest: releaseDigest, open: {
                try InstallationStorageLease(anchor: anchor, relativeDirectory: relativeDirectory, owner: owner, fileAccess: .readOnlySnapshot)
            }) == nil else { throw UninstallDrainError.wrongInstallation }
        })
        return .init(journal: .init(directory: directory, owner: owner), placement: placement,
            admission: .legacy(legacy), requireRemovalPermission: {}, verifyInstalledScope: { record in
                try legacy.validate()
                guard record.boundary == .legacyActivity(legacy.identity), record.macID == macID,
                      record.installationID == installationID, record.releaseDigest == releaseDigest else {
                    throw UninstallDrainError.wrongInstallation
                }
            }, capture: {
                try legacy.validate()
                return try capture()
            })
    }

    func offerOwned(observe: @escaping () throws -> Caller,
                    now: @escaping () -> ContinuousClock.Instant = { .now }) throws -> Offer {
        try RuntimeMaintenanceOwnedControl.require()
        guard journal.owner == getuid() else { throw UninstallDrainError.wrongPeer }
        return try offer(observe: observe, now: now)
    }

    func beginOwned(_ request: UninstallDrainRequest, offer: Offer, authorize: () throws -> Void) throws -> Session {
        try RuntimeMaintenanceOwnedControl.require()
        guard journal.owner == getuid() else { throw UninstallDrainError.wrongPeer }
        return try begin(request, offer: offer, authorize: authorize)
    }

    private func offer(observe: @escaping () throws -> Caller, now: @escaping () -> ContinuousClock.Instant,
                       willStage: (SetupUninstallDiagnostics.Stage) -> Void = { _ in }) throws -> Offer {
        willStage(.readDrain)
        guard try journal.read() == nil else { throw UninstallDrainError.alreadyStarted }
        if case .legacy = admission, try removalJournal.plan() != nil { throw UninstallDrainError.invalidRecord }
        willStage(.operatorIdentity)
        let before = try observe()
        try before.requireConsoleUser()
        willStage(.fullDiskAccess)
        try requireRemovalPermission()
        willStage(.preview)
        let preview = try capture()
        willStage(.operatorRecheck)
        let offer = try Offer(coordinator: id, preview: preview, observe: observe, now: now)
        guard offer.caller == before else { throw UninstallDrainError.wrongPeer }
        return offer
    }

    private func begin(_ request: UninstallDrainRequest, offer: Offer, authorize: () throws -> Void) throws -> Session {
        try offer.consume(request, coordinator: id)
        try requireRemovalPermission()
        let record = try UninstallDrainRecord(phase: .admissionClosed, preview: offer.preview, boundary: boundary,
            initiatingOwner: offer.caller.owner)
        func commit(_ drain: Drain, validateActivity: () throws -> Void) throws -> Session {
            func verify() throws {
                try validateActivity()
                try drain.validate(in: placement)
                guard try capture() == offer.preview else { throw UninstallDrainError.stalePreview }
                try offer.requireCurrent()
                try drain.validate(in: placement)
                try validateActivity()
            }
            try withLegacyFence(verifying: verify) {
                if case .legacy = admission, try removalJournal.plan() != nil { throw UninstallDrainError.invalidRecord }
                try journal.append(record, verifying: verify, beforePublication: {
                    try authorize()
                    try requireRemovalPermission()
                })
            }
            return Session(coordinator: self, initial: record, drain: drain, initiatingCaller: offer.caller)
        }
        switch admission {
        case .registered(let registered, let identity):
            return try commit(.registered(registered.beginUninstallDrain(), identity), validateActivity: {})
        case .legacy(let legacy):
            let shared = try legacy.activity.acquireShared()
            defer { shared.close() }
            return try commit(.legacy(legacy), validateActivity: { try shared.validateShared(in: placement) })
        }
    }

    /// The installed owner resumes only a protected record bound to the same installation, release and preview.
    func resume() throws -> Session? { try recover(cancelOnly: false) }

    /// Preview drift cannot authorize another drain. The owner can still restore admission for the same installation.
    func resumeForCancellation() throws -> Session? { try recover(cancelOnly: true) }

    private func recover(cancelOnly: Bool) throws -> Session? {
        let drain: Drain
        switch admission {
        case .registered(let registered, let identity): drain = .registered(try registered.beginUninstallDrain(), identity)
        case .legacy(let legacy): drain = .legacy(legacy)
        }
        try drain.validate(in: placement)
        guard let record = try journal.read() else {
            if case .legacy = admission, try removalJournal.plan() != nil { throw UninstallDrainError.invalidRecord }
            return nil
        }
        guard record.boundary == boundary else { throw UninstallDrainError.wrongInstallation }
        func verify() throws {
            try drain.validate(in: placement)
            if cancelOnly {
                guard try removalJournal.plan() == nil else { throw UninstallDrainError.removalCommitted }
                try requireInstallation(record)
            } else {
                try verifyForDrainProgress(record)
            }
        }
        try verify()
        // Retain the already-published record through the verified directory before acknowledging recovery.
        try withLegacyFence(verifying: verify) {
            guard try journal.read() == record else { throw UninstallDrainError.invalidRecord }
            _ = try AdministrativeSetupPublication.publish(record.bytes, file: .uninstallDrain(record.phase),
                directory: journal.directory, owner: journal.owner, verify: verify)
        }
        return Session(coordinator: self, initial: record.recording(.admissionClosed), drain: drain,
            initiatingCaller: nil, cancelOnly: cancelOnly)
    }

    private func withLegacyFence(verifying verify: () throws -> Void, _ operation: () throws -> Void) throws {
        if case .legacy = admission { try journal.withExclusiveFence(verifying: verify, operation) }
        else { try operation() }
    }

    private func requireInstallation(_ record: UninstallDrainRecord) throws {
        let preview = try capture()
        guard record.macID == preview.macID, record.installationID == preview.installationID,
              record.releaseDigest == preview.releaseDigest, record.boundary == boundary else {
            throw UninstallDrainError.wrongInstallation
        }
    }

    private var removalJournal: UninstallRemovalJournal {
        .init(directory: journal.directory, owner: journal.owner)
    }

    private func verifyForDrainProgress(_ record: UninstallDrainRecord) throws {
        if try verifiedRemovalPlan(record) == nil { try requireCurrent(record) }
    }

    private func verifiedRemovalPlan(_ record: UninstallDrainRecord) throws -> UninstallRemovalPlan? {
        guard let plan = try removalJournal.plan() else { return nil }
        guard plan.drain == record.recording(.activityQuiesced),
              try journal.read() == plan.drain else { throw UninstallDrainError.invalidRecord }
        try verifyInstalledScope(plan.drain)
        return plan
    }

    static func verifyLegacyFinalizerPlan(_ plan: UninstallRemovalPlan) throws {
        guard case .legacyActivity = plan.drain.boundary else { return }
        let configuration = try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath)
        let coordinator = try open(configuration: configuration)
        guard try coordinator.verifiedRemovalPlan(plan.drain) == plan else { throw UninstallDrainError.invalidRecord }
    }

    private func requireCurrent(_ record: UninstallDrainRecord) throws {
        guard try UninstallDrainRecord(phase: record.phase, preview: capture(), boundary: boundary,
            initiatingOwner: record.initiatingOwner) == record else {
            throw UninstallDrainError.stalePreview
        }
    }

    fileprivate enum Drain {
        case registered(UpdateAdmissionDrain, PreparationFileIdentity)
        case legacy(UninstallLegacyActivity)

        func validate(in directory: ReleaseDestinationLease) throws {
            switch self {
            case .registered(let drain, let identity): try drain.validateMachineBoundary(directory: directory, expected: identity)
            case .legacy(let legacy): try legacy.validate()
            }
        }

        func acquireQuiescence() throws -> Hold? {
            switch self {
            case .registered(let drain, let identity): try drain.acquireQuiescence().map { .registered($0, identity) }
            case .legacy(let legacy): try legacy.acquireQuiescence().map { .legacy($0, legacy) }
            }
        }

        func close() {
            if case .registered(let drain, _) = self { drain.close() }
        }
    }

    fileprivate enum Hold {
        case registered(UpdateQuiescenceLease, PreparationFileIdentity)
        case legacy(ReleaseActivityToken, UninstallLegacyActivity)

        func validate(in directory: ReleaseDestinationLease) throws {
            switch self {
            case .registered(let lease, let identity): try lease.validateMachineBoundary(directory: directory, expected: identity)
            case .legacy(let token, let legacy):
                try token.validateExclusive(in: directory)
                try legacy.validate()
            }
        }

        func withExclusiveActivity<Value>(in directory: ReleaseDestinationLease,
                                          _ body: (ReleaseActivityToken) throws -> Value) throws -> Value {
            switch self {
            case .registered(let lease, _): return try lease.withExclusiveActivity(body)
            case .legacy(let token, _):
                return try token.withExclusiveLoan(in: directory) {
                    try validate(in: directory)
                    let value = try body(token)
                    try validate(in: directory)
                    return value
                }
            }
        }

        func close() {
            switch self {
            case .registered(let lease, _): lease.close()
            case .legacy(let token, _): token.close()
            }
        }
    }

    final class Session {
        enum Progress: Equatable { case waitingForActivity, activityQuiesced }

        private enum State {
            case draining(Drain)
            case holding(Hold)
            case cancelling(Drain)
            case cancelled
        }

        private let coordinator: UninstallDrainCoordinator
        private let initial: UninstallDrainRecord
        private var initiatingCaller: Caller?
        private let lock = NSLock()
        private var state: State

        fileprivate init(coordinator: UninstallDrainCoordinator, initial: UninstallDrainRecord, drain: Drain,
                         initiatingCaller: Caller?, cancelOnly: Bool = false) {
            self.coordinator = coordinator; self.initial = initial; self.initiatingCaller = initiatingCaller
            state = cancelOnly ? .cancelling(drain) : .draining(drain)
        }

        func cancel(invocation: XPCInvocationGuard, authorization: Data?) throws {
            guard coordinator.journal.owner == 0 else { throw JournalLeaseError.rootRequired }
            let console = try SetupRunConsole(changed: {})
            try cancel(observe: { try UninstallDrainCoordinator.caller(invocation: invocation, console: console) },
                requireFreshAuthorization: authorization != nil,
                authorizeRecovery: {
                    guard let authorization else { throw UninstallDrainError.authorizationRequired }
                    try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                })
        }

        func cancelOwned(observe: () throws -> Caller,
                         requireFreshAuthorization: Bool = false,
                         authorizeRecovery: () throws -> Void = { throw UninstallDrainError.authorizationRequired },
                         afterQuiescedRemoval: () throws -> Void = {}) throws {
            try RuntimeMaintenanceOwnedControl.require()
            guard coordinator.journal.owner == getuid() else { throw UninstallDrainError.wrongPeer }
            try cancel(observe: observe, requireFreshAuthorization: requireFreshAuthorization, authorizeRecovery: authorizeRecovery,
                afterQuiescedRemoval: afterQuiescedRemoval)
        }

        private func cancel(observe: () throws -> Caller, requireFreshAuthorization: Bool,
                            authorizeRecovery: () throws -> Void, afterQuiescedRemoval: () throws -> Void = {}) throws {
            try lock.withLock {
                let peer = try observe()
                try peer.requireConsoleUser()
                guard peer.owner == initial.initiatingOwner, initiatingCaller == nil || initiatingCaller == peer else {
                    throw UninstallDrainError.wrongPeer
                }

                func validateLease() throws {
                    switch state {
                    case .draining(let drain), .cancelling(let drain):
                        try drain.validate(in: coordinator.placement)
                    case .holding(let lease):
                        try lease.validate(in: coordinator.placement)
                    case .cancelled: throw JournalLeaseError.invalidated
                    }
                }

                func verify() throws {
                    try validateLease()
                    try coordinator.requireInstallation(initial)
                    guard try observe() == peer else { throw UninstallDrainError.wrongPeer }
                    try validateLease()
                }

                try verify()
                if requireFreshAuthorization || initiatingCaller == nil { try authorizeRecovery() }
                try coordinator.journal.withExclusiveFence(verifying: verify) {
                    try coordinator.journal.cancel(initial, verifying: verify, afterQuiescedRemoval: afterQuiescedRemoval)
                }
                // No admission can pass before both deletions and the directory flush complete.
                closeLocked()
            }
        }

        func detachCaller(_ incarnation: UUID) {
            lock.withLock {
                if initiatingCaller?.incarnation == incarnation { initiatingCaller = nil }
            }
        }

        func close() { lock.withLock { closeLocked() } }

        private func closeLocked() {
            switch state {
            case .draining(let drain), .cancelling(let drain): drain.close()
            case .holding(let lease): lease.close()
            case .cancelled: return
            }
            state = .cancelled
        }

        func prepareFinalizer(previewDigest: Data, invocation: XPCInvocationGuard, authorization: Data,
                              policy: AuthorityCodePolicy, willStage: (SetupUninstallDiagnostics.Stage) -> Void)
            throws -> UninstallFinalizerHandoff.Armed? {
            guard previewDigest == initial.previewDigest else { throw UninstallDrainError.stalePreview }
            let progress = try advanceRemovalPreparation(invocation: invocation, authorization: authorization,
                policy: policy, willStage: willStage)
            guard progress == .readyForFinalizer else { return nil }
            willStage(.finalizerArm)
            let console = try SetupRunConsole(changed: {})
            return try lock.withLock {
                guard case .holding(let hold) = state else { throw UpdateAdmissionBarrierError.busy }
                let caller = try UninstallDrainCoordinator.caller(invocation: invocation, console: console)
                let journal = coordinator.removalJournal
                guard let plan = try journal.plan(), plan.drain == initial.recording(.activityQuiesced),
                      caller.owner == initial.initiatingOwner, initiatingCaller == nil || initiatingCaller == caller else {
                    throw UninstallDrainError.wrongPeer
                }
                func verify() throws {
                    try hold.validate(in: coordinator.placement)
                    guard try UninstallDrainCoordinator.caller(invocation: invocation, console: console) == caller,
                          try journal.plan() == plan else { throw UninstallDrainError.wrongPeer }
                    try coordinator.verifyForDrainProgress(plan.drain)
                    try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                }
                return try UninstallFinalizerHandoff.arm(plan: plan, sourceJournal: journal,
                    until: .now + .seconds(30), verify: verify)
            }
        }

        func advanceRemovalPreparation(invocation: XPCInvocationGuard, authorization: Data,
                                       policy: AuthorityCodePolicy, willStage: (SetupUninstallDiagnostics.Stage) -> Void)
            throws -> UninstallRemovalExecution.Progress {
            guard coordinator.journal.owner == 0 else { throw JournalLeaseError.rootRequired }
            willStage(.commitRemoval)
            let console = try SetupRunConsole(changed: {})
            _ = try commitRemoval(invocation: invocation, authorization: authorization)
            willStage(.effectPlan)
            return try lock.withLock {
                guard case .holding(let hold) = state else { throw UpdateAdmissionBarrierError.busy }
                let peer = try UninstallDrainCoordinator.caller(invocation: invocation, console: console)
                guard peer.owner == initial.initiatingOwner, initiatingCaller == nil || initiatingCaller == peer else {
                    throw UninstallDrainError.wrongPeer
                }

                let journal = coordinator.removalJournal
                guard let plan = try journal.plan(), plan.drain == initial.recording(.activityQuiesced) else {
                    throw UninstallDrainError.invalidRecord
                }
                func verify() throws {
                    try hold.validate(in: coordinator.placement)
                    guard try UninstallDrainCoordinator.caller(invocation: invocation, console: console) == peer,
                          try journal.plan() == plan else { throw UninstallDrainError.wrongPeer }
                    try coordinator.verifyForDrainProgress(plan.drain)
                    try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                }
                try verify()
                return try hold.withExclusiveActivity(in: coordinator.placement) { activity in
                    let effects = try UninstallNativeRemovalPreparation(plan: plan, policy: policy,
                        activity: activity, consoleUID: peer.peer.userID, verify: verify)
                    return try UninstallRemovalExecution(journal: journal, verify: verify,
                        requirePermission: UninstallRemovalPermission.requireFullDiskAccess,
                        inspect: effects.inspect, perform: effects.perform).advance(plan, willStage: willStage)
                }
            }
        }

        func commitRemoval(invocation: XPCInvocationGuard, authorization: Data) throws -> UninstallRemovalPlan {
            guard coordinator.journal.owner == 0 else { throw JournalLeaseError.rootRequired }
            let console = try SetupRunConsole(changed: {})
            return try commitRemoval(observe: { try UninstallDrainCoordinator.caller(invocation: invocation, console: console) },
                authorize: { try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation) })
        }

        func commitRemovalOwned(observe: () throws -> Caller, authorize: () throws -> Void) throws -> UninstallRemovalPlan {
            try RuntimeMaintenanceOwnedControl.require()
            guard coordinator.journal.owner == getuid() else { throw UninstallDrainError.wrongPeer }
            return try commitRemoval(observe: observe, authorize: authorize)
        }

        private func commitRemoval(observe: () throws -> Caller, authorize: () throws -> Void) throws -> UninstallRemovalPlan {
            try lock.withLock {
                guard case .holding(let hold) = state else { throw UpdateAdmissionBarrierError.busy }
                let peer = try observe()
                try peer.requireConsoleUser()
                guard peer.owner == initial.initiatingOwner, initiatingCaller == nil || initiatingCaller == peer else {
                    throw UninstallDrainError.wrongPeer
                }
                let finished = initial.recording(.activityQuiesced)
                func verify() throws {
                    try hold.validate(in: coordinator.placement)
                    guard try observe() == peer, try coordinator.journal.read() == finished else {
                        throw UninstallDrainError.invalidRecord
                    }
                    try coordinator.verifyForDrainProgress(finished)
                }

                try verify()
                try authorize()
                try coordinator.requireRemovalPermission()
                var retained: UninstallRemovalPlan?
                try coordinator.journal.withExclusiveFence(verifying: verify) {
                    let journal = coordinator.removalJournal
                    let plan: UninstallRemovalPlan
                    if let existing = try journal.plan() {
                        plan = existing
                    } else {
                        plan = try UninstallRemovalPlan(drain: finished, preview: coordinator.capture())
                    }
                    try coordinator.requireRemovalPermission()
                    try journal.retain(plan, verify: verify)
                    retained = plan
                }
                guard let retained else { throw UninstallDrainError.invalidRecord }
                return retained
            }
        }

        /// Quiescence covers the machine activity lease. Native job and process checks belong to the next phase.
        func poll() throws -> Progress {
            try lock.withLock {
                let hold: Hold
                switch state {
                case .draining(let drain):
                    try drain.validate(in: coordinator.placement)
                    try coordinator.verifyForDrainProgress(initial)
                    guard let lease = try drain.acquireQuiescence() else { return .waitingForActivity }
                    state = .holding(lease)
                    hold = lease
                case .holding(let lease):
                    hold = lease
                case .cancelling, .cancelled: throw JournalLeaseError.invalidated
                }
                let finished = initial.recording(.activityQuiesced)
                func verify() throws {
                    try hold.validate(in: coordinator.placement)
                    try coordinator.verifyForDrainProgress(initial)
                }
                try coordinator.withLegacyFence(verifying: verify) {
                    try coordinator.journal.append(finished, verifying: verify)
                }
                return .activityQuiesced
            }
        }
    }
}
