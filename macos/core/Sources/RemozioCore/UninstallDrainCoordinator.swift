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
            expires = now() + .seconds(120)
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
    private let expected: PreparationFileIdentity
    private let admission: UpdateActivationAdmission
    private let capture: () throws -> UninstallPreview
    private let requireRemovalPermission: () throws -> Void
    private let verifyInstalledScope: (UninstallDrainRecord) throws -> Void

    private init(journal: UninstallDrainJournal, placement: ReleaseDestinationLease, expected: PreparationFileIdentity,
                 admission: UpdateActivationAdmission, requireRemovalPermission: @escaping () throws -> Void,
                 verifyInstalledScope: @escaping (UninstallDrainRecord) throws -> Void,
                 capture: @escaping () throws -> UninstallPreview) {
        self.journal = journal; self.placement = placement; self.expected = expected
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
        func registration() throws -> PreparationFileIdentity {
            let lease = try InstallationStorageLease.acquire(directoryPath: path, fileAccess: .readOnlySnapshot)
            defer { lease.close() }
            let store = try PreparationIntentStore(lease: lease, macID: configuration.macID, maximumRecords: 64,
                initialize: false, opening: .retainedPolicyVerification)
            defer { try? store.close() }
            let state = try store.updateAdmissionState()
            guard let registered = state.registration, registered.macID == configuration.macID,
                  registered.installationID == configuration.installationID,
                  let inventory = state.inventory, inventory.macID == configuration.macID,
                  inventory.installationID == configuration.installationID, inventory.releaseDigest == configuration.releaseDigest,
                  state.activation?.phase.blocksMachineWrites != true else { throw UninstallDrainError.wrongInstallation }
            return registered.machine
        }
        let expected = try registration()
        let directory = try ProtectedSetupDirectory(anchor: "/", relativePath: String(path.dropFirst()),
            owner: 0, createIfMissing: false)
        let placement = try ReleaseDestinationLease.acquire(path: path)
        let admission = try UpdateActivationAdmission.open(machineDirectory: path, expected: expected)
        return .init(journal: .init(directory: directory, owner: 0), placement: placement, expected: expected,
            admission: admission, requireRemovalPermission: UninstallRemovalPermission.requireFullDiskAccess,
            verifyInstalledScope: { record in
                guard record.macID == configuration.macID, record.installationID == configuration.installationID,
                      record.releaseDigest == configuration.releaseDigest, record.admission == expected,
                      try registration() == expected,
                      try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath).canonicalBytes
                        == configuration.canonicalBytes else { throw UninstallDrainError.wrongInstallation }
            }, capture: {
                let current = try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath)
                guard current.canonicalBytes == configuration.canonicalBytes, try registration() == expected else {
                    throw UninstallDrainError.wrongInstallation
                }
                let preview = try PackageBootstrap.previewUninstall(profile)
                guard preview.macID == configuration.macID, preview.installationID == configuration.installationID,
                      preview.releaseDigest == configuration.releaseDigest, try registration() == expected,
                      try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath).canonicalBytes
                        == current.canonicalBytes else { throw UninstallDrainError.wrongInstallation }
                return preview
            })
    }

    func offer(invocation: XPCInvocationGuard) throws -> Offer {
        guard journal.owner == 0 else { throw JournalLeaseError.rootRequired }
        let console = try SetupRunConsole(changed: {})
        return try offer(observe: { try Self.caller(invocation: invocation, console: console) }, now: { .now })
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

    func status(invocation: XPCInvocationGuard) throws -> UninstallDrainStatus {
        guard journal.owner == 0 else { throw JournalLeaseError.rootRequired }
        let console = try SetupRunConsole(changed: {})
        let peer = try Self.caller(invocation: invocation, console: console)
        let status = readStatus()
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
            guard let record = try journal.read() else { return .inactive }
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
        return .init(journal: .init(directory: journal, owner: owner), placement: placement, expected: expected,
            admission: admission, requireRemovalPermission: requireRemovalPermission,
            verifyInstalledScope: { record in
                guard record.admission == expected else { throw UninstallDrainError.wrongInstallation }
            }, capture: capture)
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

    private func offer(observe: @escaping () throws -> Caller, now: @escaping () -> ContinuousClock.Instant) throws -> Offer {
        guard try journal.read() == nil else { throw UninstallDrainError.alreadyStarted }
        let before = try observe()
        try before.requireConsoleUser()
        try requireRemovalPermission()
        let preview = try capture()
        let offer = try Offer(coordinator: id, preview: preview, observe: observe, now: now)
        guard offer.caller == before else { throw UninstallDrainError.wrongPeer }
        return offer
    }

    private func begin(_ request: UninstallDrainRequest, offer: Offer, authorize: () throws -> Void) throws -> Session {
        try offer.consume(request, coordinator: id)
        try requireRemovalPermission()
        let record = try UninstallDrainRecord(phase: .admissionClosed, preview: offer.preview, admission: expected,
            initiatingOwner: offer.caller.owner)
        let drain = try admission.beginUninstallDrain()
        func verify() throws {
            try drain.validateMachineBoundary(directory: placement, expected: expected)
            guard try capture() == offer.preview else { throw UninstallDrainError.stalePreview }
            try offer.requireCurrent()
            try drain.validateMachineBoundary(directory: placement, expected: expected)
        }
        try journal.append(record, verifying: verify, beforePublication: {
            try authorize()
            try requireRemovalPermission()
        })
        return Session(coordinator: self, initial: record, drain: drain, initiatingCaller: offer.caller)
    }

    /// The installed owner resumes only a protected record bound to the same installation, release and preview.
    func resume() throws -> Session? { try recover(cancelOnly: false) }

    /// Preview drift cannot authorize another drain. The owner can still restore admission for the same installation.
    func resumeForCancellation() throws -> Session? { try recover(cancelOnly: true) }

    private func recover(cancelOnly: Bool) throws -> Session? {
        let drain = try admission.beginUninstallDrain()
        try drain.validateMachineBoundary(directory: placement, expected: expected)
        guard let record = try journal.read() else { return nil }
        func verify() throws {
            try drain.validateMachineBoundary(directory: placement, expected: expected)
            if cancelOnly {
                guard try removalJournal.plan() == nil else { throw UninstallDrainError.removalCommitted }
                try requireInstallation(record)
            } else {
                try verifyForDrainProgress(record)
            }
        }
        try verify()
        // Retain the already-published record through the verified directory before acknowledging recovery.
        _ = try AdministrativeSetupPublication.publish(record.bytes, file: .uninstallDrain(record.phase),
            directory: journal.directory, owner: journal.owner, verify: verify)
        return Session(coordinator: self, initial: record.recording(.admissionClosed), drain: drain,
            initiatingCaller: nil, cancelOnly: cancelOnly)
    }

    private func requireInstallation(_ record: UninstallDrainRecord) throws {
        let preview = try capture()
        guard record.macID == preview.macID, record.installationID == preview.installationID,
              record.releaseDigest == preview.releaseDigest, record.admission == expected else {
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

    private func requireCurrent(_ record: UninstallDrainRecord) throws {
        guard try UninstallDrainRecord(phase: record.phase, preview: capture(), admission: expected,
            initiatingOwner: record.initiatingOwner) == record else {
            throw UninstallDrainError.stalePreview
        }
    }

    final class Session {
        enum Progress: Equatable { case waitingForActivity, activityQuiesced }

        private enum State {
            case draining(UpdateAdmissionDrain)
            case holding(UpdateQuiescenceLease)
            case cancelling(UpdateAdmissionDrain)
            case cancelled
        }

        private let coordinator: UninstallDrainCoordinator
        private let initial: UninstallDrainRecord
        private var initiatingCaller: Caller?
        private let lock = NSLock()
        private var state: State

        fileprivate init(coordinator: UninstallDrainCoordinator, initial: UninstallDrainRecord, drain: UpdateAdmissionDrain,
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
                        try drain.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
                    case .holding(let lease):
                        try lease.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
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
                              policy: AuthorityCodePolicy) throws -> UninstallFinalizerHandoff.Armed? {
            guard previewDigest == initial.previewDigest else { throw UninstallDrainError.stalePreview }
            let progress = try advanceRemovalPreparation(invocation: invocation, authorization: authorization, policy: policy)
            guard progress == .readyForFinalizer else { return nil }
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
                    try hold.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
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
                                       policy: AuthorityCodePolicy) throws -> UninstallRemovalExecution.Progress {
            guard coordinator.journal.owner == 0 else { throw JournalLeaseError.rootRequired }
            let console = try SetupRunConsole(changed: {})
            _ = try commitRemoval(invocation: invocation, authorization: authorization)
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
                    try hold.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
                    guard try UninstallDrainCoordinator.caller(invocation: invocation, console: console) == peer,
                          try journal.plan() == plan else { throw UninstallDrainError.wrongPeer }
                    try coordinator.verifyForDrainProgress(plan.drain)
                    try SetupAdministratorAuthorization.validate(externalForm: authorization, invocation: invocation)
                }
                try verify()
                return try hold.withExclusiveActivity { activity in
                    let effects = try UninstallNativeRemovalPreparation(plan: plan, policy: policy,
                        activity: activity, consoleUID: peer.peer.userID, verify: verify)
                    return try UninstallRemovalExecution(journal: journal, verify: verify,
                        requirePermission: UninstallRemovalPermission.requireFullDiskAccess,
                        inspect: effects.inspect, perform: effects.perform).advance(plan)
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
                    try hold.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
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
                let hold: UpdateQuiescenceLease
                switch state {
                case .draining(let drain):
                    try drain.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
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
                    try hold.validateMachineBoundary(directory: coordinator.placement, expected: coordinator.expected)
                    try coordinator.verifyForDrainProgress(initial)
                }
                try coordinator.journal.append(finished, verifying: verify)
                return .activityQuiesced
            }
        }
    }
}
