import CryptoKit
import Darwin
import Foundation
import OSLog
import Security
import SQLite3
import RemozioProtocol
import Synchronization

private final class AuthorityJournalLock {
    private let underlying = NSRecursiveLock()
    private(set) var depth = 0

    func lock() {
        underlying.lock()
        depth += 1
    }

    func `try`() -> Bool {
        guard underlying.try() else { return false }
        depth += 1
        return true
    }

    func unlock() {
        depth -= 1
        underlying.unlock()
    }

    func withLock<Value>(_ body: () throws -> Value) rethrows -> Value {
        lock()
        defer { unlock() }
        return try body()
    }
}

/// Owns the authority's sole journal connection. Only Sendable results can leave a serialized transaction.
public final class AuthorityJournal: @unchecked Sendable {
    private let lock = AuthorityJournalLock()
    private let database: JournalDatabase
    private var storage: AuthorityStorage?
    private var requests: ApprovalRequestCoordinator?
    private var requestOperationActive = false
    private var auditRetentionSuspended = false
    private static let auditRetentionLogger = Logger(subsystem: "dev.sebastiano.remozio.macos.authority", category: "audit-retention")
    private var observePairingContention: (@Sendable () -> Void)?
    private var requestStartupAttempted = false
    private(set) var updateHealthOnly = false
    private var updateCompletionOnly = false
    private var retainedSetupPolicyOnly = false
    private var updatePolicyOperationActive = false
    private let commandExchanges = AuthorityCommandExchangeOwnership()
    private var commandExecutions: [Data: CommandExecution] = [:]
    private var commandFilesystem = CommandFilesystemProbePool()
    private var commandsAwaitingPreparation = Set<Data>()
    private typealias ExecutionFilesystemProbe = CommandFilesystemProbe<CommandFilesystemCapture.MetadataProof>
    private struct DeferredCommandPreparation {
        let deadline: ContinuousClock.Instant
        let finish: (ExecutionFilesystemProbe, CommandFilesystemCapture.MetadataProof) throws -> Void
    }
    private var deferredCommandPreparations: [Data: DeferredCommandPreparation] = [:]
    private var releaseActivity: ReleaseActivityBarrier?
    private var commandActivity: [Data: ReleaseActivityToken] = [:]
    private var commandCleanupTimer: DispatchSourceTimer?
    private var commandPollIntervalMilliseconds: Int?
    private var commandRuntimeChecks: [Data: () throws -> Void] = [:]
    private var commandStreamChecks: [Data: () throws -> Void] = [:]

    /// Phones that opened an approval connection since this process started. Display data only.
    private let phoneConnections = Mutex(Set<DeliveryRecipient>())
    var connectedPhones: Set<DeliveryRecipient> { phoneConnections.withLock { $0 } }
    func recordConnection(of phone: DeliveryRecipient) { phoneConnections.withLock { _ = $0.insert(phone) } }

    /// Transfer exclusive ownership. The caller must not keep another user of this connection.
    public convenience init(database: sending JournalDatabase) {
        self.init(database: database, commandFilesystem: .init())
    }

    init(database: sending JournalDatabase, commandFilesystem: CommandFilesystemProbePool) {
        self.database = database
        self.commandFilesystem = commandFilesystem
    }

    /// Validates running code before recovering paired stores. Request admission remains closed.
    /// Both stores must already have been opened with the same configured Mac and account scope.
    init(recovering storage: sending AuthorityStorage, macID: Data, accountID: Data,
         validateSelf: (JournalTransaction) throws -> Void = AuthoritySelfValidation.validate) throws {
        do {
            try storage.journal.read { try validateSelf($0) }
            _ = try JournalHistoryRecovery.recover(journal: storage.journal, continuity: storage.continuity,
                macID: macID, accountID: accountID)
            database = storage.journal
            self.storage = storage
        } catch {
            try? storage.close()
            throw error
        }
    }

    /// Owns existing read-only stores for update health. Recovery and request startup stay closed.
    init(updateHealthStorage storage: sending AuthorityStorage,
         validateSelf: (JournalTransaction) throws -> Void) throws {
        do {
            guard storage.journal.readOnlyForCutover, storage.continuity.readOnlyForCutover else {
                throw JournalDatabaseError.readOnly
            }
            try storage.journal.read { transaction in
                try validateSelf(transaction)
                let state = try storage.continuity.read()
                guard !state.recoveryRequired, state.pending == nil else { throw JournalDatabaseError.unavailable }
                let actual = try CheckpointedJournal.checkpoint(transaction: transaction,
                    epoch: state.committed.journalEpoch, generation: state.committed.generation,
                    authorityGeneration: state.committed.authorityGeneration)
                guard actual == state.committed, try storage.continuity.read() == state else {
                    throw JournalDatabaseError.unavailable
                }
            }
            database = storage.journal
            self.storage = storage
            updateHealthOnly = true
        } catch {
            try? storage.close()
            throw error
        }
    }

    /// Owns a matching mutable pair for completion. It performs no checkpoint repair and cannot start request work.
    init(updateCompletionStorage storage: sending AuthorityStorage,
         validateSelf: (JournalTransaction) throws -> Void) throws {
        do {
            guard !storage.journal.readOnlyForCutover, !storage.continuity.readOnlyForCutover else {
                throw JournalDatabaseError.readOnly
            }
            try storage.journal.read { transaction in
                try validateSelf(transaction)
                let state = try storage.continuity.read()
                guard !state.recoveryRequired, state.pending == nil else { throw JournalDatabaseError.unavailable }
                let actual = try CheckpointedJournal.checkpoint(transaction: transaction,
                    epoch: state.committed.journalEpoch, generation: state.committed.generation,
                    authorityGeneration: state.committed.authorityGeneration)
                guard actual == state.committed, try storage.continuity.read() == state else {
                    throw JournalDatabaseError.unavailable
                }
            }
            database = storage.journal
            self.storage = storage
            updateCompletionOnly = true
        } catch {
            try? storage.close()
            throw error
        }
    }

    /// Opens a separate startup-policy mode without recovery or request startup.
    convenience init(retainedSetupPolicyStorage storage: sending AuthorityStorage,
        validateSelf: (JournalTransaction) throws -> Void) throws {
        try self.init(updateCompletionStorage: storage, validateSelf: validateSelf)
        retainedSetupPolicyOnly = true
    }

    /// Owns the configured stores for trust-only service work. Action recovery remains a separate gate.
    init(storage: sending AuthorityStorage, commandFilesystem: CommandFilesystemProbePool = .init()) throws {
        do {
            switch try JournalCheckpointRecovery.reconcile(journal: storage.journal, continuity: storage.continuity) {
            case .unchanged, .finalized, .discarded: break
            case .historyDiscontinuity: throw AuthorityStorageStartupError.historyRecoveryRequired
            case .repairRequired: throw AuthorityStorageStartupError.repairRequired
            }
            database = storage.journal
            self.storage = storage
            self.commandFilesystem = commandFilesystem
        } catch {
            try? storage.close()
            throw error
        }
    }

    /// Only a legacy journal needs the installed migration authorization. Request startup verifies existing storage.
    func prepareLegacyReplayInstallation(_ install: (@Sendable (AuthorityJournal) throws -> Void)?) throws {
        guard let install, try read({ try !$0.hasPermanentReplayStorage() }) else { return }
        try install(self)
    }

    /// The installer validates the reader floor before calling this startup-only migration.
    func installPermanentReplay() throws -> CheckpointedJournal.PermanentReplayMigration {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !requestStartupAttempted, requests == nil, !updateHealthOnly, !updateCompletionOnly,
                  !retainedSetupPolicyOnly, let storage else { throw JournalDatabaseError.unavailable }
            do {
                return try CheckpointedJournal(journal: database, continuity: storage.continuity).installPermanentReplay()
            } catch {
                try? close()
                throw error
            }
        }
    }

    /// Runs once after host identity validation, before activating a listener or admitting request work.
    /// An incomplete attempt retires both stores. The next attempt must reopen and reconcile them.
    func prepareRequests(clockEpoch: UUID, maximumPayloadBytes: Int) throws {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !updateHealthOnly, !updateCompletionOnly else { throw JournalDatabaseError.readOnly }
            guard let storage else { return }
            try withStorageFailureCleanup { try database.read { _ in () } }
            guard !requestStartupAttempted, requests == nil else { throw JournalStartupRecovery.Failure.alreadyStarted }
            requestStartupAttempted = true
            do {
                guard (1...16_777_216).contains(maximumPayloadBytes) else { throw ApprovalCoordinatorError.invalidConfiguration }
                let bodyBytes = AuthorityServiceConfiguration.requestBodyLimit(maximumPayloadBytes)
                let limits = try CBORLimits(maxBytes: bodyBytes, maxDepth: 32, maxItems: 262_144)
                let auditLimits = try CBORLimits(maxBytes: 16_777_216, maxDepth: 32, maxItems: 262_144)
                let retainedBytes = 67_108_864
                guard maximumPayloadBytes <= retainedBytes else { throw ApprovalCoordinatorError.invalidConfiguration }
                let startupCommits = CheckpointedJournal(journal: database, continuity: storage.continuity)
                if try startupCommits.read({ try $0.hasRetiredRecoveryStages(incarnation: clockEpoch) }) {
                    let epoch = try storage.continuity.read().committed.journalEpoch
                    try startupCommits.write(epoch: epoch) { try $0.closeRetiredRecoveryStages(incarnation: clockEpoch) }
                }
                let checkpoint = try storage.continuity.read().committed
                var fresh = Data(count: 16)
                guard fresh.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!) }) == errSecSuccess else {
                    throw ApprovalCoordinatorError.unavailable
                }
                let epoch = fresh
                let descriptor = try read { transaction in
                    guard let previous = try transaction.epoch(checkpoint.journalEpoch),
                          try transaction.epoch(epoch) == nil else { throw JournalStartupRecovery.Failure.invalidEpoch }
                    var previousID: CBORValue = .null, previousHead: CBORValue = .null, previousDigest: CBORValue = .null
                    if previous.head == 0 {
                        previousID = .bytes(previous.descriptor.epoch); previousHead = .unsigned(0)
                    } else if previous.retainedAfter < previous.head {
                        let page = try transaction.page(epoch: previous.descriptor.epoch, after: previous.head - 1,
                            maximumRecords: 1, maximumBytes: auditLimits.maxBytes)
                        guard let last = page.canonicalRecords.first else { throw AuditJournalError.corruptData }
                        previousID = .bytes(previous.descriptor.epoch); previousHead = .unsigned(previous.head)
                        previousDigest = .bytes(Data(SHA256.hash(data: last)))
                    }
                    // Fully pruned predecessors have no retained event digest. Do not invent a verified link.
                    return try AuditEpochDescriptor.decode(DeterministicCBOR.encode(.map([
                        0: .unsigned(1), 1: .bytes(previous.descriptor.macID), 2: .bytes(previous.descriptor.accountID),
                        3: .bytes(epoch), 4: .unsigned(checkpoint.currentAuthorityGeneration), 5: .unsigned(AuditEpochCause.restart.rawValue),
                        6: previousID, 7: previousHead, 8: previousDigest,
                    ]), limits: auditLimits), limits: auditLimits)
                }
                let recovery = try JournalStartupRecovery(journal: database, continuity: storage.continuity,
                    maximumRecords: 128, maximumBytes: 16_777_216)
                var progress = try recovery.start(descriptor: descriptor)
                while true {
                    switch progress {
                    case .recovering: progress = try recovery.advance()
                    case .historyDiscontinuity: throw AuthorityStorageStartupError.historyRecoveryRequired
                    case .repairRequired: throw AuthorityStorageStartupError.repairRequired
                    case .complete:
                        requests = try ApprovalRequestCoordinator(database: database, continuity: storage.continuity,
                            writer: recovery.completedWriter(), clockEpoch: clockEpoch, maximumRequests: 1024,
                            maximumRetainedBytes: retainedBytes, requestLimits: limits, captureLimits: limits,
                            decisionLimits: limits, signingLimits: auditLimits, auditLimits: auditLimits)
                        return
                    }
                }
            } catch {
                try? close()
                throw error
            }
        }
    }

    /// Transfers the database and epoch writer into one serialization boundary.
    /// Recovery and admission-storage gates must pass before construction.
    public init(requests: sending ApprovalRequestCoordinator) {
        database = requests.database
        self.requests = requests
    }

    /// Fixture seam for supplying a controlled pool to the prepared request owner.
    convenience init(requests: sending ApprovalRequestCoordinator, commandFilesystem: CommandFilesystemProbePool) {
        self.init(requests: requests)
        self.commandFilesystem = commandFilesystem
    }

    /// Fixture seam for observing a pairing operation that cannot acquire the owner lock.
    convenience init(requests: sending ApprovalRequestCoordinator, observePairingContention: @escaping @Sendable () -> Void) {
        self.init(requests: requests)
        self.observePairingContention = observePairingContention
    }

    /// Attach before listeners start. Existing requests cannot be retroactively covered by this barrier.
    func attachReleaseActivityBarrier(_ barrier: ReleaseActivityBarrier) throws {
        try lock.withLock {
            try requireNoRequestOperation()
            guard releaseActivity == nil, commandExecutions.isEmpty, let requests else {
                throw ApprovalCoordinatorError.invalidConfiguration
            }
            try requests.attachReleaseActivityBarrier(barrier)
            releaseActivity = barrier
        }
    }

    /// Optional installed capability. The host validates machine provisioning before attaching, before listeners start.
    func attachUpdateAdmissionBarrier(_ barrier: UpdateAdmissionBarrier) throws {
        try attachUpdateAdmissionBoundary(.init(machine: barrier))
    }

    func attachUpdateAdmissionBoundary(_ boundary: UpdateAdmissionBoundary) throws {
        try lock.withLock {
            try requireNoRequestOperation()
            guard releaseActivity != nil, commandExecutions.isEmpty, let requests else { throw ApprovalCoordinatorError.invalidConfiguration }
            try requests.attachUpdateAdmissionBoundary(boundary)
        }
    }

    /// Pairing and management work use the installed authority's existing machine barrier.
    /// The optional result belongs only to raw component fixtures without an installed registration.
    func acquireReleaseActivity() throws -> ReleaseActivityToken? {
        try lock.withLock {
            try requireNoRequestOperation()
            return try releaseActivity?.acquireShared()
        }
    }

    /// Authorized local setup uses the existing request owner, audit writer and independent checkpoint.
    /// The host authenticates the human transcript first and rechecks native administrator consent in the callback.
    /// Callbacks must not await or reenter this owner. A lost receipt requires reconciliation, not another enrollment.
    public func commitPairing(_ attempt: PairingEnrollmentAttempt, biometricProof: Data,
                          signer: EnclaveAuthorityRequestSigner, addEventID: Data, removalEventID: Data? = nil,
                          receiptTimeMs: UInt64?, gateway: EnrollmentGatewayRemoval? = nil,
                          recheckAdministrator: () throws -> Void, now: () throws -> AuthorityMoment,
                          validateSetupCode: (JournalTransaction) throws -> Void = { _ in })
        throws -> (revision: UUID, receipt: Data, gatewayControl: GatewayAuthorityEnvelope?) {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard signer.macID == attempt.transcript.phone.scope.macID,
              signer.accountID == attempt.transcript.phone.scope.accountID else { throw AuthorityRequestSignerError.wrongIdentity }
        return try withPairingRequestOwner { requests in
            try requests.commitPairing(attempt, biometricProof: biometricProof, authorityPublicKey: signer.publicKey,
                addEventID: addEventID, removalEventID: removalEventID, receiptTimeMs: receiptTimeMs, gateway: gateway,
                verifyHost: { tx in try AuthoritySelfValidation.validate(transaction: tx); try validateSetupCode(tx) },
                recheckAdministrator: recheckAdministrator,
                now: now, sign: signer.sign)
        }
    }

    func revokePairedPhone(_ selection: PairedPhoneSelection, eventID: Data,
                           recheckAdministrator: () throws -> Void, validateSetupCode: (JournalTransaction) throws -> Void) throws -> PhoneRevocationStatus {
        try withPairingRequestOwner { requests in
            try requests.revokePairedPhone(selection, eventID: eventID, verifyHost: validateSetupCode,
                recheckAdministrator: recheckAdministrator)
        }
    }

    func stageRePair(phoneID: Data, proposalDigest: Data, now: () throws -> AuthorityMoment,
                     authorize: () throws -> Void,
                     prepare: (JournalTransaction, AuthorityMoment, PairingRecoveryStage?) throws -> PairingEnrollmentAttempt)
        throws -> PairingEnrollmentAttempt {
        try withPairingRequestOwner { requests in
            try requests.stageRePair(phoneID: phoneID, proposalDigest: proposalDigest, now: now,
                                    authorize: authorize, prepare: prepare)
        }
    }

    func expireRePair(_ attempt: PairingEnrollmentAttempt, now: () throws -> AuthorityMoment) throws -> Bool {
        try withPairingRequestOwner { try $0.expireRePair(attempt, now: now) }
    }

    func discardExpiredRePair(setupID: Data, digest: Data, verifyHost: (JournalTransaction) throws -> Void,
                              authorize: () throws -> Void) throws {
        try withPairingRequestOwner { requests in
            try requests.discardExpiredRePair(setupID: setupID, digest: digest, verifyHost: verifyHost, authorize: authorize)
        }
    }

    /// Receipt recovery requires a current authenticated phone binding. It cannot grant or restore enrollment.
    public func pairingReceipt(setupID: Data, binding: AuthorityPeerBinding, signer: EnclaveAuthorityRequestSigner) throws -> Data? {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard signer.macID == binding.scope.macID, signer.accountID == binding.scope.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        return try withPairingRequestOwner { requests in
            try requests.pairingReceipt(setupID: setupID, binding: binding, authorityPublicKey: signer.publicKey,
                verifyHost: AuthoritySelfValidation.validate, sign: signer.sign)
        }
    }

    // Same-owner component fixture. Public pairing always validates Root code and uses the enclave signer.
    func commitPairingFixture(_ attempt: PairingEnrollmentAttempt, biometricProof: Data, authorityPublicKey: Data,
                              addEventID: Data, recheckAdministrator: () throws -> Void,
                              now: () throws -> AuthorityMoment, validate: (JournalTransaction) throws -> Void,
                              sign: (Data) throws -> Data) throws -> Data {
        try withPairingRequestOwner { requests in
            try requests.commitPairing(attempt, biometricProof: biometricProof, authorityPublicKey: authorityPublicKey,
                addEventID: addEventID, removalEventID: nil, receiptTimeMs: nil, gateway: nil, verifyHost: validate,
                recheckAdministrator: recheckAdministrator, now: now, sign: sign).receipt
        }
    }
    /// Pairing stays on the exported invocation stack. Native authorization callbacks do not cross executors.
    private func withPairingRequestOwner<Value>(_ body: (ApprovalRequestCoordinator) throws -> Value) throws -> Value {
        if let observePairingContention {
            if !lock.try() {
                observePairingContention()
                lock.lock()
            }
        } else {
            lock.lock()
        }
        defer { lock.unlock() }
        try requireNoRequestOperation()
        guard let requests else { throw ApprovalCoordinatorError.unavailable }
        try requests.requirePairingCheckpoint()
        requestOperationActive = true
        defer { requestOperationActive = false }
        return try withStorageFailureCleanup { try body(requests) }
    }

    /// Enable the optional ledger under the existing foreground owner. No store, key or request owner is replaced.
    /// The trusted setup verifier must not reenter this owner. Provider publication remains a separate authenticated step.
    @discardableResult
    func enableGatewayPolicy(_ policy: GatewayAuthorityPolicy, macID: Data, accountID: Data,
                             verifyCurrent: () throws -> Void) throws -> Bool {
        try lock.withLock {
            try requireNoRequestOperation()
            guard let requests, !requests.retired else { throw ApprovalCoordinatorError.unavailable }
            let activity = try releaseActivity?.acquireShared(); defer { activity?.close() }
            _ = try validatedRead { _ in true }
            try requests.requireLiveGatewaySetup(clockEpoch: policy.clockEpoch)
            requestOperationActive = true; defer { requestOperationActive = false }
            try verifyCurrent()
            let installed = try withStorageFailureCleanup { try database.enableGatewayPolicy(policy, macID: macID, accountID: accountID) }
            _ = try validatedRead { _ in true }
            try requests.requireLiveGatewaySetup(clockEpoch: policy.clockEpoch)
            try verifyCurrent(); try activity?.validate()
            return installed
        }
    }

    /// Runs synchronous request work under the journal lock. The coordinator cannot escape in the result.
    /// The callback must not await or reenter this owner.
    public func withRequests<Value: Sendable>(_ body: @Sendable (ApprovalRequestCoordinator) throws -> Value) throws -> Value {
        try lock.withLock {
            try requireNoRequestOperation()
            return try withStorageFailureCleanup {
                try database.read { _ in () } // Reject closed storage or entry from a transaction callback.
                guard let requests else { throw ApprovalCoordinatorError.unavailable }
                requestOperationActive = true
                defer { requestOperationActive = false }
                return try body(requests)
            }
        }
    }

    /// Observes the actual owners under the journal lock without cancelling work or polling native cleanup.
    /// The worker and receiver have separate ownership. This value cannot establish whole-runtime settlement.
    func maintenanceJournalWork() throws -> AuthorityMaintenanceJournalWork {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !updateHealthOnly, !updateCompletionOnly, !retainedSetupPolicyOnly, let requests else {
                throw ApprovalCoordinatorError.unavailable
            }
            try database.read { _ in () } // Health check: reject closed storage and transaction-callback entry.
            return try .init(requests: requests.maintenanceRequestWork(), exchanges: commandExchanges.maintenanceWork,
                nativeExecutions: commandExecutions.count, executionActivityOwners: commandActivity.count)
        }
    }

    /// Try one audit batch without queueing behind request work.
    func pruneAuditHistoryIfIdle(policy: AuditRetention.Policy,
                                executionIsIdle: () -> Bool = { true }) throws -> AuditRetention.Result? {
        try withIdleMaintenance(enabled: { !auditRetentionSuspended }, executionIsIdle: executionIsIdle) { requests, _ in
            do {
                let result = try requests.pruneAuditHistoryIfNeeded(policy: policy)
                if let result, result.protectedExcess > 0 {
                    Self.auditRetentionLogger.notice("Audit retention kept \(result.protectedExcess, privacy: .public) rows above the target")
                }
                return result
            } catch let failure as AuditRetention.PlanningFailure where !requests.retired {
                auditRetentionSuspended = true
                Self.auditRetentionLogger.error("Audit retention suspended until restart: \(failure.rawValue, privacy: .public)")
                return nil
            } catch {
                if requests.retired || !isStorageContention(error) { throw error }
                return nil
            }
        }
    }

    /// Only an explicitly scheduled maintenance turn can retire details.
    func retireDetailsIfIdle(policy: DetailRetirement.Policy,
                             executionIsIdle: () -> Bool) throws -> DetailRetirement.IdleBatch? {
        try withIdleMaintenance(enabled: { true }, executionIsIdle: executionIsIdle) { requests, acquired in
            do {
                guard let result = try requests.retireDetailsIfNeeded(policy: policy) else { return nil }
                return DetailRetirement.IdleBatch(result: result, lockHold: acquired.duration(to: .now))
            } catch {
                if requests.retired || !isStorageContention(error) { throw error }
                return nil
            }
        }
    }

    /// Keeps the idle observation and the entire checkpointed maintenance operation under the same lock.
    private func withIdleMaintenance<Value>(enabled: () -> Bool, executionIsIdle: () -> Bool,
        _ body: (ApprovalRequestCoordinator, ContinuousClock.Instant) throws -> Value?) throws -> Value? {
        guard lock.try() else { return nil }
        let acquired = ContinuousClock.now
        defer { lock.unlock() }
        guard lock.depth == 1, enabled(), !requestOperationActive, !updatePolicyOperationActive,
              !updateHealthOnly, !updateCompletionOnly, !retainedSetupPolicyOnly, let requests else { return nil }
        let work = try requests.maintenanceRequestWork(), exchanges = commandExchanges.maintenanceWork
        // The worker reads its counters here. It releases its mutex before invoking any journal callback.
        guard work.liveRequests == 0, work.commandCaptures == 0, work.activityOwners == 0,
              !exchanges.stopped, exchanges.active == 0, commandExecutions.isEmpty, commandActivity.isEmpty,
              commandsAwaitingPreparation.isEmpty, deferredCommandPreparations.isEmpty, executionIsIdle() else { return nil }
        requestOperationActive = true
        defer { requestOperationActive = false }
        return try body(requests, acquired)
    }

    /// Transfers an already assembled command into the serialized request owner.
    /// A failed first transfer closes its objects. Rejected reentry leaves previously owned objects intact.
    /// The host completes negotiation and current elevation-policy validation before this call.
    /// The request owner commits the submission replay reservation with request creation.
    /// The synchronous callbacks must not await or reenter this journal.
    public func admitCommand(_ command: sending RetainedCommandCapture, draft: ApprovalRequestDraft, currentPolicy: XPCPeerPolicy,
                             now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                             checkCancellation: () throws -> Void = {}) throws -> IssuedRequestPayload {
        try admitProbedCommand(command, draft: draft, expression: currentPolicy.requirement, userID: currentPolicy.expectedUserID,
            auditSessionID: currentPolicy.expectedAuditSessionID, now: now, receiptTimeMs: receiptTimeMs, checkCancellation: checkCancellation)
    }

    /// Shares the public transfer path with fixtures that provide a local caller requirement.
    func admitProbedCommand(_ command: RetainedCommandCapture, draft: ApprovalRequestDraft, expression: String,
                            userID: uid_t, auditSessionID: au_asid_t?, now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                            checkCancellation: () throws -> Void = {}) throws -> IssuedRequestPayload {
        lock.lock()
        defer { lock.unlock() }
        let requests: ApprovalRequestCoordinator
        do {
            guard lock.depth == 1 else { throw JournalDatabaseError.transactionActive }
            requests = try commandAdmissionOwner()
        }
        catch { command.closeIfUnclaimed(); throw error }
        requestOperationActive = true
        defer { requestOperationActive = false }
        do {
            return try requests.admitCommand(command, draft: draft, expression: expression, userID: userID,
                auditSessionID: auditSessionID, now: now, receiptTimeMs: receiptTimeMs, checkCancellation: checkCancellation,
                filesystemProof: {
                    try command.recheck(expression: expression, userID: userID, auditSessionID: auditSessionID,
                        checkCancellation: checkCancellation, filesystemChecked: true)
                    let proof = try proveAdmissionFilesystem(command, userID: userID, checkCancellation: checkCancellation)
                    guard self.requests === requests, !updatePolicyOperationActive else { throw ApprovalCoordinatorError.unavailable }
                    return proof
                })
        } catch {
            if database.retired { retireRequests() }
            throw (error as? CommandAdmissionCallbackFailure)?.underlying ?? error
        }
    }

    /// Serialized fixture seam. Aliases only observe resource cleanup; production uses the exclusive transfer above.
    func admitCommand(_ command: RetainedCommandCapture, draft: ApprovalRequestDraft, expression: String,
                      userID: uid_t, auditSessionID: au_asid_t?, now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                      checkCancellation: () throws -> Void = {}) throws -> IssuedRequestPayload {
        try lock.withLock {
            let requests: ApprovalRequestCoordinator
            do { requests = try commandAdmissionOwner() }
            catch { command.closeIfUnclaimed(); throw error }
            requestOperationActive = true
            defer { requestOperationActive = false }
            return try withStorageFailureCleanup {
                try requests.admitCommand(command, draft: draft, expression: expression, userID: userID,
                    auditSessionID: auditSessionID, now: now, receiptTimeMs: receiptTimeMs, checkCancellation: checkCancellation)
            }
        }
    }

    private func commandAdmissionOwner() throws -> ApprovalRequestCoordinator {
        try requireNoRequestOperation()
        try withStorageFailureCleanup { try database.read { _ in () } }
        guard let requests else { throw ApprovalCoordinatorError.unavailable }
        return requests
    }

    /// Authenticates the original packet before starting a separate filesystem probe.
    /// Both callbacks are trusted host code. Resolve current elevation policy and lifecycle state without external actions or reentry.
    /// The draft callback receives immutable capture values. Incoming claims cannot select an elevation policy.
    public func admitCommandAttempt(_ attempt: sending RetainedCommandAdmissionAttempt,
                                    resolve: (CommandSubmission) throws -> CommandAdmissionResolution,
                                    draft: (CommandCapture) throws -> ApprovalRequestDraft,
                                    now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                                    checkCancellation: @escaping @Sendable () throws -> Void = {}) throws -> IssuedRequestPayload {
        try admitCommandAttempt(attempt, resolve: resolve, draft: draft, validateCapture: { _ in },
            now: now, receiptTimeMs: receiptTimeMs, checkCancellation: checkCancellation)
    }

    func admitCommandAttempt(_ attempt: sending RetainedCommandAdmissionAttempt,
                             resolve: (CommandSubmission) throws -> CommandAdmissionResolution,
                             draft: (CommandCapture) throws -> ApprovalRequestDraft,
                             validateCapture: (CommandCapture) throws -> Void,
                             now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                             checkCancellation: @escaping @Sendable () throws -> Void) throws -> IssuedRequestPayload {
        try handleCommandAttempt(attempt, resolve: resolve, draft: draft, validateCapture: validateCapture, now: now, receiptTimeMs: receiptTimeMs,
            checkCancellation: checkCancellation, validateSelf: { tx in
                guard geteuid() == 0 else { throw JournalLeaseError.rootRequired }
                try AuthoritySelfValidation.validate(transaction: tx)
            }) { snapshot, userID, auditSessionID in
                guard let entry = snapshot.policy.entries.first(where: { $0.role == .commandFrontend }), entry.active,
                      entry.installedGeneration >= entry.minimumGeneration else { throw CommandSessionRegistryError.invalidCodePolicy }
                let policy = try XPCPeerPolicy(teamID: entry.teamID, componentIdentifier: entry.identifier,
                    approvedCodeDirectoryHashes: [entry.codeDirectoryHash], expectedUserID: userID, expectedAuditSessionID: auditSessionID)
                return policy.requirement
            }
    }

    /// Internal fixture identity seam. Production validates the actual Root role and current release frontend policy.
    func admitCommandAttempt(_ attempt: RetainedCommandAdmissionAttempt, expression: String,
                             resolve: (CommandSubmission) throws -> CommandAdmissionResolution,
                             draft: (CommandCapture) throws -> ApprovalRequestDraft,
                             validateCapture: (CommandCapture) throws -> Void = { _ in },
                             now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                             checkCancellation: @escaping @Sendable () throws -> Void = {}) throws -> IssuedRequestPayload {
        try handleCommandAttempt(attempt, resolve: resolve, draft: draft, validateCapture: validateCapture, now: now, receiptTimeMs: receiptTimeMs,
            checkCancellation: checkCancellation, validateSelf: { _ in }) { _, _, _ in expression }
    }

    private func handleCommandAttempt(_ attempt: RetainedCommandAdmissionAttempt,
                                      resolve: (CommandSubmission) throws -> CommandAdmissionResolution,
                                      draft: (CommandCapture) throws -> ApprovalRequestDraft,
                                      validateCapture: (CommandCapture) throws -> Void,
                                      now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                                      checkCancellation: @escaping @Sendable () throws -> Void,
                                      validateSelf: @Sendable (JournalTransaction) throws -> Void,
                                      expression: (AuthorityCodePolicySnapshot, uid_t, au_asid_t?) throws -> String) throws -> IssuedRequestPayload {
        lock.lock(); defer { lock.unlock() }
        do {
            try requireNoRequestOperation()
            guard lock.depth == 1 else { throw JournalDatabaseError.transactionActive }
        }
        catch { attempt.closeIfUnclaimed(); throw error }
        try attempt.claimForOwner()
        let profile = attempt.profile, submission = attempt.submission.binding
        let userID = attempt.userID, auditSessionID = attempt.auditSessionID
        let peerExpression: String
        let initialPolicy: AuthorityCodePolicySnapshot
        func currentPolicy() throws -> AuthorityCodePolicySnapshot {
            try validatedRead { tx in
                try validateSelf(tx)
                let trust = try tx.approvalTrustSnapshot()
                guard trust.macID == profile.macID, trust.accountID == profile.accountID else { throw JournalDatabaseError.wrongScope }
                guard let policy = try tx.codePolicy() else { throw CommandSessionRegistryError.invalidCodePolicy }
                return policy
            }
        }
        do {
            initialPolicy = try currentPolicy()
            peerExpression = try expression(initialPolicy, userID, auditSessionID)
            try attempt.recheck(expression: peerExpression)
        } catch {
            try? attempt.send(.uncertain(.storageFailure)); attempt.close(); throw error
        }
        requestOperationActive = true
        defer { requestOperationActive = false }
        do { try checkCancellation() }
        catch { try? attempt.send(.uncertain(.admissionRejected)); attempt.close(); throw error }
        guard let admissionOwner = requests else {
            try? attempt.send(commandRefusal(profile: profile, submission: submission, reason: .authorityStarting))
            attempt.close(); throw CommandAdmissionControllerError.refused(.authorityStarting)
        }
        let admission: UpdateAdmissionLease?
        do { admission = try admissionOwner.acquireUpdateAdmission() }
        catch {
            let reason: CommandAdmissionRejectionReason? = error as? UpdateAdmissionBarrierError == .busy ? .updateWaiting : nil
            try? attempt.send(commandRefusal(profile: profile, submission: submission, reason: reason))
            attempt.close()
            if let reason { throw CommandAdmissionControllerError.refused(reason) }
            throw error
        }
        defer { admission?.close() }
        let resolution: CommandAdmissionResolution
        do { resolution = try resolve(attempt.submission) }
        catch { try? attempt.send(.uncertain(.admissionRejected)); attempt.close(); throw error }
        let context: CommandAdmissionCaptureContext
        switch resolution {
        case .capture(let value): context = value
        case .refuse(let reason):
            try? attempt.send(commandRefusal(profile: profile, submission: submission, reason: reason))
            attempt.close(); throw CommandAdmissionControllerError.refused(reason)
        }
        let executablePath = attempt.submission.executablePath
        let directoryPath = attempt.submission.directoryPath
        let filesystemCaller = attempt.filesystemCaller
        func requireCurrentOwner() throws {
            guard requests === admissionOwner, !updatePolicyOperationActive,
                  try currentPolicy() == initialPolicy else { throw CommandExecutionError.policyChanged }
            try admission?.validate()
            try checkCancellation()
        }
        let command: RetainedCommandCapture
        do {
            let probe = try commandFilesystem.start(.admission(userID)) { deadline, checkProbe in
                try CommandFilesystemCapture(executablePath: executablePath, directoryPath: directoryPath, deadline: deadline,
                    caller: filesystemCaller, checkProbe: checkProbe)
            }
            let filesystem = try awaitCommandFilesystem(probe, checkCancellation: {
                do { try checkCancellation() }
                catch { throw CommandAdmissionCallbackFailure(underlying: error) }
            })
            try requireCurrentOwner()
            try attempt.recheck(expression: peerExpression)
            command = try attempt.assemble(context: context, expression: peerExpression, userID: userID,
                auditSessionID: auditSessionID, checkCancellation: {
                    do { try checkCancellation() }
                    catch { throw CommandAdmissionCallbackFailure(underlying: error) }
                }, capturedFilesystem: filesystem)
        } catch {
            let callback = error as? CommandAdmissionCallbackFailure
            let rejection = callback == nil ? Self.commandCaptureRefusal(error) : nil
            let outcome = commandRefusal(profile: profile, submission: submission, reason: rejection)
            try? attempt.send(outcome); attempt.close()
            throw callback?.underlying ?? error
        }
        attempt.close()
        let requestDraft: ApprovalRequestDraft
        let provedFilesystem: CommandFilesystemCapture.MetadataProof
        var filesystemRefusal: CommandAdmissionRejectionReason?
        func verifyFilesystem() throws -> CommandFilesystemCapture.MetadataProof {
            do {
                return try proveAdmissionFilesystem(command, userID: userID, checkCancellation: checkCancellation)
            } catch {
                filesystemRefusal = Self.commandCaptureRefusal(error)
                throw (error as? CommandAdmissionCallbackFailure)?.underlying ?? error
            }
        }
        do {
            requestDraft = try draft(command.capture)
            provedFilesystem = try verifyFilesystem()
            try requireCurrentOwner()
            try validateCapture(command.capture)
        }
        catch {
            let payload = CommandAdmissionResultPayload(profile: profile, submission: submission,
                submissionDigest: command.submissionDigest,
                outcome: commandRefusal(profile: profile, submission: submission, reason: filesystemRefusal))
            try? command.sendAdmissionReply(payload.canonicalBytes); command.close(); throw error
        }
        guard let requests else { command.close(); throw ApprovalCoordinatorError.unavailable }
        do {
            return try requests.admitCommand(command, draft: requestDraft, expression: peerExpression,
                userID: userID, auditSessionID: auditSessionID, now: now,
                receiptTimeMs: receiptTimeMs, checkCancellation: checkCancellation, filesystemProof: { provedFilesystem })
        } catch {
            if database.retired { retireRequests() }
            throw error
        }
    }

    private func proveAdmissionFilesystem(_ command: RetainedCommandCapture, userID: uid_t,
                                         checkCancellation: () throws -> Void) throws -> CommandFilesystemCapture.MetadataProof {
        let check = try command.makeFilesystemRecheck()
        let probe = try commandFilesystem.start(.admission(userID)) { deadline, checkProbe in
            try check.run(deadline: deadline, checkProbe: checkProbe)
        }
        return try awaitCommandFilesystem(probe, checkCancellation: {
            do { try checkCancellation() }
            catch { throw CommandAdmissionCallbackFailure(underlying: error) }
        })
    }

    /// Apply only to actual capture failures. Callback failures never enter this classifier.
    static func commandCaptureRefusal(_ error: Error) -> CommandAdmissionRejectionReason? {
        switch error {
        case CommandFilesystemCaptureError.invalidPath, CommandFilesystemCaptureError.invalidExecutable,
             CommandFilesystemCaptureError.invalidDirectory, CommandFilesystemCaptureError.changed: return .invalidRequest
        case CommandFilesystemCaptureError.timedOut, CommandFilesystemProbeError.atCapacity,
             CommandFilesystemProbeError.expired: return .capacityExceeded
        case CommandFilesystemCaptureError.system(let code) where [ENOENT, ENOTDIR, ELOOP, ENAMETOOLONG, EACCES, EPERM].contains(code):
            return .invalidRequest
        default: return nil
        }
    }

    func commandDescriptorRefusal(profile: CommandHandshakeProfile, submission: CapturedSubmission,
                                  reason: CommandAdmissionRejectionReason) -> CommandAdmissionOutcome {
        lock.withLock {
            guard !requestOperationActive, !updatePolicyOperationActive else { return .uncertain(.admissionRejected) }
            return commandRefusal(profile: profile, submission: submission, reason: reason)
        }
    }

    private func commandRefusal(profile: CommandHandshakeProfile, submission: CapturedSubmission,
                                reason: CommandAdmissionRejectionReason?) -> CommandAdmissionOutcome {
        guard let reason else { return .uncertain(.admissionRejected) }
        guard requests?.retainsCommandSubmission(submission) != true else { return .uncertain(.duplicateSubmission) }
        let requestEpoch = requests?.commandAdmissionEpoch
        do {
            let reserved = try validatedRead { tx in
                let trust = try tx.approvalTrustSnapshot()
                guard trust.macID == profile.macID, trust.accountID == profile.accountID else { throw JournalDatabaseError.wrongScope }
                if let requestEpoch, try tx.epoch(requestEpoch) == nil { throw AuditJournalError.unavailableEpoch }
                return try tx.commandSubmissionReserved(submission)
            }
            guard !reserved else { return .uncertain(.duplicateSubmission) }
            let retry: CommandAdmissionRetryClass
            switch reason {
            case .updateInstalling: retry = .updateInstalling
            case .authorityStarting: retry = .authorityStarting
            case .updateWaiting: retry = .updateWaiting
            case .storageUnavailable: retry = .storageUnavailable
            default: retry = .never
            }
            return .notAdmitted(reason, retry)
        } catch { return .uncertain(.storageFailure) }
    }

    /// Keeps policy and recipient validation under the same lock as request work.
    func withValidatedRequests<Value: Sendable>(validate: @Sendable (JournalTransaction) throws -> Void,
                                               body: @Sendable (ApprovalRequestCoordinator) throws -> Value) throws -> Value {
        try lock.withLock {
            try read(validate)
            return try withRequests(body)
        }
    }

    private func requireNoRequestOperation() throws {
        guard !requestOperationActive, !updatePolicyOperationActive else { throw JournalDatabaseError.transactionActive }
    }

    public func read<Value: Sendable>(_ body: @Sendable (JournalTransaction) throws -> Value) throws -> Value {
        try lock.withLock {
            try requireNoRequestOperation()
            return try validatedRead(body)
        }
    }

    /// Verify and retain an advisory under the same owner lock as enrollment changes.
    func retainPhoneRepairNotice(_ notice: PhoneRepairNoticeFrame, binding: AuthorityPeerBinding,
                                 validateTransport: @Sendable (JournalTransaction) throws -> Void) throws -> Bool {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !updateHealthOnly, !updateCompletionOnly, notice.scope == binding.scope else { return false }
            let decisionKey = try validatedRead { tx -> Data? in
                try validateTransport(tx)
                try tx.requireDirectApprovalBinding(binding)
                return try tx.approvalEnrollments().first(where: {
                    $0.approval.active && $0.approval.phoneID == binding.scope.phoneID && $0.epoch == binding.scope.enrollmentEpoch
                })?.repairNoticeDecisionKey
            }
            guard let decisionKey, try notice.verify(decisionPublicKey: decisionKey) else { return false }
            try withStorageFailureCleanup { try database.retainPhoneRepairNotice(notice, decisionKey: decisionKey) }
            return true
        }
    }

    /// Reads paired update health state before request startup. The native owner must separately verify code and closed admission.
    func readForUpdateHealth<Value: Sendable>(_ body: @Sendable (JournalTransaction) throws -> Value) throws -> Value {
        try lock.withLock {
            try requireNoRequestOperation()
            guard storage != nil, requests == nil, !requestStartupAttempted,
                  commandExecutions.isEmpty, !commandExchanges.hasActive else { throw JournalDatabaseError.unavailable }
            return try validatedRead(body)
        }
    }

    enum MachineUpdatePolicyCommitStage: Sendable, Equatable { case beforeCommit, inTransaction, afterMutation, afterCommit }

    struct MachineUpdatePolicyCommitReceipt: Equatable, Sendable {
        let source: MachineUpdatePolicyBoundary
        let policy: AuthorityCodePolicySnapshot
        let checkpoint: ContinuityCheckpoint
        fileprivate init(source: MachineUpdatePolicyBoundary, policy: AuthorityCodePolicySnapshot,
                         checkpoint: ContinuityCheckpoint) {
            self.source = source; self.policy = policy; self.checkpoint = checkpoint
        }
    }

    /// Writes only the exact retained completion policy and only with the acknowledged, one-use marker.
    /// The verifier checks placement and health without reentering this journal or changing external state.
    func commitMachineUpdateCompletionPolicy(_ permit: PreparationIntentStore.PolicyWritePermit,
        scope: PreparationIntentStore.CompletionSnapshotScope, candidate: SignedReleaseEvidence,
        verifyNative: (MachineUpdatePolicyCommitStage) throws -> Void) throws -> MachineUpdatePolicyCommitReceipt {
        try lock.withLock {
            try requireNoRequestOperation()
            guard updateCompletionOnly, !retainedSetupPolicyOnly, let storage, requests == nil, !requestStartupAttempted,
                  commandExecutions.isEmpty, !commandExchanges.hasActive else { throw JournalDatabaseError.readOnly }
            let record = try permit.consume(in: scope)
            try record.requireSnapshot(scope.read().restart, candidate: candidate)
            let source = try validatedMachineUpdatePolicyBoundary(storage)
            try record.requireSource(source)
            let plan = try MachineUpdatePolicyPlan(source: source.policy, candidate: candidate)
            let target = plan.completionPolicy
            guard try target.bytes == record.completionPolicy else { throw PreparationStoreError.staleRevision }
            updatePolicyOperationActive = true
            defer { updatePolicyOperationActive = false }
            func verify(_ stage: MachineUpdatePolicyCommitStage) throws {
                guard try scope.read().intent == permit.archive else { throw PreparationStoreError.staleRevision }
                try verifyNative(stage)
                guard try scope.read().intent == permit.archive else { throw PreparationStoreError.staleRevision }
            }
            let expected = try ContinuityState(committed: source.checkpoint, pending: nil, recoveryRequired: false)
            try verify(.beforeCommit)
            guard try storage.continuity.read() == expected else { throw JournalDatabaseError.unavailable }
            if source.policy.policy != target {
                let writer = CheckpointedJournal(journal: storage.journal, continuity: storage.continuity)
                _ = try writer.write(epoch: source.checkpoint.journalEpoch, recoverRejectedBody: true) { transaction in
                    guard try transaction.codePolicy() == source.policy,
                          try storage.continuity.read() == expected else { throw AuthorityCodePolicyError.staleRevision }
                    try verify(.inTransaction)
                    let value = try transaction.installCodePolicy(target, expectedRevision: source.policy.revision)
                    try verify(.afterMutation)
                    return value
                }
            }
            let current = try validatedMachineUpdatePolicyBoundary(storage)
            try verify(.afterCommit)
            guard try validatedMachineUpdatePolicyBoundary(storage) == current else { throw AuthorityCodePolicyError.staleRevision }
            let receipt = MachineUpdatePolicyCommitReceipt(source: source, policy: current.policy, checkpoint: current.checkpoint)
            _ = try record.recording(receipt)
            return receipt
        }
    }

    /// Internal startup hook. No production caller uses it before the complete P03c sequence.
    func commitRetainedSetupStartupPolicy(source: MachineUpdateRetainedSetupActivationSource,
        use: PreparationIntentStore.RetainedSetupPolicyWriteReceipt.Use, candidate: SignedReleaseEvidence,
        verifyExternal: (MachineUpdatePolicyCommitStage) throws -> Void) throws -> MachineUpdatePolicyCommitReceipt {
        try lock.withLock {
            try requireNoRequestOperation()
            guard updateCompletionOnly, retainedSetupPolicyOnly, let storage, requests == nil, !requestStartupAttempted,
                  commandExecutions.isEmpty, !commandExchanges.hasActive else { throw JournalDatabaseError.readOnly }
            try use.validate(); try use.intent.requireSource(source)
            guard use.intent.phase == .writing, let initial = source.runtime.setup.account?.initialization,
                  initial.complete, let initialCheckpoint = initial.checkpoint else { throw AuthorityInitializationError.invalidBoundary }
            try storage.journal.requireInitializationPath(initial.journalPath)
            try storage.continuity.requireInitializationScope(path: initial.continuityPath, mac: initial.macID, account: initial.accountID)
            guard try storage.journal.initialAuthorityCheckpoint(initial: initial.initialAuthority,
                databasePath: initial.journalPath) == initialCheckpoint else { throw AuthorityInitializationError.invalidBoundary }
            let original = try validatedMachineUpdatePolicyBoundary(storage)
            guard original == source.accountPolicy, original.checkpoint == initialCheckpoint else { throw PreparationStoreError.staleRevision }
            let target = try MachineUpdatePolicyPlan(source: original.policy, candidate: candidate).startupPolicy
            guard try target.bytes == use.intent.startupPolicy else { throw PreparationStoreError.staleRevision }
            try use.verifyCurrentMarker(candidate: candidate); try use.claimJournalWrite()
            updatePolicyOperationActive = true; defer { updatePolicyOperationActive = false }
            func verify(_ stage: MachineUpdatePolicyCommitStage) throws {
                try use.validate(); try use.verifyCurrentMarker(candidate: candidate)
                try verifyExternal(stage)
                try use.verifyCurrentMarker(candidate: candidate); try use.validate()
            }
            let expected = try ContinuityState(committed: original.checkpoint, pending: nil, recoveryRequired: false)
            try verify(.beforeCommit)
            guard try storage.continuity.read() == expected else { throw JournalDatabaseError.unavailable }
            if original.policy.policy != target {
                let writer = CheckpointedJournal(journal: storage.journal, continuity: storage.continuity)
                _ = try writer.write(epoch: original.checkpoint.journalEpoch, recoverRejectedBody: true) { transaction in
                    guard try transaction.codePolicy() == original.policy,
                          try storage.continuity.read() == expected else { throw AuthorityCodePolicyError.staleRevision }
                    try verify(.inTransaction)
                    let value = try transaction.installCodePolicy(target, expectedRevision: original.policy.revision)
                    try verify(.afterMutation); return value
                }
            }
            let current = try validatedMachineUpdatePolicyBoundary(storage)
            try verify(.afterCommit)
            guard try validatedMachineUpdatePolicyBoundary(storage) == current else { throw AuthorityCodePolicyError.staleRevision }
            let receipt = MachineUpdatePolicyCommitReceipt(source: original, policy: current.policy, checkpoint: current.checkpoint)
            _ = try use.intent.recording(receipt); return receipt
        }
    }

    /// The verified writer lends one attempt to this journal and thread.
    final class RetainedCompletionFloorPermit {
        private enum State { case available, attempting, consumed }

        private weak var journal: AuthorityJournal?
        private let process = getpid(), thread = pthread_self()
        private let allowsWrite: Bool
        private var state = State.available
        fileprivate let expected: MachineUpdateRetainedSetupCompletionSnapshot
        fileprivate let writing: MachineUpdateRetainedSetupCompletionIntentRecord
        fileprivate let candidate: SignedReleaseEvidence
        private let readMarker: () throws -> MachineUpdateRetainedSetupCompletionSnapshot

        fileprivate init(journal: AuthorityJournal, expected: MachineUpdateRetainedSetupCompletionSnapshot,
            writing: MachineUpdateRetainedSetupCompletionIntentRecord, candidate: SignedReleaseEvidence,
            allowsWrite: Bool, readMarker: @escaping () throws -> MachineUpdateRetainedSetupCompletionSnapshot) {
            self.journal = journal; self.expected = expected; self.writing = writing
            self.candidate = candidate; self.allowsWrite = allowsWrite; self.readMarker = readMarker
        }

        fileprivate func verify(in owner: AuthorityJournal) throws {
            guard journal === owner, getpid() == process, pthread_equal(pthread_self(), thread) != 0 else {
                throw JournalLeaseError.invalidated
            }
            try readMarker().requireSame(as: expected)
        }

        fileprivate func beginAttempt() throws {
            guard allowsWrite, state == .available else { throw JournalLeaseError.invalidated }
            state = .attempting
        }

        fileprivate func acceptReadback() { state = .consumed }
        fileprivate func expire() { journal = nil }
    }

    #if DEBUG
    typealias OwnedRetainedCompletionFloorPermit = RetainedCompletionFloorPermit

    func withOwnedRetainedCompletionFloorPermit<Value>(expected: MachineUpdateRetainedSetupCompletionSnapshot,
        sessionIdentity: RetainedSetupProcessIdentity, candidate: SignedReleaseEvidence, allowsWrite: Bool,
        readMarker: @escaping () throws -> MachineUpdateRetainedSetupCompletionSnapshot,
        _ body: (OwnedRetainedCompletionFloorPermit) throws -> Value) throws -> Value {
        try RuntimeMaintenanceOwnedControl.require()
        return try withRetainedCompletionFloorPermit(expected: expected, sessionIdentity: sessionIdentity,
            candidate: candidate, allowsWrite: allowsWrite, readMarker: readMarker, body)
    }

    func applyRetainedSetupCompletionFloorOwned(_ permit: OwnedRetainedCompletionFloorPermit,
        verifyFixture: (MachineUpdatePolicyCommitStage) throws -> Void = { _ in }) throws -> MachineUpdatePolicyCommitReceipt {
        try RuntimeMaintenanceOwnedControl.require()
        return try applyRetainedSetupCompletionFloor(permit, verifyCurrent: verifyFixture)
    }
    #endif

    func applyRetainedSetupCompletionFloorNative(expected: MachineUpdateRetainedSetupCompletionSnapshot,
        sessionIdentity: RetainedSetupProcessIdentity, candidate: SignedReleaseEvidence,
        readMarker: @escaping () throws -> MachineUpdateRetainedSetupCompletionSnapshot,
        verifyInvocation: () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try MachineUpdateRetainedSetupCompletionStorage.requireWriterFormats(candidate,
            schema: expected.activation.runtime.setup.source.actual.schemaVersion)
        try verifyInvocation()
        _ = try withRetainedCompletionFloorPermit(expected: expected, sessionIdentity: sessionIdentity,
            candidate: candidate, allowsWrite: true, readMarker: readMarker) { permit in
            try applyRetainedSetupCompletionFloor(permit) { _ in try verifyInvocation() }
        }
        try verifyInvocation()
    }

    private func withRetainedCompletionFloorPermit<Value>(expected: MachineUpdateRetainedSetupCompletionSnapshot,
        sessionIdentity: RetainedSetupProcessIdentity, candidate: SignedReleaseEvidence, allowsWrite: Bool,
        readMarker: @escaping () throws -> MachineUpdateRetainedSetupCompletionSnapshot,
        _ body: (RetainedCompletionFloorPermit) throws -> Value) throws -> Value {
        guard let writing = expected.intent, writing.phase == .writing,
              writing.formatVersion == MachineUpdateRetainedSetupCompletionIntentRecord.incarnationFormatVersion,
              writing.writingIncarnation == sessionIdentity else { throw PreparationStoreError.invalidTransition }
        try MachineUpdateRetainedSetupCompletionStorage.requireCarriedFormats(candidate,
            schema: expected.activation.runtime.setup.source.actual.schemaVersion, recordVersions: [writing.formatVersion])
        try writing.requireSnapshot(expected.activation, candidate: candidate)
        let permit = RetainedCompletionFloorPermit(journal: self, expected: expected, writing: writing,
            candidate: candidate, allowsWrite: allowsWrite, readMarker: readMarker)
        defer { permit.expire() }
        try permit.verify(in: self)
        return try body(permit)
    }

    /// Advances only the exact startup pair. The persisted pair also supplies the receipt after a lost response.
    private func applyRetainedSetupCompletionFloor(_ permit: RetainedCompletionFloorPermit,
        verifyCurrent: (MachineUpdatePolicyCommitStage) throws -> Void) throws -> MachineUpdatePolicyCommitReceipt {
        try lock.withLock {
            try requireNoRequestOperation()
            guard updateCompletionOnly, !retainedSetupPolicyOnly, let storage, requests == nil, !requestStartupAttempted,
                  commandExecutions.isEmpty, !commandExchanges.hasActive else { throw JournalDatabaseError.readOnly }
            let writing = permit.writing
            guard let initial = permit.expected.activation.runtime.setup.account?.initialization, initial.complete,
                  let policy = writing.startupIntent.committedPolicy,
                  let checkpoint = writing.startupIntent.committedCheckpoint else { throw AuthorityInitializationError.invalidBoundary }
            try storage.journal.requireInitializationPath(initial.journalPath)
            try storage.continuity.requireInitializationScope(path: initial.continuityPath,
                mac: initial.macID, account: initial.accountID)
            let source = try MachineUpdatePolicyBoundary(macID: initial.macID, accountID: initial.accountID,
                policy: policy.snapshot(), checkpoint: ContinuityCheckpoint.decode(checkpoint))
            try writing.requireSource(source)
            let target = try writing.completionPlan(candidate: permit.candidate).completionPolicy

            updatePolicyOperationActive = true
            defer { updatePolicyOperationActive = false }
            func verify(_ stage: MachineUpdatePolicyCommitStage) throws {
                try permit.verify(in: self)
                try verifyCurrent(stage)
                try permit.verify(in: self)
            }

            try permit.verify(in: self)
            let before = try validatedMachineUpdatePolicyBoundary(storage)
            if case .sourceUnchanged = try writing.reconciling(before) {
                guard before == source else { throw PreparationStoreError.staleRevision }
                try permit.beginAttempt()
                let expected = try ContinuityState(committed: source.checkpoint, pending: nil, recoveryRequired: false)
                try verify(.beforeCommit)
                guard try storage.continuity.read() == expected else { throw JournalDatabaseError.unavailable }
                let writer = CheckpointedJournal(journal: storage.journal, continuity: storage.continuity)
                _ = try writer.write(epoch: source.checkpoint.journalEpoch, recoverRejectedBody: true) { transaction in
                    guard try transaction.codePolicy() == source.policy,
                          try storage.continuity.read() == expected else { throw AuthorityCodePolicyError.staleRevision }
                    try verify(.inTransaction)
                    let updated = try transaction.installCodePolicy(target, expectedRevision: source.policy.revision)
                    try verify(.afterMutation)
                    return updated
                }
            }

            let current = try validatedMachineUpdatePolicyBoundary(storage)
            try verify(.afterCommit)
            guard try validatedMachineUpdatePolicyBoundary(storage) == current,
                  case .recorded(let proposal) = try writing.reconciling(current) else {
                throw PreparationStoreError.staleRevision
            }
            try proposal.requireRecorded(current)
            let receipt = MachineUpdatePolicyCommitReceipt(source: source, policy: current.policy, checkpoint: current.checkpoint)
            _ = try writing.recording(receipt)
            try permit.verify(in: self)
            permit.acceptReadback()
            return receipt
        }
    }

    /// Retained facts from the running Authority. This value grants no write or publication authority.
    struct MachineUpdatePolicyBoundary: Equatable, Sendable {
        let macID: Data
        let accountID: Data
        let policy: AuthorityCodePolicySnapshot
        let checkpoint: ContinuityCheckpoint
    }

    func captureMachineUpdateInstalledReadinessBoundary() throws -> MachineUpdatePolicyBoundary {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !updateHealthOnly, !updateCompletionOnly, let storage,
                  !storage.journal.readOnlyForCutover, !storage.continuity.readOnlyForCutover,
                  requestStartupAttempted, requests != nil,
                  commandExecutions.isEmpty, !commandExchanges.hasActive else {
                throw JournalDatabaseError.unavailable
            }
            return try validatedMachineUpdatePolicyBoundary(storage)
        }
    }

    /// Captures policy and checkpoint facts from an existing read-only pair without starting recovery.
    func captureMachineUpdatePolicyBoundaryForRecoveryRead() throws -> MachineUpdatePolicyBoundary {
        try lock.withLock {
            try requireNoRequestOperation()
            guard updateHealthOnly, let storage,
                  storage.journal.readOnlyForCutover, storage.continuity.readOnlyForCutover,
                  requests == nil, !requestStartupAttempted, commandExecutions.isEmpty,
                  !commandExchanges.hasActive else { throw JournalDatabaseError.readOnly }
            return try validatedMachineUpdatePolicyBoundary(storage)
        }
    }

    /// Reads the retained policy from the original journal and continuity paths.
    func captureRetainedSetupPolicyBoundary(expected: AuthorityInitializationIntent) throws -> MachineUpdatePolicyBoundary {
        try lock.withLock {
            guard let storage, expected.complete else { throw AuthorityInitializationError.invalidBoundary }
            try storage.journal.requireInitializationPath(expected.journalPath)
            try storage.continuity.requireInitializationScope(path: expected.continuityPath,
                mac: expected.macID, account: expected.accountID)
            let current = try captureMachineUpdatePolicyBoundaryForRecoveryRead()
            guard current.macID == expected.macID, current.accountID == expected.accountID else {
                throw AuthorityInitializationError.invalidBoundary
            }
            return current
        }
    }

    /// Verifies the original initialization and untouched journal pair before retained Setup can select a policy.
    func captureUnactivatedSetupPolicySource(expected: AuthorityInitializationIntent) throws -> MachineUpdatePolicyBoundary {
        try lock.withLock {
            let before = try captureMachineUpdatePolicyBoundaryForRecoveryRead()
            guard let storage, expected.complete, let checkpoint = expected.checkpoint,
                  before.macID == expected.macID, before.accountID == expected.accountID,
                  before.checkpoint == checkpoint else { throw AuthorityInitializationError.invalidBoundary }
            try storage.continuity.requireInitializationScope(path: expected.continuityPath,
                mac: expected.macID, account: expected.accountID)
            guard try storage.journal.initialAuthorityCheckpoint(initial: expected.initialAuthority,
                databasePath: expected.journalPath) == checkpoint,
                  try captureMachineUpdatePolicyBoundaryForRecoveryRead() == before else {
                throw AuthorityInitializationError.invalidBoundary
            }
            return before
        }
    }

    private func validatedMachineUpdatePolicyBoundary(_ storage: AuthorityStorage) throws -> MachineUpdatePolicyBoundary {
        let before = try storage.continuity.read()
        let value = try validatedRead { transaction in
            guard let policy = try transaction.codePolicy() else { throw AuthoritySelfValidationError.unconfigured }
            guard let epoch = try transaction.epoch(before.committed.journalEpoch) else { throw JournalDatabaseError.unavailable }
            return (policy, epoch.descriptor.macID, epoch.descriptor.accountID)
        }
        guard !before.recoveryRequired, before.pending == nil, try storage.continuity.read() == before else {
            throw JournalDatabaseError.unavailable
        }
        return .init(macID: value.1, accountID: value.2, policy: value.0, checkpoint: before.committed)
    }

    private func requireMachineUpdateInstalledGatewayReadiness(_ proof: MachineUpdateConsumerHealthProof,
        gateway: MachineUpdateAuthorityReadinessGateway) throws {
        try lock.withLock {
            let before = try captureMachineUpdateInstalledReadinessBoundary()
            let expected = gateway.requirement
            guard before.macID == expected.binding.macID, before.accountID == expected.binding.accountID,
                  before.policy.policy.entries.first(where: { $0.role == .notificationGateway && $0.active }) == expected.code else {
                throw RuntimePreparationError.changedScope
            }
            try expected.binding.requireCompletionPolicy(before.policy.policy)
            try validatedRead {
                try MachineUpdateGatewayHealthReconciliation.requireCurrent(proof, expected: expected,
                    registration: gateway.registration, transaction: $0)
            }
            guard try captureMachineUpdateInstalledReadinessBoundary() == before else {
                throw RuntimePreparationError.changedScope
            }
        }
    }

    /// The native caller supplies the admitted request, protected role selection, and existing signer.
    func answerMachineUpdateInstalledReadiness(_ request: MachineUpdateConsumerHealthRequest,
        expected: MachineUpdateRestartHealthPlan.Requirement, macID: Data, accountID: Data, keyPublicKey: Data,
        gateway: MachineUpdateAuthorityReadinessGateway?, now: AuthorityMoment,
        verifyCurrent: @Sendable () throws -> Void, sign: @Sendable (Data) throws -> Data) throws -> Data {
        try MachineUpdateLiveAuthorityProof.answer(request, expected: expected, macID: macID, accountID: accountID,
            keyPublicKey: keyPublicKey, gateway: gateway, now: now,
            reconcileGateway: { try self.requireMachineUpdateInstalledGatewayReadiness($0, gateway: $1) },
            capture: captureMachineUpdateInstalledReadinessBoundary, verifyCurrent: verifyCurrent, sign: sign)
    }

    /// Internal reads remain under the journal lock. They do not clear the request reentry guard.
    private func validatedRead<Value: Sendable>(_ body: @Sendable (JournalTransaction) throws -> Value) throws -> Value {
        return try withStorageFailureCleanup {
            if let storage {
                let checkpoint: ContinuityState
                do {
                    checkpoint = try storage.continuity.read()
                    guard !checkpoint.recoveryRequired, checkpoint.pending == nil else { throw JournalDatabaseError.unavailable }
                } catch {
                    retireAfterValidationFailure(error, continuity: storage.continuity)
                    throw error
                }
                return try database.read { transaction in
                    do {
                        let actual = try CheckpointedJournal.checkpoint(transaction: transaction,
                            epoch: checkpoint.committed.journalEpoch, generation: checkpoint.committed.generation,
                            authorityGeneration: checkpoint.committed.authorityGeneration)
                        guard actual == checkpoint.committed else { throw JournalDatabaseError.unavailable }
                    } catch {
                        retireAfterValidationFailure(error, continuity: storage.continuity)
                        throw error
                    }
                    return try body(transaction)
                }
            }
            return try database.read(body)
        }
    }

    public func write<Value: Sendable>(_ body: @Sendable (JournalTransaction) throws -> Value) throws -> Value {
        try lock.withLock {
            try requireNoRequestOperation()
            guard storage == nil else { throw JournalDatabaseError.readOnly }
            return try withStorageFailureCleanup { try database.write(body) }
        }
    }
    /// Stop the authorization producer and await its post-lock callbacks before draining execution.
    func stopCommandExchanges() async { await commandExchanges.stopAndDrain() }
    func beginCommandExchange() throws {
        try lock.withLock {
            guard !updatePolicyOperationActive else { throw JournalDatabaseError.transactionActive }
            guard !updateCompletionOnly else { throw JournalDatabaseError.readOnly }
            try commandExchanges.begin()
        }
    }
    func endCommandExchange() { commandExchanges.end() }

    public func close() throws {
        try lock.withLock {
            try requireNoRequestOperation()
            guard !commandExchanges.hasActive else { throw JournalDatabaseError.transactionActive }
            commandExchanges.stop()
            try database.close()
            storage?.continuity.close()
            retireRequests()
            for execution in commandExecutions.values { execution.cancelBeforeRelease() }
        }
    }

    private func withStorageFailureCleanup<Value>(_ body: () throws -> Value) throws -> Value {
        do { return try body() }
        catch {
            if database.retired { retireRequests() }
            throw error
        }
    }

    private func retireAfterValidationFailure(_ error: Error, continuity: ContinuityStore) {
        if database.retired || continuity.retired || !isStorageContention(error) { retireRequests() }
    }

    private func isStorageContention(_ error: Error) -> Bool {
        let code: Int32
        switch error {
        case ContinuityStoreError.storage(let value): code = value
        case JournalDatabaseError.storage(let value): code = value
        case AuditJournalError.storage(let value): code = value
        default: return false
        }
        return code & 0xff == SQLITE_BUSY || code & 0xff == SQLITE_LOCKED
    }

    private func retireRequests() {
        requests?.close()
        requests = nil
    }

    public func trustSnapshot(maximumPayloadBytes: Int, minimumEnvelopeVersion: UInt64 = 1,
                              auditVersions: Set<UInt64> = []) throws -> DirectApprovalTrust {
        try read { try $0.directApprovalTrust(maximumPayloadBytes: maximumPayloadBytes,
            minimumEnvelopeVersion: minimumEnvelopeVersion, auditVersions: auditVersions) }
    }
    /// A current enrollment check, not permission to approve or execute a request.
    public func validatePeer(_ binding: AuthorityPeerBinding) throws -> Bool {
        do {
            try read { try $0.requireDirectApprovalBinding(binding) }
            return true
        } catch EnrollmentJournalError.staleRevision { return false }
          catch EnrollmentJournalError.unavailableEnrollment { return false }
    }
}

public enum CommandAdmissionControllerError: Error, Equatable { case refused(CommandAdmissionRejectionReason) }
private struct CommandAdmissionCallbackFailure: Error { let underlying: Error }


extension AuthorityJournal {
    /// Counts retained command owners, including unreaped children and pending result commits.
    public var activeCommandCount: Int { lock.withLock { commandExecutions.count } }

    /// Reject only the exact original approval that has no native execution owner.
    /// A failed start can already own resources, so its thrown error alone cannot prove no dispatch.
    func cancelUnownedCommandExecution(_ notice: AuthorityCommandAuthorizationNotice, now: AuthorityMoment,
                                       receiptTimeMs: UInt64?) throws -> Bool {
        try lock.withLock {
            try requireNoRequestOperation()
            guard commandExecutions[notice.requestID] == nil else { return false }
            return try withRequests { owner in
                let state: ApprovalRequestState
                do { state = try owner.state(requestID: notice.requestID) }
                catch ApprovalCoordinatorError.unknownRequest { return false }
                guard state.requestKind == .command, state.phase == .authorized,
                      state.requestDigest == notice.requestDigest, state.challenge == notice.challenge else { return false }
                _ = try owner.authorizedCommandApproval(requestID: notice.requestID, now: now)
                _ = try owner.recordOutcome(requestID: notice.requestID, expectedRevision: 0, event: .proveNoDispatch,
                    now: now, receiptTimeMs: receiptTimeMs)
                return true
            }
        }
    }

    /// Check original notice bindings before a start attempt. Existing execution gates remain mandatory.
    func validateCommandAuthorizationNotice(_ notice: AuthorityCommandAuthorizationNotice, now: AuthorityMoment) throws {
        try withRequests { owner in
            let approval = try owner.authorizedCommandApproval(requestID: notice.requestID, now: now)
            guard approval.receipt.decision.requestDigest == notice.requestDigest,
                  approval.retained.payload.challenge == notice.challenge else { throw CommandExecutionError.policyChanged }
        }
    }

    /// Protected host integration. The elevation callback must enforce the selected administrator policy without reentry.
    /// Pipe and PTY execution stay inactive until the host installs the protected command endpoint.
    /// If the filesystem workers are occupied, this call can accept ownership and prepare on a later poll.
    public func beginCommandExecution(requestID: Data, monitorPath: String, childPath: String, preparationMilliseconds: UInt32,
                                      fileCreationMask: UInt32, maximumActiveCommands: Int = 32, pollIntervalMilliseconds: Int = 20,
                                      validateElevation: @escaping @Sendable (CommandCapture) throws -> Void,
                                      clock: @escaping @Sendable () throws -> AuthorityMoment, receiptTime: @escaping @Sendable () -> UInt64? = { nil }) throws {
        try beginCommandExecution(requestID: requestID, monitorPath: monitorPath, childPath: childPath,
            preparationMilliseconds: preparationMilliseconds, fileCreationMask: fileCreationMask,
            maximumActiveCommands: maximumActiveCommands, pollIntervalMilliseconds: pollIntervalMilliseconds, validateElevation: validateElevation, clock: clock, receiptTime: receiptTime,
            runtime: { tx, approval, capture in
                guard geteuid() == 0 else { throw JournalLeaseError.rootRequired }
                try AuthoritySelfValidation.validate(transaction: tx)
                try approval.requireCurrent(tx.requestDeliveryTrust())
                guard let snapshot = try tx.codePolicy(),
                      let child = snapshot.policy.entries.first(where: { $0.role == .commandChild }), child.active,
                      let monitor = snapshot.policy.entries.first(where: { $0.role == .commandMonitor }), monitor.active,
                      let frontend = snapshot.policy.entries.first(where: { $0.role == .commandFrontend }), frontend.active,
                      let childRevision = snapshot.roleRevisions[.commandChild],
                      let monitorRevision = snapshot.roleRevisions[.commandMonitor],
                      let frontendRevision = snapshot.roleRevisions[.commandFrontend] else { throw CommandExecutionError.policyChanged }
                let policy = try XPCPeerPolicy(teamID: frontend.teamID, componentIdentifier: frontend.identifier,
                    approvedCodeDirectoryHashes: [frontend.codeDirectoryHash], expectedUserID: capture.requester.effectiveUID)
                return CommandExecutionRuntime(child: child, childRevision: childRevision, monitor: monitor, monitorRevision: monitorRevision,
                    frontendRevision: frontendRevision, callerExpression: policy.requirement,
                    userID: capture.requester.effectiveUID, sessionID: nil)
            }, launcher: { context in
                let path = try ProtectedExecutablePath.acquire(path: childPath)
                let monitorPath = try ProtectedExecutablePath.acquire(path: monitorPath)
                return {
                    let policy = try XPCPeerPolicy(teamID: context.child.teamID, componentIdentifier: context.child.identifier,
                        approvedCodeDirectoryHashes: [context.child.codeDirectoryHash], expectedUserID: 0)
                    let evidence = try SignedExecutableValidation.validate(path, policy: policy,
                        committedFloor: context.child.minimumGeneration, installedGeneration: context.child.installedGeneration)
                    guard evidence.generation == context.child.installedGeneration else { throw CommandExecutionError.policyChanged }
                    let monitorPolicy = try XPCPeerPolicy(teamID: context.monitor.teamID, componentIdentifier: context.monitor.identifier,
                        approvedCodeDirectoryHashes: [context.monitor.codeDirectoryHash], expectedUserID: 0)
                    let monitorEvidence = try SignedExecutableValidation.validate(monitorPath, policy: monitorPolicy,
                        committedFloor: context.monitor.minimumGeneration, installedGeneration: context.monitor.installedGeneration)
                    guard monitorEvidence.generation == context.monitor.installedGeneration else { throw CommandExecutionError.policyChanged }
                }
            })
    }

    /// Fixture identity seam. Native spawning, durable transitions and original resources follow the production path.
    func beginCommandExecution(requestID: Data, monitorPath: String, childPath: String, preparationMilliseconds: UInt32,
                               fileCreationMask: UInt32, maximumActiveCommands: Int = 32, pollIntervalMilliseconds: Int = 20,
                               validateElevation: @escaping (CommandCapture) throws -> Void,
                               clock: @escaping () throws -> AuthorityMoment, receiptTime: @escaping () -> UInt64? = { nil },
                               runtime: @escaping @Sendable (JournalTransaction, CommandExecutionApproval, CommandCapture) throws -> CommandExecutionRuntime,
                               launcher: (CommandExecutionRuntime) throws -> () throws -> Void) throws {
        try lock.withLock {
            try requireNoRequestOperation()
            guard lock.depth == 1 else { throw JournalDatabaseError.transactionActive }
            guard (100...60_000).contains(preparationMilliseconds), fileCreationMask <= 0o777,
                  (1...1024).contains(maximumActiveCommands), (10...1000).contains(pollIntervalMilliseconds) else {
                throw CommandExecutionError.invalidConfiguration
            }
            guard commandExecutions.count < maximumActiveCommands,
                  commandExecutions.isEmpty || commandPollIntervalMilliseconds == pollIntervalMilliseconds, commandExecutions[requestID] == nil, let requests else {
                throw CommandExecutionError.unavailable
            }
            requestOperationActive = true
            defer { requestOperationActive = false }
            let approval = try requests.authorizedCommandApproval(requestID: requestID, now: clock())
            let activity = try requests.retainCommandActivity(requestID: requestID)
            var transferredActivity = false
            defer { if !transferredActivity { activity?.close() } }
            let resources = try requests.takeAuthorizedCommandExecution(requestID: requestID, now: clock())
            let capture = resources.capture
            let context: CommandExecutionRuntime
            let checkLauncher: () throws -> Void
            do {
                context = try validatedRead { try runtime($0, approval, capture) }
                checkLauncher = try launcher(context)
            } catch {
                let execution = CommandExecution(resources: resources, approval: approval, clock: clock, receiptTime: receiptTime)
                commandExecutions[requestID] = execution
                commandActivity[requestID] = activity; transferredActivity = true
                startCommandCleanup(intervalMilliseconds: pollIntervalMilliseconds)
                finishCommandExecution(requestID, execution: execution, observedOutcome: .failedBeforeStart)
                throw error
            }
            let execution = CommandExecution(resources: resources, approval: approval, clock: clock, receiptTime: receiptTime,
                callerExpression: context.callerExpression, callerUserID: context.userID, callerSessionID: context.sessionID,
                validateLauncher: checkLauncher, validateElevation: validateElevation)
            commandExecutions[requestID] = execution
            commandActivity[requestID] = activity; transferredActivity = true
            startCommandCleanup(intervalMilliseconds: pollIntervalMilliseconds)
            let prepare: (ExecutionFilesystemProbe, CommandFilesystemCapture.MetadataProof) throws -> Void = { probe, proof in
                guard self.commandExecutions[requestID] === execution, self.requests === requests, execution.canPrepare else {
                    throw CommandExecutionError.unavailable
                }
                try activity?.validate()
                let current = try self.validatedRead { tx in
                    try Self.requireDispatchRevision(tx, requestID: requestID, approval: approval, revision: 0)
                    return try runtime(tx, approval, capture)
                }
                guard current == context else { throw CommandExecutionError.policyChanged }
                guard ContinuousClock.now < probe.deadline else { throw CommandFilesystemProbeError.expired }
                try execution.prepare(monitorPath: monitorPath, childPath: childPath,
                    preparationMilliseconds: preparationMilliseconds, fileCreationMask: fileCreationMask,
                    releaseActivity: activity, filesystemProof: proof)
            }
            // The closure stays under this journal's lock and can only verify the same original controller.
            commandStreamChecks[requestID] = {
                try self.validatedRead { tx in
                    guard let snapshot = try tx.codePolicy(),
                          snapshot.roleRevisions[.commandFrontend] == context.frontendRevision,
                          snapshot.policy.entries.contains(where: { $0.role == .commandFrontend && $0.active }) else {
                        throw CommandExecutionError.policyChanged
                    }
                }
            }
            commandRuntimeChecks[requestID] = {
                try self.commandActivity[requestID]?.validate()
                let revision = execution.dispatchRevision
                let current = try self.validatedRead { tx in
                    try Self.requireDispatchRevision(tx, requestID: requestID, approval: approval, revision: revision)
                    return try runtime(tx, approval, capture)
                }
                guard current == context else { throw CommandExecutionError.policyChanged }
            }
            let probe: ExecutionFilesystemProbe
            do {
                probe = try startExecutionFilesystemProbe(execution)
            } catch CommandFilesystemProbeError.atCapacity {
                deferredCommandPreparations[requestID] = DeferredCommandPreparation(
                    deadline: ContinuousClock.now + .milliseconds(Int(preparationMilliseconds)), finish: prepare)
                return
            } catch {
                execution.cancelBeforeRelease()
                throw error
            }
            commandsAwaitingPreparation.insert(requestID)
            defer { commandsAwaitingPreparation.remove(requestID) }
            do {
                let proof = try awaitCommandFilesystem(probe)
                try prepare(probe, proof)
            } catch {
                execution.cancelBeforeRelease()
                throw error
            }
        }
    }

    /// Native cleanup does not require available storage or a live request coordinator.
    func pollCommandExecutions() {
        lock.withLock {
            guard !requestOperationActive else { return }
            requestOperationActive = true
            defer { requestOperationActive = false }
            for (id, execution) in commandExecutions {
                guard !commandsAwaitingPreparation.contains(id) else { continue }
                if let pending = deferredCommandPreparations[id] {
                    do {
                        guard execution.canPrepare, requests != nil, ContinuousClock.now < pending.deadline,
                              let validate = commandRuntimeChecks[id] else { throw CommandExecutionError.unavailable }
                        try validate()
                        guard let probe = execution.filesystemProbe else {
                            do { execution.filesystemProbe = try startExecutionFilesystemProbe(execution) }
                            catch CommandFilesystemProbeError.atCapacity { }
                            continue
                        }
                        guard let proof = try probe.consumeIfReady() else { continue }
                        execution.filesystemProbe = nil
                        try pending.finish(probe, proof)
                    } catch {
                        execution.cancelBeforeRelease()
                    }
                    deferredCommandPreparations.removeValue(forKey: id)
                }
                switch execution.poll(checkStreamPolicy: {
                    guard let check = self.commandStreamChecks[id] else { throw CommandExecutionError.unavailable }
                    try check()
                }) {
                case .preparing, .running: continue
                case .prepared:
                    do {
                        guard let requests, let validate = commandRuntimeChecks[id] else { throw CommandExecutionError.unavailable }
                        guard let probe = execution.filesystemProbe else {
                            try validate()
                            do { execution.filesystemProbe = try startExecutionFilesystemProbe(execution) }
                            catch CommandFilesystemProbeError.atCapacity { }
                            continue
                        }
                        guard let proof = try probe.consumeIfReady() else { continue }
                        execution.filesystemProbe = nil
                        try validate()
                        try execution.recheck(filesystemChecked: true)
                        guard ContinuousClock.now < probe.deadline else { throw CommandFilesystemProbeError.expired }
                        if !execution.needsFinalFilesystemProbe {
                            try execution.validateLauncher()
                            try execution.validateElevation(execution.resources.capture)
                            execution.needsFinalFilesystemProbe = true
                            continue
                        }
                        // No observer can see .executing between the commit and the native release attempt.
                        let now = try execution.clock(), receiptTime = execution.receiptTime()
                        try execution.resources.verifyFilesystemMetadata(proof)
                        let observedLaunch = try execution.resources.executableLaunch(from: proof)
                        guard let launch = execution.executableLaunch else { throw CommandExecutionError.unavailable }
                        try CommandExecution.requireCurrentExecutable(launch, observed: observedLaunch)
                        _ = try requests.recordOutcome(requestID: id, expectedRevision: 0, event: .beginDispatch,
                            now: now, receiptTimeMs: receiptTime)
                        execution.dispatchRevision = 1
                        try execution.validateLauncher()
                        try execution.validateElevation(execution.resources.capture)
                        try execution.recheck(filesystemChecked: true)
                        try commandActivity[id]?.validate()
                        try execution.release()
                    } catch {
                        execution.cancelBeforeRelease()
                    }
                case .terminal(let nativeOutcome):
                    finishCommandExecution(id, execution: execution, observedOutcome: nativeOutcome)
                }
            }
            if commandExecutions.isEmpty { commandCleanupTimer?.cancel(); commandCleanupTimer = nil; commandPollIntervalMilliseconds = nil }
        }
    }

    /// The caller owns one request operation. Restore the lock and its guard before publishing any result.
    private func awaitCommandFilesystem<Value>(_ probe: CommandFilesystemProbe<Value>,
                                               checkCancellation: () throws -> Void = {}) throws -> Value {
        guard lock.depth == 1, requestOperationActive else {
            probe.cancel()
            throw JournalDatabaseError.transactionActive
        }
        do {
            while true {
                requestOperationActive = false
                lock.unlock()
                probe.waitForProgress()
                lock.lock()
                requestOperationActive = true
                try checkCancellation()
                if let result = try probe.consumeIfReady() { return result }
            }
        } catch {
            probe.cancel()
            throw error
        }
    }

    private func startExecutionFilesystemProbe(_ execution: CommandExecution) throws -> ExecutionFilesystemProbe {
        let check = try execution.resources.makeFilesystemRecheck()
        return try commandFilesystem.start(.execution) { deadline, checkProbe in
            try check.run(deadline: deadline, checkProbe: checkProbe)
        }
    }

    private static func requireDispatchRevision(_ tx: JournalTransaction, requestID: Data,
                                                approval: CommandExecutionApproval, revision: UInt64) throws {
        guard let outcome = try tx.consumptionOutcome(requestID: requestID),
              outcome.receipt == approval.receipt, outcome.revision == revision,
              outcome.phase == (revision == 0 ? .authorized : .executing) else {
            throw CommandExecutionError.policyChanged
        }
    }

    /// Runs only under the journal lock and request-operation guard, including failed pre-spawn validation.
    private func finishCommandExecution(_ id: Data, execution: CommandExecution, observedOutcome: CommandTerminalOutcome) {
        let commitOutcome: CommandTerminalOutcome = execution.terminalCommitFailed ? .unknown : observedOutcome
        var delivered: CommandTerminalOutcome = execution.committedOutcome ?? .unknown
        if execution.committedOutcome == nil, let requests, !requests.retired {
            do {
                let event: RequestEvent
                switch commitOutcome {
                case .exited(0): event = .verifySuccess
                case .exited, .signalled: event = .verifyFailure
                case .failedBeforeStart: event = execution.dispatchRevision == 0 ? .proveNoDispatch : .verifyFailure
                case .requesterExitedBeforeStart: event = execution.dispatchRevision == 0 ? .proveNoDispatch : .loseOutcome
                default: event = .loseOutcome
                }
                _ = try requests.recordOutcome(requestID: id, expectedRevision: execution.dispatchRevision,
                    event: event, now: execution.clock(), receiptTimeMs: execution.receiptTime())
                delivered = commitOutcome
                execution.committedOutcome = commitOutcome
            } catch {
                execution.terminalCommitFailed = true
                execution.deliverTerminal(.unknown)
                if !requests.retired { return }
                retireRequests()
            }
        }
        execution.deliverTerminal(delivered)
        if execution.dispose() {
            commandExecutions.removeValue(forKey: id); commandRuntimeChecks.removeValue(forKey: id); commandStreamChecks.removeValue(forKey: id)
            deferredCommandPreparations.removeValue(forKey: id)
            commandActivity.removeValue(forKey: id)?.close()
        }
        if commandExecutions.isEmpty { commandCleanupTimer?.cancel(); commandCleanupTimer = nil; commandPollIntervalMilliseconds = nil }
    }

    private func startCommandCleanup(intervalMilliseconds: Int) {
        guard commandCleanupTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue(label: "dev.remozio.authority.commands"))
        timer.schedule(deadline: .now(), repeating: .milliseconds(intervalMilliseconds), leeway: .milliseconds(2))
        // This lease retains the journal until every owned child is reaped or proven lost, including after close().
        timer.setEventHandler { self.pollCommandExecutions() }
        commandPollIntervalMilliseconds = intervalMilliseconds
        commandCleanupTimer = timer; timer.resume()
    }
}

struct CommandExecutionRuntime: Equatable, Sendable {
    let child: AuthorityCodeEntry
    let childRevision: UUID
    let monitor: AuthorityCodeEntry
    let monitorRevision: UUID
    let frontendRevision: UUID
    let callerExpression: String
    let userID: uid_t
    let sessionID: au_asid_t?
}

extension AuthorityJournal {
    /// The native owner already holds the current machine candidate. No status request calls this method.
    func refreshUpdateSchedulingOffer(candidate: LiveUpdateSchedulingCandidate, policy: UpdateSchedulingJournalPolicy,
        macID: Data, accountID: Data) throws -> UpdateSchedulingIntent {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        return try withUpdateSchedulingOwner { owner in
            try validatedRead { tx in
                try AuthoritySelfValidation.validate(transaction: tx)
                let trust = try tx.approvalTrustSnapshot()
                guard trust.macID == macID, trust.accountID == accountID else { throw JournalDatabaseError.wrongScope }
            }
            try candidate.requireCurrent(macID: macID, accountID: accountID)
            try owner.requireLiveGatewaySetup(clockEpoch: policy.clockEpoch)
            _ = try database.enableUpdateSchedulingPolicy(policy, macID: macID, accountID: accountID)
            return try owner.refreshUpdateSchedulingOffer(candidate: candidate, verifyHost: AuthoritySelfValidation.validate)
        }
    }

    /// The caller retains the machine candidate lease across this complete account operation.
    func enableUpdateScheduling(candidate: LiveUpdateSchedulingCandidate, policy: UpdateSchedulingJournalPolicy,
        macID: Data, accountID: Data) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try withUpdateSchedulingOwner { owner in
            try validatedRead { tx in
                try AuthoritySelfValidation.validate(transaction: tx)
                let trust = try tx.approvalTrustSnapshot()
                guard trust.macID == macID, trust.accountID == accountID else { throw JournalDatabaseError.wrongScope }
            }
            try candidate.requireCurrent(macID: macID, accountID: accountID)
            try owner.requireLiveGatewaySetup(clockEpoch: policy.clockEpoch)
            _ = try database.enableUpdateSchedulingPolicy(policy, macID: macID, accountID: accountID)
            try owner.enableUpdateSchedulingStorage(candidate: candidate, verifyHost: AuthoritySelfValidation.validate)
        }
    }

    func retainUpdateSchedulingOffer(candidate: LiveUpdateSchedulingCandidate,
        expected: UpdateSchedulingSnapshot?) throws -> UpdateSchedulingIntent {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        return try withUpdateSchedulingOwner {
            try $0.retainUpdateSchedulingOffer(candidate: candidate, expected: expected, verifyHost: AuthoritySelfValidation.validate)
        }
    }

    func observeUpdateScheduling(candidate: LiveUpdateSchedulingCandidate,
        binding: AuthorityPeerBinding) throws -> UpdateSchedulingIntent {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        return try withUpdateSchedulingOwner {
            try $0.observeUpdateScheduling(candidate: candidate, binding: binding, verifyHost: AuthoritySelfValidation.validate)
        }
    }

    func issueUpdateSchedulingChallenge(candidate: LiveUpdateSchedulingCandidate, queryNonce: Data,
        action: UpdateSchedulingAction, expected: UpdateSchedulingSnapshot, binding: AuthorityPeerBinding,
        signer: EnclaveAuthorityRequestSigner, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64) throws -> RootUpdateSchedulingReply {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard signer.macID == binding.scope.macID, signer.accountID == binding.scope.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        return try withUpdateSchedulingOwner {
            try $0.issueUpdateSchedulingChallenge(candidate: candidate, queryNonce: queryNonce, action: action,
                expected: expected, binding: binding, authorityPublicKey: signer.publicKey,
                verifyHost: AuthoritySelfValidation.validate, now: now, wall: wall, sign: signer.sign)
        }
    }

    func consumeUpdateScheduling(candidate: LiveUpdateSchedulingCandidate, canonicalControl: Data, signature: Data,
        binding: AuthorityPeerBinding, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64) throws -> UpdateSchedulingIntent {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        return try withUpdateSchedulingOwner {
            try $0.consumeUpdateScheduling(candidate: candidate, canonicalControl: canonicalControl, signature: signature,
                binding: binding, verifyHost: AuthoritySelfValidation.validate, now: now, wall: wall)
        }
    }

    private func withUpdateSchedulingOwner<Value: Sendable>(_ body: (ApprovalRequestCoordinator) throws -> Value) throws -> Value {
        try lock.withLock {
            try requireNoRequestOperation()
            try withStorageFailureCleanup { try database.read { _ in () } }
            guard let requests else { throw ApprovalCoordinatorError.unavailable }
            try requests.requirePairingCheckpoint()
            let activity = try releaseActivity?.acquireShared()
            defer { activity?.close() }
            requestOperationActive = true
            defer { requestOperationActive = false }
            let result = try withStorageFailureCleanup { try body(requests) }
            try activity?.validate()
            return result
        }
    }
}

extension AuthorityJournal {
    /// The trusted transport supplies its current binding. Acquire the machine lease before this journal lock.
    func exchangeUpdateScheduling(candidate: LiveUpdateSchedulingCandidate, frame: PhoneUpdateSchedulingFrame,
        binding: AuthorityPeerBinding, signer: EnclaveAuthorityRequestSigner,
        validateTransport: (JournalTransaction) throws -> Void, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64) throws -> PhoneUpdateSchedulingFrame {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard signer.macID == binding.scope.macID, signer.accountID == binding.scope.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        _ = try frame.encode()
        return try withoutActuallyEscaping(validateTransport) { validateTransport in
            let verifyHost: (JournalTransaction) throws -> Void = { tx in
                try AuthoritySelfValidation.validate(transaction: tx)
                try validateTransport(tx)
            }
            return try withUpdateSchedulingOwner { owner in
                switch frame {
                case .status(let nonce):
                    return try owner.updateSchedulingStateFrame(candidate: candidate, queryNonce: nonce, binding: binding,
                        authorityPublicKey: signer.publicKey, verifyHost: verifyHost,
                        now: now, wall: wall, sign: signer.sign)
                case let .challenge(nonce, update, generation, revision, action):
                    let expected = try UpdateSchedulingSnapshot(updateID: update, generation: generation, revision: revision)
                    let reply = try owner.issueUpdateSchedulingChallenge(candidate: candidate, queryNonce: nonce, action: action,
                        expected: expected, binding: binding, authorityPublicKey: signer.publicKey,
                        verifyHost: verifyHost, now: now, wall: wall, sign: signer.sign)
                    return .challengeResponse(queryNonce: nonce, canonicalPayload: reply.canonicalChallenge, signature: reply.signature)
                case let .apply(nonce, control, signature):
                    return try owner.consumeUpdateSchedulingFrame(candidate: candidate, queryNonce: nonce, canonicalControl: control,
                        signature: signature, binding: binding, authorityPublicKey: signer.publicKey,
                        verifyHost: verifyHost, now: now, wall: wall, sign: signer.sign)
                default: throw PhoneUpdateSchedulingFrameError.invalidMessage
                }
            }
        }
    }
}
