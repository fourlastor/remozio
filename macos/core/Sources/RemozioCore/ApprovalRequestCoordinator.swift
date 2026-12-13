import CryptoKit
import Foundation
import RemozioProtocol
import Security

public enum ApprovalCoordinatorError: Error, Equatable {
    case invalidConfiguration, invalidDraft, capacityExceeded, unavailable, invalidClock, unknownRequest, notPending, wrongPhone, expired
}

public enum PendingRequestRetirement: Sendable {
    case cancelled, deadlineElapsed, targetTimedOut, targetDisappeared, authorityRestart
}

/// Trusted adapter input after capture validation. The coordinator supplies scope, request ID, and fresh challenge.
public struct ApprovalRequestDraft: Sendable {
    public let contract: RequestContract
    public let requiredFeatures: Set<UInt64>
    public let capture: Data
    public let actions: [CapturedAction]
    public let firstObservedAt: AuthorityMoment
    public let deadlineMilliseconds: UInt64
    public let createdUnixMilliseconds: UInt64
    public let expiresUnixMilliseconds: UInt64
    public let observationID: Data?
    public let estimatedLifetimeMilliseconds: UInt64?
    public let lateObservation: Bool
    public init(contract: RequestContract, requiredFeatures: Set<UInt64>, capture: Data, actions: [CapturedAction],
                firstObservedAt: AuthorityMoment, deadlineMilliseconds: UInt64,
                createdUnixMilliseconds: UInt64, expiresUnixMilliseconds: UInt64, observationID: Data? = nil,
                estimatedLifetimeMilliseconds: UInt64? = nil, lateObservation: Bool = false) {
        self.contract = contract; self.requiredFeatures = requiredFeatures; self.capture = capture; self.actions = actions
        self.firstObservedAt = firstObservedAt; self.deadlineMilliseconds = deadlineMilliseconds
        self.createdUnixMilliseconds = createdUnixMilliseconds; self.expiresUnixMilliseconds = expiresUnixMilliseconds
        self.observationID = observationID; self.estimatedLifetimeMilliseconds = estimatedLifetimeMilliseconds
        self.lateObservation = lateObservation
    }
}

/// Local state observation. It is not a signed status response or an execution permit.
public struct ApprovalRequestState: Equatable, Sendable {
    public let requestKind: RequestKind
    public let macID: Data
    public let accountID: Data
    public let requestDigest: Data
    public let challenge: Data
    public let reason: RequestStatusReason
    public let terminalAt: AuthorityMoment?
    public let decisionPhoneID: Data?
    public let requestID: Data
    public let phase: RequestPhase
    public let revision: UInt64
    public let firstObservedAt: AuthorityMoment
    public let deadlineMilliseconds: UInt64

    /// V1 status projection. The host supplies a fresh observation revision and authenticates the response separately.
    public func statusPayload(observationID: Data, observationRevision: UInt64, now: AuthorityMoment,
                              estimatedLifetimeMs: UInt64?, lateObservation: Bool) throws -> RequestStatusPayload {
        guard now.epoch == firstObservedAt.epoch, now.milliseconds >= firstObservedAt.milliseconds,
              terminalAt == nil || (terminalAt!.epoch == now.epoch && terminalAt!.milliseconds <= now.milliseconds) else {
            throw ApprovalCoordinatorError.invalidClock
        }
        let pending = phase == .queued || phase == .presented
        let wirePhase: RequestPhase = phase == .unknown && reason == .targetDisappeared ? .cancelled : phase
        return try RequestStatusPayload(macID: macID, accountID: accountID, requestID: requestID,
            requestDigest: requestDigest, challenge: challenge, revision: observationRevision, phase: wirePhase, reason: reason,
            observationID: observationID, observedAgeMs: now.milliseconds - firstObservedAt.milliseconds,
            authorizationRemainingMs: pending ? (now.milliseconds < deadlineMilliseconds ? deadlineMilliseconds - now.milliseconds : 0) : nil,
            estimatedLifetimeMs: estimatedLifetimeMs, lateObservation: lateObservation,
            terminalAgeMs: terminalAt.map { $0.milliseconds - firstObservedAt.milliseconds }, decisionPhoneID: decisionPhoneID)
    }
}

/// The service serializes this non-Sendable owner with all other journal users and adapter observations.
/// Construct only after authority continuity and admission-storage gates pass. This owner never dispatches target actions.
public final class ApprovalRequestCoordinator {
    let database: JournalDatabase
    private let writer: AuditEpochWriter
    private let mac: Data
    private let account: Data
    private let clockEpoch: UUID
    private let maximumRequests: Int
    private let maximumRetainedBytes: Int
    private let requestLimits: CBORLimits
    private let captureLimits: CBORLimits
    private let decisionLimits: CBORLimits
    private let signingLimits: CBORLimits
    private let auditLimits: CBORLimits
    private var lastTime: UInt64?
    private var stopped = false
    private var releaseActivity: ReleaseActivityBarrier?
    private var updateAdmission: UpdateAdmissionBoundary?
    private var accountUpdateDrain: UpdateDrainToken?
    var retired: Bool { stopped || database.retired || checkpointed?.retired == true }
    private var checkpointed: CheckpointedJournal?
    private var replayCapacityDiagnostics = ReplayCapacityDiagnostics()
    private var auditRetentionContinuing = false
    private var detailRetirementContinuing = false
    private var detailRetirementCursor: Data?
    private var retainedBytes = 0
    private var deliveryBytes = 0
    private let wakePublication: RetainedWakePublication
    private struct PhonePushMappingObservation {
        let session: UUID
        let trustRevision: UUID
        let candidateOperation: Data
        let activationOperation: Data
        let queriedAt: AuthorityMoment
        let validUntilMilliseconds: UInt64
    }
    private var phonePushMappingObservations: [Data: PhonePushMappingObservation] = [:]
    private struct Entry {
        var state: ApprovalRequestState
        let contract: RequestContract
        let permittedActions: Set<CapturedAction>
        let observationID: Data
        let estimatedLifetimeMilliseconds: UInt64?
        let lateObservation: Bool
        var statusRevision: UInt64 = 0
        var retained: RetainedApprovalRequest?
        var command: RetainedCommandCapture?
        let callerRequest: CommandAdmittedRequest?
        var activity: ReleaseActivityToken?
        let category: AuditCategory
        var byteCount: Int
        var delivery: PendingRequestDelivery?
        var frame: Data?
        var frameKey: Data?
        var commandApprovalEnrollment: CommandApprovalEnrollment?
    }
    private var entries: [Data: Entry] = [:]
    private var expiryNotifications: [Data: ApprovalRequestState] = [:]

    public init(database: JournalDatabase, writer: AuditEpochWriter, clockEpoch: UUID,
                maximumRequests: Int, maximumRetainedBytes: Int, requestLimits: CBORLimits, captureLimits: CBORLimits,
                decisionLimits: CBORLimits, signingLimits: CBORLimits, auditLimits: CBORLimits,
                maximumWakeDeliveries: Int = 1024) throws {
        guard (1...4096).contains(maximumRequests), (1...67_108_864).contains(maximumRetainedBytes),
              (1...AuthorityWakeHints.maximumDeliveries).contains(maximumWakeDeliveries),
              requestLimits.maxBytes <= maximumRetainedBytes else { throw ApprovalCoordinatorError.invalidConfiguration }
        let scope = try database.read { tx -> ApprovalTrustSnapshot in
            let trust = try tx.approvalTrustSnapshot()
            guard let epoch = try tx.epoch(writer.epoch), epoch.descriptor.macID == trust.macID,
                  epoch.descriptor.accountID == trust.accountID else { throw AuditJournalError.unavailableEpoch }
            return trust
        }
        self.database = database; self.writer = writer; self.clockEpoch = clockEpoch
        mac = scope.macID; account = scope.accountID
        self.maximumRequests = maximumRequests; self.maximumRetainedBytes = maximumRetainedBytes
        wakePublication = RetainedWakePublication(maximumDeliveries: maximumWakeDeliveries)
        self.requestLimits = requestLimits; self.captureLimits = captureLimits; self.decisionLimits = decisionLimits
        self.signingLimits = signingLimits; self.auditLimits = auditLimits
    }

    /// The journal serializes this observation. It changes no request deadline, decision or resource lifetime.
    func maintenanceRequestWork() throws -> AuthorityMaintenanceRequestWork {
        guard !retired else { throw ApprovalCoordinatorError.unavailable }
        try releaseActivity?.validate()
        return .init(liveRequests: entries.values.filter { !$0.state.phase.isTerminal }.count,
            commandCaptures: entries.values.filter { $0.command != nil }.count,
            activityOwners: entries.values.filter { $0.activity != nil }.count)
    }

    /// The journal owner has excluded live requests and executions for this maintenance turn.
    func pruneAuditHistoryIfNeeded(policy: AuditRetention.Policy) throws -> AuditRetention.Result? {
        try running()
        guard let checkpointed, accountUpdateDrain == nil else { return nil }
        do {
            // The cheap count schedules work only. The checkpointed operation verifies and counts again before pruning.
            let count = try database.read { try AuditRetention.rowCount($0.auditEpochs()) }
            let minimum = auditRetentionContinuing ? policy.targetRows + 1 : policy.triggerRows
            guard count >= minimum else { auditRetentionContinuing = false; return nil }
            let activity: ReleaseActivityToken?
            do { activity = try releaseActivity?.acquireShared() }
            catch ReleaseActivityError.busy { return nil }
            catch UpdateAdmissionBarrierError.busy { return nil }
            defer { activity?.close() }
            let result = try checkpointed.pruneAuditHistory(policy: policy, continuing: auditRetentionContinuing)
            auditRetentionContinuing = result.remainingEligibleExcess > 0
            return result
        } catch { retireAfterStorageFailure(); throw error }
    }

    /// Called by the idle journal owner. Scheduling remains disabled until installation and capacity qualify.
    func retireDetailsIfNeeded(policy: DetailRetirement.Policy) throws -> DetailRetirement.Result? {
        try running()
        guard let checkpointed, accountUpdateDrain == nil else { return nil }
        do {
            let admission = try acquireUpdateAdmission()
            defer { admission?.close() }
            let activity = try releaseActivity?.acquireShared()
            defer { activity?.close() }
            guard let result = try checkpointed.retireDetails(policy: policy, protecting: Set(entries.keys),
                    after: detailRetirementCursor, continuing: detailRetirementContinuing) else { return nil }
            detailRetirementContinuing = result.continuing
            detailRetirementCursor = result.continuing ? result.nextRequest : nil
            return result
        } catch ReleaseActivityError.busy {
            return nil
        } catch UpdateAdmissionBarrierError.busy {
            return nil
        } catch {
            retireAfterStorageFailure()
            throw error
        }
    }

    /// The host retains both store leases and completes startup recovery before supplying the writer.
    convenience init(database: JournalDatabase, continuity: ContinuityStore, writer: AuditEpochWriter, clockEpoch: UUID,
                     maximumRequests: Int, maximumRetainedBytes: Int, requestLimits: CBORLimits, captureLimits: CBORLimits,
                     decisionLimits: CBORLimits, signingLimits: CBORLimits, auditLimits: CBORLimits,
                     replayCapacityDiagnostics: ReplayCapacityDiagnostics = .init()) throws {
        try self.init(database: database, writer: writer, clockEpoch: clockEpoch, maximumRequests: maximumRequests,
            maximumRetainedBytes: maximumRetainedBytes, requestLimits: requestLimits, captureLimits: captureLimits,
            decisionLimits: decisionLimits, signingLimits: signingLimits, auditLimits: auditLimits)
        let commits = CheckpointedJournal(journal: database, continuity: continuity)
        let usage = try commits.read { transaction in
            ReplayCapacityDiagnostics.Counter.allCases.compactMap { try? transaction.permanentReplayUsage($0) }
        }
        checkpointed = commits
        self.replayCapacityDiagnostics = replayCapacityDiagnostics
        for counter in usage { self.replayCapacityDiagnostics.observe(counter) }
    }

    func attachReleaseActivityBarrier(_ barrier: ReleaseActivityBarrier) throws {
        try running()
        guard entries.isEmpty, releaseActivity == nil else { throw ApprovalCoordinatorError.invalidConfiguration }
        try barrier.validate()
        releaseActivity = barrier
    }

    /// Attach before listeners start. Existing requests cannot acquire this boundary retroactively.
    func attachUpdateAdmissionBarrier(_ barrier: UpdateAdmissionBarrier) throws {
        try attachUpdateAdmissionBoundary(.init(machine: barrier))
    }

    func attachUpdateAdmissionBoundary(_ boundary: UpdateAdmissionBoundary) throws {
        try running()
        guard entries.isEmpty, releaseActivity != nil, updateAdmission == nil else { throw ApprovalCoordinatorError.invalidConfiguration }
        guard boundary.accountID == nil || boundary.accountID == account else { throw ApprovalCoordinatorError.invalidConfiguration }
        try boundary.validate(); updateAdmission = boundary
        try restoreUpdateAdmissionDrain()
    }

    /// Only request creation uses this gate. Delivery, decisions, expiry, and existing execution retain their normal lifetime.
    func acquireUpdateAdmission() throws -> UpdateAdmissionLease? {
        guard let updateAdmission else { return nil }
        try running()
        return try updateAdmission.acquireAdmission()
    }

    /// Restore retained closure before listeners start. This read never enables a scheduling policy or migrates storage.
    func restoreUpdateAdmissionDrain() throws {
        let intent = try read { try $0.retainedUpdateSchedulingIntentForAdmission() }
        try synchronizeUpdateAdmission(intent)
    }

    private func holdUpdateDrain(for action: UpdateSchedulingAction?) throws {
        guard action == .installWhenCurrentWorkFinishes, let updateAdmission else { return }
        if let accountUpdateDrain { try accountUpdateDrain.validate() }
        else { accountUpdateDrain = try updateAdmission.beginAccountDrain() }
    }

    private func synchronizeUpdateAdmission(_ intent: UpdateSchedulingIntent?) throws {
        try updateAdmission?.validate()
        if intent?.requestedAction == .installWhenCurrentWorkFinishes { try holdUpdateDrain(for: intent?.requestedAction) }
        else { accountUpdateDrain?.close(); accountUpdateDrain = nil }
    }

    /// Product pairing requires the independent store. Unpaired owners remain internal component fixtures only.
    func requirePairingCheckpoint() throws {
        try running()
        guard checkpointed != nil else { throw ApprovalCoordinatorError.unavailable }
    }

    /// Validate live setup without advancing the request clock or changing its deadlines.
    func requireLiveGatewaySetup(clockEpoch: UUID) throws {
        try requirePairingCheckpoint()
        guard self.clockEpoch == clockEpoch else { throw ApprovalCoordinatorError.invalidClock }
        _ = try read { _ in true }
    }

    func revokePairedPhone(_ selection: PairedPhoneSelection, eventID: Data,
                           verifyHost: (JournalTransaction) throws -> Void, recheckAdministrator: () throws -> Void) throws -> PhoneRevocationStatus {
        guard selection.macID == mac, selection.accountID == account else { throw AuthorityPairingSetupError.wrongScope }
        let current = try read { tx in
            try verifyHost(tx)
            return try tx.approvalTrustSnapshot().revision
        }
        guard current == selection.revision else { return .staleSelection }
        return try write { tx in
            try verifyHost(tx)
            try recheckAdministrator()
            if let predecessor = try tx.approvalEnrollments().first(where: { DeliveryRecipient($0) == selection.phone }),
               !predecessor.approval.active,
               try tx.removeRecoveryStageForRevocation(phoneID: selection.phone.phoneID,
                                                        enrollmentEpoch: selection.phone.enrollmentEpoch, writer: writer) {
                switch predecessor.gatewayRevocation?.progress {
                case .pending: return .gatewayPending
                case .applied: return .gatewayApplied
                case .blocked: return .gatewayBlocked
                case nil: return .revokedOnMac
                }
            }
            return try tx.revokeManagedPhone(selection.phone, expectedTrustRevision: selection.revision,
                eventID: eventID, writer: writer, expectedAuditHead: head(tx))
        }
    }

    func stageRePair(phoneID: Data, proposalDigest: Data, now: () throws -> AuthorityMoment,
                     authorize: () throws -> Void,
                     prepare: (JournalTransaction, AuthorityMoment, PairingRecoveryStage?) throws -> PairingEnrollmentAttempt)
        throws -> PairingEnrollmentAttempt {
        if let existing = try read({ tx -> PairingEnrollmentAttempt? in
            guard let stage = try tx.pendingRecoveryStage(phoneID: phoneID) else { return nil }
            let moment = try now()
            try checkClock(moment)
            guard moment.epoch == stage.incarnation, moment.milliseconds >= stage.started else {
                throw PairingEnrollmentError.expired
            }
            guard moment.milliseconds < stage.deadline else { return nil }
            guard stage.proposalDigest == proposalDigest else { throw PairingRecoveryStageError.pendingForIdentity }
            try authorize()
            return try prepare(tx, moment, stage)
        }) { return existing }

        return try write { tx in
            try authorize()
            let moment = try now()
            try checkClock(moment)
            let attempt = try prepare(tx, moment, nil)
            let stage = try attempt.recoveryStage()
            guard stage.transcript.phone.scope.phoneID == phoneID, stage.proposalDigest == proposalDigest else {
                throw PairingEnrollmentError.wrongContext
            }
            let ready = try now()
            try checkClock(ready)
            guard try !isDue(stage, at: ready) else { throw PairingEnrollmentError.expired }
            try tx.reserveRecoveryStage(stage, now: ready)
            return attempt
        }
    }

    func expireRePair(_ attempt: PairingEnrollmentAttempt, now: () throws -> AuthorityMoment) throws -> Bool {
        let identity = try attempt.recoveryStage()
        let status = try read { tx -> (terminal: Bool, due: PairingRecoveryStage?) in
            guard let stage = try tx.recoveryStage(setupID: identity.transcript.setupID) else {
                throw PairingRecoveryStageError.noPendingStage
            }
            try requireSameStage(stage, as: identity)
            guard stage.state == .pending else { return (true, nil) }
            let moment = try now()
            try checkClock(moment)
            return (false, try isDue(stage, at: moment) ? stage : nil)
        }
        guard let due = status.due else { return status.terminal }
        return try write { tx in
            let moment = try now()
            try checkClock(moment)
            guard try isDue(due, at: moment) else { throw PairingEnrollmentError.expired }
            try tx.expireRecoveryStage(due)
            return true
        }
    }

    func discardExpiredRePair(setupID: Data, digest: Data, verifyHost: (JournalTransaction) throws -> Void,
                              authorize: () throws -> Void) throws {
        try write { tx in
            try verifyHost(tx)
            try authorize()
            let phoneID = try tx.discardExpiredRecoveryStage(setupID: setupID, digest: digest)
            try tx.appendRecoveryStageEvent(phoneID: phoneID, writer: writer, authentication: .localAdministrator, reason: .userCancelled)
        }
    }

    private func requireSameStage(_ stage: PairingRecoveryStage, as attempt: PairingRecoveryStage) throws {
        guard stage.transcriptDigest == attempt.transcriptDigest, stage.proposalDigest == attempt.proposalDigest,
              stage.incarnation == attempt.incarnation, stage.started == attempt.started, stage.deadline == attempt.deadline else {
            throw PairingRecoveryStageError.noPendingStage
        }
    }

    private func isDue(_ stage: PairingRecoveryStage, at moment: AuthorityMoment) throws -> Bool {
        guard moment.epoch == stage.incarnation, moment.milliseconds >= stage.started else {
            throw PairingEnrollmentError.expired
        }
        return moment.milliseconds >= stage.deadline
    }

    /// Local setup only. The host rechecks administrator consent inside the checkpointed commit.
    /// A signing failure after commit is ambiguous; recover the retained receipt instead of enrolling again.
    func commitPairing(_ attempt: PairingEnrollmentAttempt, biometricProof: Data, authorityPublicKey: Data,
                       addEventID: Data, removalEventID: Data?, receiptTimeMs: UInt64?, gateway: EnrollmentGatewayRemoval?,
                       verifyHost: (JournalTransaction) throws -> Void, recheckAdministrator: () throws -> Void,
                       now: () throws -> AuthorityMoment, sign: (Data) throws -> Data)
        throws -> (revision: UUID, receipt: Data, gatewayControl: GatewayAuthorityEnvelope?) {
        let transcript = attempt.transcript
        guard transcript.phone.scope.macID == mac, transcript.phone.scope.accountID == account,
              transcript.macAuthorityKey == authorityPublicKey else { throw PairingEnrollmentError.wrongContext }
        let committedResult: Result<(revision: UUID, gatewayControl: GatewayAuthorityEnvelope?), any Error> = try write { tx in
            try verifyHost(tx)
            try recheckAdministrator()
            var recoveryStage: PairingRecoveryStage?
            if attempt.recoveryProposalDigest != nil {
                guard let stage = try tx.recoveryStage(setupID: transcript.setupID),
                      stage.state == .pending else { throw PairingRecoveryStageError.noPendingStage }
                try requireSameStage(stage, as: attempt.recoveryStage())
                let moment = try now()
                try checkClock(moment)
                if try isDue(stage, at: moment) {
                    try tx.expireRecoveryStage(stage)
                    return .failure(PairingEnrollmentError.expired)
                }
                do { try attempt.validateEnrollmentHistory(tx) }
                catch let error as EnrollmentJournalError where error == .unavailableEnrollment || error == .recoveryRequired || error == .reusedIdentity {
                    try tx.removePendingRecoveryStage(stage)
                    try tx.appendRecoveryStageEvent(phoneID: transcript.phone.scope.phoneID, writer: writer,
                                                    authentication: .system, reason: .bindingMismatch)
                    return .failure(error)
                }
                recoveryStage = stage
            }
            let committed = try attempt.commit(transaction: tx, biometricProof: biometricProof, writer: writer,
                expectedAuditHead: head(tx), addEventID: addEventID, removalEventID: removalEventID,
                receiptTimeMs: receiptTimeMs, gateway: gateway, now: {
                    let moment = try now(); try checkClock(moment); return moment
                })
            if let recoveryStage { try tx.removePendingRecoveryStage(recoveryStage) }
            return .success(committed)
        }
        let committed = try committedResult.get()
        let receipt = try retainedPairingReceipt(setupID: transcript.setupID, phoneID: transcript.phone.scope.phoneID,
            epoch: transcript.phone.scope.enrollmentEpoch, authorityPublicKey: authorityPublicKey,
            verifyHost: verifyHost, sign: sign)
        guard let receipt else { throw EnrollmentJournalError.unavailableEnrollment }
        return (committed.revision, receipt, committed.gatewayControl)
    }

    /// The transport supplies the authenticated binding. Expiry does not undo an already durable enrollment.
    func pairingReceipt(setupID: Data, binding: AuthorityPeerBinding, authorityPublicKey: Data,
                        verifyHost: (JournalTransaction) throws -> Void, sign: (Data) throws -> Data) throws -> Data? {
        guard binding.scope.macID == mac, binding.scope.accountID == account else { throw PairingEnrollmentError.wrongContext }
        return try retainedPairingReceipt(setupID: setupID, phoneID: binding.scope.phoneID,
            epoch: binding.scope.enrollmentEpoch, authorityPublicKey: authorityPublicKey,
            verifyHost: { tx in try verifyHost(tx); try tx.requireDirectApprovalBinding(binding) }, sign: sign)
    }

    /// Returns only proof for the exact authenticated attempt in the verified journal.
    func recoverPairing(_ query: PairingRecoveryQuery, signingInput: Data, proof: Data,
                        authorityPublicKey: Data, now: () throws -> AuthorityMoment,
                        verifyHost: (JournalTransaction) throws -> Void,
                        sign: (Data) throws -> Data) throws -> PairingRecoveryFrame {
        guard query.scope.macID == mac, query.scope.accountID == account else { return .refused }
        struct Evidence {
            let transcript: PairingTranscript
            let expiryReason: PairingExpiryReason?
        }
        func retained(_ tx: JournalTransaction) throws -> Evidence? {
            try verifyHost(tx)
            let transcript: PairingTranscript
            let expiryReason: PairingExpiryReason?
            if let committed = try tx.committedPairing(setupID: query.setupID,
                    authenticatedPhoneID: query.scope.phoneID,
                    authenticatedEnrollmentEpoch: query.scope.enrollmentEpoch) {
                transcript = committed
                expiryReason = nil
            } else {
                guard let stage = try tx.recoveryStage(setupID: query.setupID),
                      let reason = stage.state.expiryReason else { return nil }
                transcript = stage.transcript
                expiryReason = reason
            }
            guard transcript.phone.scope == query.scope, transcript.macAuthorityKey == authorityPublicKey,
                  try transcript.digest() == query.transcriptDigest else { return nil }
            return Evidence(transcript: transcript, expiryReason: expiryReason)
        }

        try checkClock(now())
        guard let evidence = try read(retained),
              let key = try? P256.Signing.PublicKey(x963Representation: evidence.transcript.transportKey.publicKey),
              let signature = try? P256.Signing.ECDSASignature(rawRepresentation: proof),
              key.isValidSignature(signature, for: signingInput) else { return .refused }
        let result: PairingRecoveryFrame
        if let reason = evidence.expiryReason {
            let input = try PairingExpiryReceipt.signingInput(transcript: evidence.transcript, reason: reason)
            let receipt = try PairingExpiryReceipt(transcript: evidence.transcript, reason: reason, signature: sign(input))
            guard try receipt.verify(transcript: evidence.transcript) else { return .refused }
            result = .expired(receipt)
        } else {
            let signature = try sign(evidence.transcript.signingInput(purpose: .macCommit))
            guard try evidence.transcript.verify(signature: signature, publicKey: authorityPublicKey,
                    purpose: .macCommit) else { return .refused }
            result = .committed(signature: signature)
        }

        try checkClock(now())
        guard let current = try read(retained), current.expiryReason == evidence.expiryReason,
              try current.transcript.encode() == evidence.transcript.encode() else { return .refused }
        return result
    }

    private func retainedPairingReceipt(setupID: Data, phoneID: Data, epoch: Data, authorityPublicKey: Data,
                                       verifyHost: (JournalTransaction) throws -> Void, sign: (Data) throws -> Data) throws -> Data? {
        func retained(_ tx: JournalTransaction) throws -> PairingTranscript? {
            try verifyHost(tx)
            guard let transcript = try tx.committedPairing(setupID: setupID, authenticatedPhoneID: phoneID,
                authenticatedEnrollmentEpoch: epoch) else { return nil }
            guard transcript.phone.scope.macID == mac, transcript.phone.scope.accountID == account,
                  transcript.macAuthorityKey == authorityPublicKey else { throw PairingEnrollmentError.wrongContext }
            return transcript
        }
        guard let transcript = try read(retained) else { return nil }
        let receipt = try sign(transcript.signingInput(purpose: .macCommit))
        guard try transcript.verify(signature: receipt, publicKey: authorityPublicKey, purpose: .macCommit) else {
            throw PairingEnrollmentError.invalidProof
        }
        guard let current = try read(retained), try current.encode() == transcript.encode() else {
            throw EnrollmentJournalError.unavailableEnrollment
        }
        return receipt
    }

    deinit { close() }

    /// Retires live requests and their OS resources. The journal owner closes storage separately.
    /// This does not overwrite durable decisions or claim an execution outcome.
    public func close() {
        stopped = true
        accountUpdateDrain?.close(); accountUpdateDrain = nil
        for entry in entries.values {
            notifyCommandTerminal(entry, outcome: .unknown)
            entry.command?.close()
            entry.activity?.close()
        }
        entries.removeAll(); expiryNotifications.removeAll(); retainedBytes = 0; deliveryBytes = 0
        wakePublication.close(); phonePushMappingObservations.removeAll()
    }

    /// Transfers the command once. Callers cannot reuse the command or its aliases after this call.
    /// The draft must contain its exact capture and the command action set.
    /// A first transfer owns resources on success or failure. A repeated transfer leaves the existing owner intact.
    /// The host must complete current elevation-policy validation and admission storage gates first.
    /// This owner reserves the submission ID and nonce in the request creation transaction.
    /// The clock callback runs after the OS recheck. It must not reenter this owner or the journal.
    public func admitCommand(_ command: sending RetainedCommandCapture, draft: ApprovalRequestDraft, currentPolicy: XPCPeerPolicy,
                             now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                             checkCancellation: () throws -> Void = {}) throws -> IssuedRequestPayload {
        try admitCommand(command, draft: draft, now: now, receiptTimeMs: receiptTimeMs) { _ in
            try command.recheck(currentPolicy: currentPolicy, checkCancellation: checkCancellation)
        }
    }

    /// Internal fixture policy seam. Tests retain aliases only to inspect OS cleanup under serialized access.
    /// Production always uses the exclusive transfer and protected release policy above.
    func admitCommand(_ command: RetainedCommandCapture, draft: ApprovalRequestDraft, expression: String,
                      userID: uid_t, auditSessionID: au_asid_t?, now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                      checkCancellation: () throws -> Void = {},
                      filesystemProof: () throws -> CommandFilesystemCapture.MetadataProof? = { nil }) throws -> IssuedRequestPayload {
        try admitCommand(command, draft: draft, now: now, receiptTimeMs: receiptTimeMs, filesystemProof: filesystemProof) { checked in
            try command.recheck(expression: expression, userID: userID, auditSessionID: auditSessionID,
                checkCancellation: checkCancellation, filesystemChecked: checked)
        }
    }

    private func admitCommand(_ command: RetainedCommandCapture, draft: ApprovalRequestDraft,
                              now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                              filesystemProof: () throws -> CommandFilesystemCapture.MetadataProof? = { nil },
                              recheck: (Bool) throws -> Void) throws -> IssuedRequestPayload {
        try command.claimForRequestOwner()
        let reply = try command.takeAdmissionReply()
        defer { reply?.close() }
        let payload: IssuedRequestPayload
        var rejection: CommandAdmissionRejectionReason?
        do {
            if let profile = command.admissionProfile, profile.supportsAdmissionResults {
                guard profile.macID == mac, profile.accountID == account else { throw ApprovalCoordinatorError.invalidDraft }
            }
            let actions: Set<CapturedAction> = [.init(choice: .execute, scope: .currentRequest), .init(choice: .decline, scope: .currentRequest)]
            guard draft.contract.requestKind == .command, draft.contract.schemaVersion == command.capture.schemaVersion,
                  draft.capture == command.capture.canonicalBytes, draft.actions.count == actions.count,
                  Set(draft.actions) == actions else {
                rejection = .invalidRequest
                throw ApprovalCoordinatorError.invalidDraft
            }
            let proof: CommandFilesystemCapture.MetadataProof?
            do { proof = try filesystemProof() }
            catch {
                rejection = AuthorityJournal.commandCaptureRefusal(error)
                throw error
            }
            try recheck(proof != nil)
            let moment = try now()
            if let proof {
                do { try command.verifyFilesystemMetadata(proof) }
                catch { rejection = AuthorityJournal.commandCaptureRefusal(error); throw error }
            }
            // Only errors from this owner's admission path can classify a refusal. Callback errors remain uncertain.
            do { payload = try admit(draft, command: command, now: moment, receiptTimeMs: receiptTimeMs) }
            catch { rejection = Self.admissionRejection(error); throw error }
        } catch {
            let outcome = rejectionOutcome(command, rejection: rejection, error: error)
            try? sendAdmissionOutcome(outcome, command: command, reply: reply)
            command.close(); throw error
        }
        // Admission is complete. Reply loss must not enter rejection cleanup or close the retained command.
        if command.admissionProfile?.supportsAdmissionResults == true, let callerRequest = entries[payload.requestID]?.callerRequest {
            do { try sendAdmissionOutcome(.admitted(callerRequest), command: command, reply: reply) }
            catch { /* The client observes uncertainty. The admitted request keeps its normal lifetime. */ }
        }
        return payload
    }

    private static func admissionRejection(_ error: Error) -> CommandAdmissionRejectionReason? {
        switch error {
        case ReleaseActivityError.busy: .updateInstalling
        case UpdateAdmissionBarrierError.busy: .updateWaiting
        case ApprovalCoordinatorError.invalidDraft, IssuedRequestError.invalidTimes: .invalidRequest
        case ApprovalCoordinatorError.capacityExceeded, CommandSubmissionReplayError.capacityExceeded: .capacityExceeded
        case DecisionVerificationError.unsupportedContract, IssuedRequestError.unsupportedContract: .unsupported
        case JournalDatabaseError.storage, AuditJournalError.storage, ContinuityStoreError.storage: .storageUnavailable
        default: nil
        }
    }

    var commandAdmissionEpoch: Data { writer.epoch }
    func retainsCommandSubmission(_ submission: CapturedSubmission) -> Bool {
        entries.values.contains { entry in
            guard let prior = entry.command?.capture.submission else { return false }
            return prior.id == submission.id || prior.nonce == submission.nonce
        }
    }

    private func rejectionOutcome(_ command: RetainedCommandCapture, rejection: CommandAdmissionRejectionReason?,
                                  error: Error) -> CommandAdmissionOutcome {
        if error as? CommandSubmissionReplayError == .alreadyReserved { return .uncertain(.duplicateSubmission) }
        guard let rejection, command.admissionProfile?.supportsAdmissionResults == true else {
            return .uncertain(.admissionRejected)
        }
        let submission = command.capture.submission
        // Check retained requests as well as historical reservations. A refusal cannot contradict either owner.
        guard !retainsCommandSubmission(submission) else { return .uncertain(.duplicateSubmission) }
        do {
            let reserved = try read { tx in
                let trust = try tx.approvalTrustSnapshot()
                guard trust.macID == mac, trust.accountID == account else { throw JournalDatabaseError.wrongScope }
                _ = try head(tx)
                return try tx.commandSubmissionReserved(submission)
            }
            guard !reserved else { return .uncertain(.duplicateSubmission) }
            let retry: CommandAdmissionRetryClass
            switch rejection {
            case .updateInstalling: retry = .updateInstalling
            case .updateWaiting: retry = .updateWaiting
            case .storageUnavailable: retry = .storageUnavailable
            default: retry = .never
            }
            return .notAdmitted(rejection, retry)
        } catch { return .uncertain(.storageFailure) }
    }

    private func sendAdmissionOutcome(_ outcome: CommandAdmissionOutcome, command: RetainedCommandCapture,
                                      reply: MachCommandReplyRight?) throws {
        guard let profile = command.admissionProfile, profile.supportsAdmissionResults, let reply else { return }
        guard profile.macID == mac, profile.accountID == account else { throw CommandAdmissionResultError.wrongBinding }
        let payload = CommandAdmissionResultPayload(profile: profile, submission: command.capture.submission,
            submissionDigest: command.submissionDigest, outcome: outcome)
        try reply.send(payload.canonicalBytes, timeoutMilliseconds: 5000)
    }

    /// Admits a non-command adapter draft. Commands require the retained-object transfer in `admitCommand`.
    public func admit(_ draft: ApprovalRequestDraft, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> IssuedRequestPayload {
        guard draft.contract.requestKind != .command else { throw ApprovalCoordinatorError.invalidDraft }
        return try admit(draft, command: nil, now: now, receiptTimeMs: receiptTimeMs)
    }

    /// Synthetic lifecycle fixture only. This method does not authenticate or retain command OS objects.
    func admitFixture(_ draft: ApprovalRequestDraft, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> IssuedRequestPayload {
        try admit(draft, command: nil, now: now, receiptTimeMs: receiptTimeMs)
    }

    private func admit(_ draft: ApprovalRequestDraft, command: RetainedCommandCapture?, now: AuthorityMoment,
                       receiptTimeMs: UInt64?) throws -> IssuedRequestPayload {
        try checkClock(now)
        let admission = try acquireUpdateAdmission()
        defer { admission?.close() }
        guard draft.firstObservedAt.epoch == clockEpoch, draft.firstObservedAt.milliseconds <= now.milliseconds,
              now.milliseconds < draft.deadlineMilliseconds,
              draft.observationID == nil || draft.observationID?.count == 16,
              draft.estimatedLifetimeMilliseconds == nil || draft.estimatedLifetimeMilliseconds! > 0 else {
            throw ApprovalCoordinatorError.invalidDraft
        }
        let orphanedExpiries = expiryNotifications.keys.lazy.filter { self.entries[$0] == nil }.count
        guard entries.count + orphanedExpiries < maximumRequests else { throw ApprovalCoordinatorError.capacityExceeded }
        let payload = try IssuedRequestPayload(contract: draft.contract, macID: mac, accountID: account,
            requestID: random(16), challenge: random(32), requiredFeatures: draft.requiredFeatures,
            createdUnixMilliseconds: draft.createdUnixMilliseconds, expiresUnixMilliseconds: draft.expiresUnixMilliseconds,
            canonicalCapture: draft.capture, permittedActions: draft.actions, bodyLimits: requestLimits, captureLimits: captureLimits)
        let digest = try payload.requestDigest(bodyLimits: requestLimits, signingLimits: signingLimits)
        let bytes = try payload.encode(limits: requestLimits).count
        guard bytes <= maximumRetainedBytes - retainedBytes, entries[payload.requestID] == nil,
              expiryNotifications[payload.requestID] == nil else {
            throw ApprovalCoordinatorError.capacityExceeded
        }
        let callerRequest = try command.map { _ in
            CommandAdmittedRequest(requestID: payload.requestID, requestToken: try random(32), challenge: payload.challenge)
        }
        let retained = try RetainedApprovalRequest(payload: payload, phase: .queued, admittedAt: draft.firstObservedAt,
            deadlineMilliseconds: draft.deadlineMilliseconds)
        let category = category(payload.contract.requestKind)
        let observationID = try draft.observationID ?? random(16)
        let activity = try releaseActivity?.acquireShared()
        var transferred = false
        defer { if !transferred { activity?.close() } }
        try writeObservingReplayCapacity(command == nil ? nil : .commandSubmissions) { tx in
            let trust = try tx.approvalTrustSnapshot()
            guard trust.allowedContracts.contains(payload.contract), let features = trust.authorityCapabilities.contracts[payload.contract],
                  payload.requiredFeatures.isSubset(of: features) else { throw DecisionVerificationError.unsupportedContract }
            guard try !tx.hasConsumed(requestID: payload.requestID) else { throw ApprovalCoordinatorError.invalidDraft }
            if let command {
                let reservation = try CommandSubmissionReservation(macID: mac, accountID: account, submission: command.capture.submission,
                    captureDigest: Data(SHA256.hash(data: command.capture.canonicalBytes)))
                _ = try tx.reserveCommandSubmission(reservation)
                try tx.bindCommandRetirement(submissionID: reservation.submission.id, requestID: payload.requestID)
            }
            try append(tx, requestID: payload.requestID, category: category, kind: .requestCreated, outcome: .pending,
                reason: .none, receiptTimeMs: receiptTimeMs)
        }
        entries[payload.requestID] = Entry(state: ApprovalRequestState(requestKind: payload.contract.requestKind, macID: mac, accountID: account, requestDigest: digest, challenge: payload.challenge,
            reason: .none, terminalAt: nil, decisionPhoneID: nil, requestID: payload.requestID, phase: .queued,
            revision: 1, firstObservedAt: draft.firstObservedAt, deadlineMilliseconds: draft.deadlineMilliseconds),
            contract: payload.contract, permittedActions: Set(payload.permittedActions), observationID: observationID,
            estimatedLifetimeMilliseconds: draft.estimatedLifetimeMilliseconds, lateObservation: draft.lateObservation,
            retained: retained, command: command, callerRequest: callerRequest, activity: activity, category: category, byteCount: bytes)
        transferred = true
        retainedBytes += bytes
        return payload
    }

    public func state(requestID: Data) throws -> ApprovalRequestState {
        try running()
        _ = try read { try head($0) }
        guard let entry = entries[requestID] else { throw ApprovalCoordinatorError.unknownRequest }
        return entry.state
    }

    /// A snapshot for signing or delivery. Refresh under the same service serialization before dispatching any transport work.
    public func pendingRequest(requestID: Data, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> RetainedApprovalRequest {
        try pending(requestID, now: now, receiptTimeMs: receiptTimeMs)
    }

    public func markPresented(requestID: Data, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> ApprovalRequestState {
        let retained = try pending(requestID, now: now, receiptTimeMs: receiptTimeMs)
        if retained.phase == .presented { return try state(requestID: requestID) }
        return try replace(requestID, phase: RequestLifecycle.transition(from: retained.phase, event: .present), reason: .none, now: now)
    }

    /// Expires elapsed requests and returns unreported committed expiries from every path once.
    /// Reconcile this batch under the same service serialization. Audit commits before live state changes.
    public func expirePending(now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> [ApprovalRequestState] {
        try checkClock(now)
        let expired = entries.keys.filter { id in
            guard let retained = entries[id]?.retained else { return false }
            return (retained.phase == .queued || retained.phase == .presented) && now.milliseconds >= retained.deadlineMilliseconds
        }.sorted { $0.lexicographicallyPrecedes($1) }
        try write { tx in
            _ = try head(tx)
            if checkpointed != nil { try tx.expireDueRecoveryStages(now: now) }
            for id in expired {
                guard let entry = entries[id] else { throw ApprovalCoordinatorError.unknownRequest }
                try append(tx, requestID: id, category: entry.category, kind: .expired, outcome: .expired,
                    reason: .authorizationExpired, receiptTimeMs: receiptTimeMs)
            }
        }
        for id in expired { _ = try replace(id, phase: .expired, reason: .authorizationExpired, now: now) }
        let notifications = expiryNotifications.keys.sorted { $0.lexicographicallyPrecedes($1) }.map { expiryNotifications[$0]! }
        expiryNotifications.removeAll(keepingCapacity: true)
        return notifications
    }

    func retirePendingForUninstall(now: AuthorityMoment, receiptTimeMs: UInt64?) throws {
        guard try releaseActivity?.isUninstalling(macID: mac) == true else { return }
        let pending = entries.keys.filter { id in
            entries[id]?.retained.map { $0.phase == .queued || $0.phase == .presented } == true
        }.sorted { $0.lexicographicallyPrecedes($1) }
        for id in pending {
            _ = try retirePending(requestID: id, reason: .cancelled, now: now, receiptTimeMs: receiptTimeMs)
        }
    }

    /// A Mac-observed pending lifecycle change. A phone decline must use its signed decision instead.
    public func retirePending(requestID: Data, reason: PendingRequestRetirement, now: AuthorityMoment,
                              receiptTimeMs: UInt64?) throws -> ApprovalRequestState {
        try checkClock(now)
        guard let entry = entries[requestID], let retained = entry.retained,
              retained.phase == .queued || retained.phase == .presented else { throw ApprovalCoordinatorError.notPending }
        let event: RequestEvent, auditReason: AuditReason, statusReason: RequestStatusReason
        switch reason {
        case .cancelled: event = .cancel; auditReason = .userCancelled; statusReason = .userCancelled
        case .deadlineElapsed:
            guard now.milliseconds >= retained.deadlineMilliseconds else { throw ApprovalCoordinatorError.invalidDraft }
            event = .expire; auditReason = .authorizationExpired; statusReason = .authorizationExpired
        case .targetTimedOut: event = .expire; auditReason = .targetTimedOut; statusReason = .targetTimedOut
        case .targetDisappeared: event = .loseTarget; auditReason = .targetDisappeared; statusReason = .targetDisappeared
        case .authorityRestart: event = .restartAuthority; auditReason = .authorityRestarted; statusReason = .authorityRestarted
        }
        let phase = try RequestLifecycle.transition(from: retained.phase, event: event)
        let kind: AuditEventKind = phase == .expired ? .expired : phase == .unknown ? .unknownOutcome : .cancelled
        let outcome: AuditOutcome = phase == .expired ? .expired : phase == .unknown ? .unresolved : .noDispatch
        try write { try append($0, requestID: requestID, category: entry.category, kind: kind,
            outcome: outcome, reason: auditReason, receiptTimeMs: receiptTimeMs) }
        return try replace(requestID, phase: phase, reason: statusReason, now: now)
    }

    /// The authenticated channel supplies phone and epoch. Incoming decision bytes never supply trusted enrollment or retained state.
    public func consume(canonicalDecision: Data, signature: Data, authenticatedPhoneID: Data, authenticatedEnrollmentEpoch: Data,
                        now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> ConsumptionReceipt {
        guard try releaseActivity?.isUninstalling(macID: mac) != true else { throw ApprovalCoordinatorError.notPending }
        try checkClock(now)
        let decision = try DecisionPayload.decode(canonicalDecision, limits: decisionLimits)
        guard decision.phoneID == authenticatedPhoneID else { throw ApprovalCoordinatorError.wrongPhone }
        let retained = try pending(decision.requestID, now: now, receiptTimeMs: receiptTimeMs)
        let (receipt, enrollment) = try writeObservingReplayCapacity(.consumedRequests) { tx in
            let trust = try tx.requestDeliveryTrust()
            guard let enrollment = trust.enrollments.first(where: {
                $0.approval.phoneID == authenticatedPhoneID && $0.epoch == authenticatedEnrollmentEpoch && $0.approval.active
            }) else { throw EnrollmentJournalError.unavailableEnrollment }
            let receipt = try tx.consume(canonicalDecision: canonicalDecision, signature: signature, retained: retained,
                expectedTrustRevision: trust.approval.revision, now: now, eventID: random(16), receiptTimeMs: receiptTimeMs,
                writer: writer, expectedHead: head(tx), requestLimits: requestLimits, signingLimits: signingLimits)
            guard let key = enrollment.approval.keys.first(where: { $0.id == decision.keyID }) else {
                throw DecisionVerificationError.wrongKey
            }
            return (receipt, CommandApprovalEnrollment(epoch: enrollment.epoch, key: key))
        }
        if retained.payload.contract.requestKind == .command, receipt.event.outcome == .accepted {
            entries[decision.requestID]?.commandApprovalEnrollment = enrollment
        }
        _ = try replace(decision.requestID, phase: receipt.event.outcome == .noDispatch ? .declined : .authorized,
            reason: receipt.event.outcome == .noDispatch ? .declined : .none, now: now, decisionPhoneID: receipt.decision.phoneID)
        return receipt
    }

    var routingScope: (macID: Data, accountID: Data) { (mac, account) }
    /// Read the current persisted mode under the same continuity boundary as request delivery.
    public func localRoutingState() throws -> RoutingState {
        try running()
        return try read { tx in _ = try head(tx); return try tx.routingState() }
    }
    /// The host authenticates the local Mac control surface. Phone and transport endpoints must never call this method.
    public func setLocalRoutingMode(_ mode: RoutingMode, expectedRevision: UInt64, now: AuthorityMoment,
                                    receiptTimeMs: UInt64?) throws -> RoutingState {
        try checkClock(now)
        let event = try random(16)
        return try write { tx in
            try tx.setLocalRoutingMode(mode, expectedRevision: expectedRevision, eventID: event, receiptTimeMs: receiptTimeMs,
                writer: writer, expectedAuditHead: head(tx))
        }
    }

    /// Serve one enrolled phone under the authority serialization boundary. Callbacks must not reenter.
    /// A consumed Away operation can outlive its reply. Reconciliation signs current state without repeating the mutation.
    public func phoneRouting(_ frame: PhoneRoutingFrame, binding: AuthorityPeerBinding, authorityPublicKey: Data,
                             now: () throws -> AuthorityMoment, wallTime: () -> UInt64?,
                             routing: (ApprovalRequestCoordinator, AuthorityMoment) throws -> PresenceRouting,
                             signer: (Data) throws -> Data) throws -> PhoneRoutingFrame {
        _ = try frame.encode()
        guard binding.scope.macID == mac, binding.scope.accountID == account,
              authorityPublicKey.count == 65, authorityPublicKey.first == 4,
              (try? P256.Signing.PublicKey(x963Representation: authorityPublicKey)) != nil else {
            throw DecisionVerificationError.invalidTrustedState
        }
        switch frame { case .status, .challenge, .apply: break; default: throw AuthorityXPCError.invalidMessage }
        let initial = try now(); try checkClock(initial)
        let original = try routingState(binding: binding)
        _ = try RoutingWireProjection.make(original, routing: routing(self, initial))
        var outcome = RoutingStatusOutcome.status
        var challenge: Data?, digest: Data?, appliedRevision: UInt64?
        var issuedChallenge: RoutingAwayControl?, challengeIssuedAt: AuthorityMoment?
        switch frame {
        case .status: break
        case .challenge(_, let expected):
            guard let wall = wallTime() else { throw RoutingJournalError.invalidClock }
            let moment = try now(); try checkClock(moment)
            do {
                let control = try write { tx in
                    try tx.requireDirectApprovalBinding(binding)
                    return try tx.issueRoutingChallenge(authenticatedPhoneID: binding.scope.phoneID,
                        authenticatedEnrollmentEpoch: binding.scope.enrollmentEpoch, expectedTrustRevision: binding.revision,
                        expectedRoutingRevision: expected, nowUnixMillis: wall, now: moment)
                }
                challenge = try control.encode(limits: .init(maxBytes: 1024, maxDepth: 2, maxItems: 32)); outcome = .challenge
                issuedChallenge = control; challengeIssuedAt = moment
            } catch RoutingJournalError.conflict { outcome = .conflict }
        case .apply(_, let control, let signature):
            guard let wall = wallTime() else { throw RoutingJournalError.invalidClock }
            let moment = try now(); try checkClock(moment)
            digest = Data(SHA256.hash(data: control))
            let event = try random(16)
            do {
                let receipt = try write { tx in
                    try tx.requireDirectApprovalBinding(binding)
                    return try tx.applyRoutingAway(canonicalPayload: control, signature: signature,
                        authenticatedPhoneID: binding.scope.phoneID, authenticatedEnrollmentEpoch: binding.scope.enrollmentEpoch,
                        expectedTrustRevision: binding.revision, nowUnixMillis: wall, now: moment,
                        eventID: event, writer: writer, expectedAuditHead: head(tx))
                }
                appliedRevision = receipt.state.revision; outcome = .applied
            } catch RoutingJournalError.conflict { outcome = .conflict }
        default: throw AuthorityXPCError.invalidMessage
        }
        let inputLimits = try CBORLimits(maxBytes: 3200, maxDepth: 2, maxItems: 16)
        for _ in 0..<2 {
            let sampled = try now(); try checkClock(sampled)
            let state = try routingState(binding: binding)
            let observed = try routing(self, sampled)
            if let bytes = challenge {
                let control = try RoutingAwayControl.decode(bytes, limits: .init(maxBytes: 1024, maxDepth: 2, maxItems: 32))
                if control.expectedRevision != state.revision { challenge = nil; issuedChallenge = nil; challengeIssuedAt = nil; outcome = .conflict }
            }
            let response = try RoutingStatusResponse(scope: binding.scope, queryNonce: frame.queryNonce, outcome: outcome,
                clockEpoch: withUnsafeBytes(of: sampled.epoch.uuid) { Data($0) }, sampledAtMilliseconds: sampled.milliseconds,
                state: RoutingWireProjection.make(state, routing: observed), canonicalChallenge: challenge,
                controlDigest: digest, appliedRevision: appliedRevision)
            let body = try response.encode()
            let input = try RoutingStatusSigningInput.make(wireVersion: 1, canonicalPayload: body, inputLimits: inputLimits)
            let signature = try signer(input)
            guard try RoutingStatusSignature.verify(signature: signature, publicKey: authorityPublicKey,
                wireVersion: 1, canonicalPayload: body, inputLimits: inputLimits) else { throw DecisionVerificationError.invalidSignature }
            let final = try now(); try checkClock(final)
            if let control = issuedChallenge, let issuedAt = challengeIssuedAt {
                let deadline = issuedAt.milliseconds.addingReportingOverflow(control.expiresAtUnixMillis - control.issuedAtUnixMillis)
                guard !deadline.overflow, final.milliseconds < deadline.partialValue, let wall = wallTime(),
                      wall >= control.issuedAtUnixMillis, wall < control.expiresAtUnixMillis else { throw RoutingJournalError.expired }
            }
            let current = try routingState(binding: binding)
            guard current == state, try routing(self, final) == observed else { continue }
            return .response(queryNonce: frame.queryNonce, canonicalPayload: body, signature: signature)
        }
        throw ApprovalCoordinatorError.unavailable
    }
    private func routingState(binding: AuthorityPeerBinding) throws -> RoutingState {
        try read { tx in
            _ = try head(tx); try tx.requireDirectApprovalBinding(binding)
            return try tx.routingState()
        }
    }

    /// Read audit history for one current enrolled phone. The host serializes this call with all authority changes.
    /// Signing occurs outside the read transaction. Callbacks must not await, reenter or mutate this owner.
    public func phoneAudit(_ frame: PhoneAuditFrame, binding: AuthorityPeerBinding, authorityPublicKey: Data,
                           maximumFrameBytes: Int, now: () throws -> AuthorityMoment,
                           validateTransport: (JournalTransaction) throws -> Void = { _ in },
                           signer: @escaping (Data) throws -> Data) throws -> PhoneAuditFrame {
        guard frame.isQuery, try frame.encode().count <= PhoneAuditFrame.maximumQueryBytes else {
            throw AuthorityXPCError.invalidMessage
        }
        guard binding.scope.macID == mac, binding.scope.accountID == account else {
            throw DecisionVerificationError.invalidTrustedState
        }
        let limits = try AuditReplyLimits.phoneFrame(maximumBytes: maximumFrameBytes)
        let builder = try AuditReplyBuilder(macID: mac, accountID: account, authorityPublicKey: authorityPublicKey,
            limits: limits, signer: signer)
        try checkClock(now())
        let reply: PhoneAuditFrame
        switch frame {
        case .historyQuery(let nonce, let epoch, let after):
            let query = try AuditHistoryRequest(nonce: nonce, epoch: epoch, after: after)
            let reads = try read { tx in
                try validateTransport(tx); try tx.requireDirectApprovalBinding(binding)
                guard let current = try tx.epoch(writer.epoch) else { throw AuditJournalError.unavailableEpoch }
                return (current, try epoch.flatMap { try tx.epoch($0) })
            }
            let signed = try builder.history(query, current: reads.0, queried: reads.1)
            reply = .historyResponse(queryNonce: nonce, canonicalPayload: signed.canonicalBody, signature: signed.signature)
        case .pageQuery(let nonce, let epoch, let generation, let after):
            let query = try AuditPageRequest(nonce: nonce, epoch: epoch, generation: generation, after: after)
            let page = try read { tx in
                _ = try head(tx); try validateTransport(tx); try tx.requireDirectApprovalBinding(binding)
                return try builder.readPage(query, transaction: tx)
            }
            let signed = try builder.page(query, read: page)
            reply = .pageResponse(queryNonce: nonce, canonicalPayload: signed.canonicalBody, signature: signed.signature)
        default: throw AuthorityXPCError.invalidMessage
        }
        try checkClock(now())
        try read { tx in _ = try head(tx); try validateTransport(tx); try tx.requireDirectApprovalBinding(binding) }
        guard try reply.encode().count <= maximumFrameBytes else { throw AuditReplyError.invalidBounds }
        return reply
    }

    /// Prepare bounded wake registrations and withdrawals from current retained requests and journal trust.
    /// The host serializes this operation with authority changes. No asynchronous work or gateway call belongs in this method.
    public func reconcileWakePublications(routing: PresenceRouting, now: AuthorityMoment,
                                          receiptTimeMs: UInt64?) throws -> RetainedWakePublicationSnapshot {
        try checkClock(now)
        let trust = try wakeDeliveryTrust()
        return try reconcileWakePublications(routing: routing, now: now, receiptTimeMs: receiptTimeMs, trust: trust)
    }
    func wakeDeliveryTrust() throws -> RequestDeliveryTrust {
        try running()
        return try read { try $0.requestDeliveryTrust() }
    }
    func reconcileWakePublications(routing: PresenceRouting, now: AuthorityMoment, receiptTimeMs: UInt64?,
                                   trust: RequestDeliveryTrust) throws -> RetainedWakePublicationSnapshot {
        try checkClock(now)
        var limited = 0
        for id in entries.keys.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            let state = try deliveryState(requestID: id, now: now, receiptTimeMs: receiptTimeMs)
            guard state.phase == .queued || state.phase == .presented, let retained = entries[id]?.retained else { continue }
            limited += try wakePublication.reconcile(retained, trust: trust, routing: routing, now: now)
        }
        return try wakePublication.snapshot(routing: routing, capacityLimitedRecipients: limited)
    }

    /// A gateway acknowledgment may arrive after the request changes. Recheck before exposing an opaque transport hint.
    public func acknowledgeWakeRegistration(_ delivery: PhoneRequestDelivery, routing: PresenceRouting,
                                            now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> Bool {
        _ = try reconcileWakePublications(routing: routing, now: now, receiptTimeMs: receiptTimeMs)
        return wakePublication.acknowledgeRegistration(delivery)
    }
    /// Clear only the exact retained withdrawal accepted by the gateway. Terminal entry removal does not clear this queue.
    public func acknowledgeWakeWithdrawal(_ delivery: PhoneRequestDelivery) throws -> Bool {
        try running()
        _ = try read { try head($0) }
        return wakePublication.acknowledgeWithdrawal(delivery)
    }
    /// Only the active publisher can acknowledge work. Replacement preserves original grant IDs and deadlines.
    func beginWakePublicationSession(_ id: UUID) throws { try running(); try wakePublication.beginSession(id) }
    func requireWakePublicationSession(_ id: UUID) throws { try running(); try wakePublication.requireSession(id) }
    func endWakePublicationSession(_ id: UUID) {
        wakePublication.endSession(id)
        phonePushMappingObservations = phonePushMappingObservations.filter { $0.value.session != id }
    }

    /// Reconcile queue ownership from current owner state, including terminal states whose capture was released.
    public func reconcileDelivery(requestID: Data, delivery: PendingRequestDelivery, routing: PresenceRouting,
                                  now: AuthorityMoment, receiptTimeMs: UInt64?,
                                  enqueue: (PhoneRequestDelivery) -> Bool) throws -> RequestDeliveryUpdate {
        let current = try deliveryState(requestID: requestID, now: now, receiptTimeMs: receiptTimeMs)
        guard current.phase == .queued || current.phase == .presented else {
            return delivery.close(current: current, routing: routing, now: now)
        }
        guard let retained = entries[requestID]?.retained else { throw ApprovalCoordinatorError.notPending }
        let trust = try read { try $0.requestDeliveryTrust() }
        return delivery.reconcile(current: retained, routing: routing, trust: trust, now: now, enqueue: enqueue)
    }

    /// Recheck current request and journal trust immediately before the first transport handoff.
    /// Prepare asynchronous resources first. The callback must not await, reenter, or mutate authority state.
    /// Return false only if no bytes or work were accepted. Always apply the returned withdrawals, even without a delivery.
    public func handoffDelivery(requestID: Data, delivery: PendingRequestDelivery, deliveryID: UUID,
                                routing: PresenceRouting, now: AuthorityMoment, receiptTimeMs: UInt64?,
                                accept: (PhoneRequestDelivery) -> Bool) throws -> RequestDeliveryDispatch {
        let current = try deliveryState(requestID: requestID, now: now, receiptTimeMs: receiptTimeMs)
        guard current.phase == .queued || current.phase == .presented else {
            return RequestDeliveryDispatch(delivery: nil, update: delivery.close(current: current, routing: routing, now: now))
        }
        guard let retained = entries[requestID]?.retained else { throw ApprovalCoordinatorError.notPending }
        let trust = try read { try $0.requestDeliveryTrust() }
        return delivery.handoff(id: deliveryID, current: retained, routing: routing, trust: trust, now: now, accept: accept)
    }

    /// Builds the signed frame from retained authority state, never from caller-supplied request bytes.
    /// Production supplies its non-exportable authority signer and public key from current local trust.
    /// Keep this call serialized with authority changes. Callbacks must not reenter or mutate this owner.
    /// Sample the clock and presence again after signing; transport acceptance has the same contract as handoffDelivery.
    public func handoffSignedDelivery(requestID: Data, delivery: PendingRequestDelivery, deliveryID: UUID,
                                      authorityPublicKey: Data, maximumBodyBytes: Int,
                                      now: () throws -> AuthorityMoment, routing: () throws -> PresenceRouting,
                                      receiptTimeMs: UInt64?, signer: (Data) throws -> Data,
                                      accept: (PhoneRequestDelivery, Data) -> Bool) throws -> RequestDeliveryDispatch {
        let initialTime = try now()
        let current = try deliveryState(requestID: requestID, now: initialTime, receiptTimeMs: receiptTimeMs)
        guard current.phase == .queued || current.phase == .presented else {
            return RequestDeliveryDispatch(delivery: nil, update: delivery.close(current: current, routing: try routing(), now: initialTime))
        }
        guard let retained = entries[requestID]?.retained else { throw ApprovalCoordinatorError.notPending }
        guard authorityPublicKey.count == 65, authorityPublicKey.first == 4,
              (try? P256.Signing.PublicKey(x963Representation: authorityPublicKey)) != nil else {
            throw DecisionVerificationError.invalidTrustedState
        }
        let body = try retained.payload.encode(limits: requestLimits)
        guard (1...(16_777_216 - ApprovalMessage.overheadBytes)).contains(maximumBodyBytes),
              body.count <= maximumBodyBytes else { throw ApprovalCoordinatorError.capacityExceeded }
        let input = try SigningInput.make(wireVersion: retained.payload.contract.wireVersion,
            messageType: .request, purpose: .issuedRequest, canonicalPayload: body,
            payloadLimits: requestLimits, inputLimits: signingLimits)
        let signature = try signer(input)
        guard try ApprovalSignature.verify(signature: signature, publicKey: authorityPublicKey,
            wireVersion: retained.payload.contract.wireVersion, messageType: .request, purpose: .issuedRequest,
            canonicalPayload: body, payloadLimits: requestLimits, inputLimits: signingLimits) else {
            throw DecisionVerificationError.invalidSignature
        }
        let frame = try ApprovalMessage(wireVersion: retained.payload.contract.wireVersion,
            type: .request, purpose: .issuedRequest, body: body, signature: signature).encode(maximumBodyBytes: maximumBodyBytes)
        let finalRouting = try routing()
        return try handoffDelivery(requestID: requestID, delivery: delivery, deliveryID: deliveryID,
            routing: finalRouting, now: now(), receiptTimeMs: receiptTimeMs) { accept($0, frame) }
    }

    /// Bounded discovery hints for one current enrollment, never approval or delivery acknowledgments.
    /// The host serializes this call with authority changes. Fetch each frame through retainedDeliveryFrame.
    public func pendingDeliveryRequestIDs(binding: AuthorityPeerBinding, routing: PresenceRouting,
                                          now: AuthorityMoment) throws -> [Data] {
        try checkClock(now)
        let trust = try read { transaction in
            try transaction.requireDirectApprovalBinding(binding)
            return try transaction.requestDeliveryTrust()
        }
        guard let stored = trust.enrollments.first(where: {
            $0.approval.phoneID == binding.scope.phoneID && $0.epoch == binding.scope.enrollmentEpoch
        }), stored.approval.active,
              let enrollment = trust.approval.enrollments.first(where: { $0.phoneID == binding.scope.phoneID }),
              enrollment.active else { return [] }
        let recipient = DeliveryRecipient(stored)
        var result: [Data] = []
        for id in entries.keys.sorted(by: { $0.lexicographicallyPrecedes($1) }) {
            guard let retained = entries[id]?.retained,
                  retained.phase == .queued || retained.phase == .presented else { continue }
            let delivery = try deliveryController(requestID: id, retained: retained)
            if delivery.canDiscover(current: retained, routing: routing, authority: trust.approval,
                recipient: recipient, enrollment: enrollment, now: now) { result.append(id) }
        }
        return result
    }

    private func deliveryController(requestID: Data, retained: RetainedApprovalRequest) throws -> PendingRequestDelivery {
        if let existing = entries[requestID]?.delivery { return existing }
        let delivery = try PendingRequestDelivery(request: retained)
        entries[requestID]?.delivery = delivery
        return delivery
    }

    /// Root-owned retry storage for the request-frame provider. Serialize with all authority state.
    /// A returned frame is a possible handoff, not phone receipt or consent. Never persist this cache.
    /// Callbacks must be synchronous and must not reenter or mutate authority state.
    public func retainedDeliveryFrame(binding: AuthorityPeerBinding, requestID: Data, authorityPublicKey: Data,
                                      maximumBodyBytes: Int, now: () throws -> AuthorityMoment,
                                      routing: () throws -> PresenceRouting, receiptTimeMs: UInt64?,
                                      signer: (Data) throws -> Data) throws -> Data? {
        guard (1...(16_777_216 - ApprovalMessage.overheadBytes)).contains(maximumBodyBytes) else {
            throw ApprovalCoordinatorError.invalidConfiguration
        }
        try read { try $0.requireDirectApprovalBinding(binding) }
        let time = try now()
        let state: ApprovalRequestState
        do { state = try deliveryState(requestID: requestID, now: time, receiptTimeMs: receiptTimeMs) }
        catch ApprovalCoordinatorError.unknownRequest { return nil }
        guard state.phase == .queued || state.phase == .presented else { return nil }
        guard let entry = entries[requestID], let retained = entry.retained else { throw ApprovalCoordinatorError.notPending }
        let delivery = try deliveryController(requestID: requestID, retained: retained)
        let currentRouting = try routing()
        let update = try reconcileDelivery(requestID: requestID, delivery: delivery, routing: currentRouting, now: now(),
            receiptTimeMs: receiptTimeMs) { _ in true }
        guard let queued = update.active.first(where: {
            $0.recipient.phoneID == binding.scope.phoneID && $0.recipient.enrollmentEpoch == binding.scope.enrollmentEpoch
        }) else { return nil }
        let cached = entries[requestID]?.frame
        if cached != nil && entries[requestID]?.frameKey != authorityPublicKey { throw DecisionVerificationError.invalidTrustedState }
        if update.dispatched.contains(where: { $0.id == queued.id }) {
            guard let cached else { throw ApprovalCoordinatorError.unavailable }
            guard cached.count <= maximumBodyBytes + ApprovalMessage.overheadBytes else { throw ApprovalCoordinatorError.capacityExceeded }
            return cached
        }
        let cachedSignature = try cached.map {
            try ApprovalMessage.decode($0, maximumBodyBytes: maximumBodyBytes).signature
        }
        var result: Data?
        _ = try handoffSignedDelivery(requestID: requestID, delivery: delivery, deliveryID: queued.id,
            authorityPublicKey: authorityPublicKey, maximumBodyBytes: maximumBodyBytes, now: now, routing: routing,
            receiptTimeMs: receiptTimeMs, signer: { try cachedSignature ?? signer($0) }) { _, frame in
                let previous = entries[requestID]?.frame?.count ?? 0
                let maximum = maximumRetainedBytes + maximumRequests * ApprovalMessage.overheadBytes
                guard frame.count <= maximum - deliveryBytes + previous else { return false }
                entries[requestID]?.frame = frame
                entries[requestID]?.frameKey = authorityPublicKey
                deliveryBytes += frame.count - previous
                result = frame
                return true
            }
        return result
    }

    /// Returns fresh signed state and optionally consumes one authenticated phone decision. It never dispatches a target.
    /// Serialize this call with all authority state. Supply a trusted non-exportable signer; callbacks must not reenter.
    /// A lost reply can follow committed consumption. Reconcile status rather than retrying target execution.
    public func exchangeRequest(binding: AuthorityPeerBinding, requestID: Data, decisionFrame: Data? = nil,
                                refusalAttempt: DecisionRefusalFrame.Attempt? = nil,
                                authorityPublicKey: Data, maximumBodyBytes: Int,
                                now: () throws -> AuthorityMoment, receiptTimeMs: UInt64?,
                                signer: (Data) throws -> Data) throws -> Data? {
        guard requestID.count == 16, (1...(16_777_216 - ApprovalMessage.overheadBytes)).contains(maximumBodyBytes) else {
            throw ApprovalCoordinatorError.invalidConfiguration
        }
        guard authorityPublicKey.count == 65, authorityPublicKey.first == 4,
              (try? P256.Signing.PublicKey(x963Representation: authorityPublicKey)) != nil else {
            throw DecisionVerificationError.invalidTrustedState
        }
        let enrollment = try read { transaction in
            try transaction.requireDirectApprovalBinding(binding)
            guard let enrollment = try transaction.requestDeliveryTrust().enrollments.first(where: {
                $0.approval.phoneID == binding.scope.phoneID && $0.epoch == binding.scope.enrollmentEpoch
            }) else { throw EnrollmentJournalError.unavailableEnrollment }
            return enrollment.approval
        }
        let initialTime = try now()
        let current: ApprovalRequestState
        do { current = try deliveryState(requestID: requestID, now: initialTime, receiptTimeMs: receiptTimeMs) }
        catch ApprovalCoordinatorError.unknownRequest { return nil }
        if let decisionFrame {
            guard let entry = entries[requestID] else { throw ApprovalCoordinatorError.unknownRequest }
            let message = try ApprovalMessage.decode(decisionFrame, maximumBodyBytes: maximumBodyBytes)
            let decision = try DecisionPayload.decode(message.body, limits: decisionLimits)
            guard message.type == .decision, decision.macID == mac, decision.accountID == account,
                  decision.requestID == requestID, decision.phoneID == binding.scope.phoneID else {
                throw DecisionVerificationError.wrongRequest
            }
            let pendingAttempt = current.phase == .queued || current.phase == .presented ? refusalAttempt : nil
            guard decision.requestDigest == current.requestDigest, decision.challenge == current.challenge else {
                guard let pendingAttempt else { throw DecisionVerificationError.wrongRequest }
                return try signDecisionRefusal(message, decision: decision, frame: decisionFrame, scope: binding.scope,
                    enrollment: enrollment, attempt: pendingAttempt, reason: .requestChanged,
                    authorityPublicKey: authorityPublicKey, signer: signer)
            }
            let requirement: ActionRequirement
            do {
                requirement = try ActionPolicy.requirement(for: decision.action, requestKind: entry.contract.requestKind,
                    retainedPermittedActions: entry.permittedActions)
            } catch let error as ActionPolicyError {
                guard let pendingAttempt else { throw error }
                return try signDecisionRefusal(message, decision: decision, frame: decisionFrame, scope: binding.scope,
                    enrollment: enrollment, attempt: pendingAttempt, reason: .actionUnavailable,
                    authorityPublicKey: authorityPublicKey, signer: signer)
            }
            let purpose: SigningPurpose
            switch requirement.purpose {
            case .cancellation: purpose = .cancellation
            case .oneTimeUI: purpose = .oneTimeUI
            case .biometricAuthorization: purpose = .biometricAuthorization
            }
            guard let key = enrollment.keys.first(where: { $0.id == decision.keyID }),
                  key.keyClass == requirement.keyClass, message.purpose == purpose else {
                throw DecisionVerificationError.wrongKeyClass
            }
            guard try ApprovalSignature.verify(signature: message.signature, publicKey: key.publicKey,
                wireVersion: message.wireVersion, messageType: .decision, purpose: purpose,
                canonicalPayload: message.body, payloadLimits: decisionLimits, inputLimits: signingLimits) else {
                throw DecisionVerificationError.invalidSignature
            }
            if current.phase == .queued || current.phase == .presented {
                do {
                    _ = try consume(canonicalDecision: message.body, signature: message.signature,
                        authenticatedPhoneID: binding.scope.phoneID, authenticatedEnrollmentEpoch: binding.scope.enrollmentEpoch,
                        now: now(), receiptTimeMs: receiptTimeMs)
                } catch ApprovalCoordinatorError.expired {
                    // Expiry committed before consumption. Return that state through the same signed response path.
                }
            }
        }
        // A pending request can cross its deadline during signing. Discard that snapshot and sign its committed expiry.
        for _ in 0..<2 {
            let time = try now()
            let state = try deliveryState(requestID: requestID, now: time, receiptTimeMs: receiptTimeMs)
            guard let entry = entries[requestID], entry.statusRevision < UInt64.max else {
                throw ApprovalCoordinatorError.unavailable
            }
            let revision = entry.statusRevision + 1
            entries[requestID]?.statusRevision = revision
            let status = try state.statusPayload(observationID: entry.observationID, observationRevision: revision, now: time,
                estimatedLifetimeMs: entry.estimatedLifetimeMilliseconds, lateObservation: entry.lateObservation)
            let limits = try CBORLimits(maxBytes: maximumBodyBytes, maxDepth: 4, maxItems: 64)
            let body = try status.encode(limits: limits)
            let input = try SigningInput.make(wireVersion: 1, messageType: .status, purpose: .status,
                canonicalPayload: body, payloadLimits: limits, inputLimits: signingLimits)
            let signature = try signer(input)
            guard try ApprovalSignature.verify(signature: signature, publicKey: authorityPublicKey,
                wireVersion: 1, messageType: .status, purpose: .status,
                canonicalPayload: body, payloadLimits: limits, inputLimits: signingLimits) else {
                throw DecisionVerificationError.invalidSignature
            }
            let final = try deliveryState(requestID: requestID, now: now(), receiptTimeMs: receiptTimeMs)
            guard final == state else { continue }
            return try ApprovalMessage(wireVersion: 1, type: .status, purpose: .status, body: body,
                signature: signature).encode(maximumBodyBytes: maximumBodyBytes)
        }
        throw ApprovalCoordinatorError.unavailable
    }

    /// This authenticates an attempt only for a refusal. It must never supply an authorization key check.
    private func signDecisionRefusal(_ message: ApprovalMessage, decision: DecisionPayload, frame: Data, scope: ChannelScope,
                                     enrollment: ApprovalEnrollment, attempt: DecisionRefusalFrame.Attempt,
                                     reason: DecisionRefusalFrame.Reason, authorityPublicKey: Data,
                                     signer: (Data) throws -> Data) throws -> Data {
        let keyClass: ApprovalKeyClass
        switch message.purpose {
        case .cancellation, .oneTimeUI: keyClass = .decision
        case .biometricAuthorization: keyClass = .biometric
        default: throw DecisionVerificationError.wrongKeyClass
        }
        guard enrollment.active, let key = enrollment.keys.first(where: { $0.id == decision.keyID }),
              key.keyClass == keyClass else { throw DecisionVerificationError.wrongKeyClass }
        guard try ApprovalSignature.verify(signature: message.signature, publicKey: key.publicKey,
            wireVersion: message.wireVersion, messageType: .decision, purpose: message.purpose,
            canonicalPayload: message.body, payloadLimits: decisionLimits, inputLimits: signingLimits) else {
            throw DecisionVerificationError.invalidSignature
        }
        let payload = try DecisionRefusalFrame.Payload(scope: scope, attempt: attempt, requestID: decision.requestID,
            requestDigest: decision.requestDigest, decisionFrameDigest: Data(SHA256.hash(data: frame)), reason: reason)
        let result = try DecisionRefusalFrame(payload: payload, signature: signer(payload.signingInput()))
        guard try result.verify(authorityPublicKey: authorityPublicKey) else { throw DecisionVerificationError.invalidSignature }
        return try result.encode()
    }

    private func deliveryState(requestID: Data, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> ApprovalRequestState {
        try checkClock(now)
        var current = try state(requestID: requestID)
        if (current.phase == .queued || current.phase == .presented) && now.milliseconds >= current.deadlineMilliseconds {
            current = try retirePending(requestID: requestID, reason: .deadlineElapsed, now: now, receiptTimeMs: receiptTimeMs)
        }
        return current
    }

    /// Original binding for the root executor's separate checkpoint and target checks. This snapshot grants no dispatch permission.
    public func consumedRequest(requestID: Data, now: AuthorityMoment) throws -> RetainedApprovalRequest {
        try checkClock(now)
        _ = try read { try head($0) }
        guard let entry = entries[requestID], let retained = entry.retained,
              retained.phase == .authorized || retained.phase == .executing else { throw ApprovalCoordinatorError.notPending }
        return retained
    }

    /// Current original approval metadata for the internal controller. This snapshot grants no dispatch permission.
    func authorizedCommandApproval(requestID: Data, now: AuthorityMoment) throws -> CommandExecutionApproval {
        try checkClock(now)
        guard let entry = entries[requestID], entry.state.phase == .authorized,
              let retained = entry.retained, retained.payload.contract.requestKind == .command,
              entry.command != nil, let enrollment = entry.commandApprovalEnrollment, let outcome = try read({ try $0.consumptionOutcome(requestID: requestID) }),
              outcome.phase == .authorized, outcome.revision == 0,
              outcome.receipt.decision.action.choice == .execute,
              outcome.receipt.decision.requestDigest == entry.state.requestDigest,
              outcome.receipt.decision.challenge == entry.state.challenge else { throw ApprovalCoordinatorError.notPending }
        return CommandExecutionApproval(retained: retained, receipt: outcome.receipt, enrollment: enrollment)
    }

    // An approved, already-admitted command can finish while the gate is closed.
    func retainCommandActivity(requestID: Data) throws -> ReleaseActivityToken? {
        guard releaseActivity != nil else { return nil }
        guard let activity = entries[requestID]?.activity else { throw ApprovalCoordinatorError.notPending }
        return try activity.retainShared()
    }

    /// Internal transfer to the same serialized Root execution owner. The result is non-Sendable and grants no release permission.
    func takeAuthorizedCommandExecution(requestID: Data, now: AuthorityMoment) throws -> RetainedCommandExecutionResources {
        try checkClock(now)
        guard var entry = entries[requestID], entry.state.phase == .authorized,
              let retained = entry.retained, retained.payload.contract.requestKind == .command,
              let command = entry.command, let callerRequest = entry.callerRequest else { throw ApprovalCoordinatorError.notPending }
        let outcome = try read { try $0.consumptionOutcome(requestID: requestID) }
        guard let outcome, outcome.phase == .authorized, outcome.revision == 0,
              outcome.receipt.event.category == .command, outcome.receipt.decision.action.choice == .execute,
              outcome.receipt.decision.requestDigest == entry.state.requestDigest,
              outcome.receipt.decision.challenge == entry.state.challenge else { throw ApprovalCoordinatorError.notPending }
        let resources = try command.takeExecutionResources(request: callerRequest)
        entry.command = nil
        entries[requestID] = entry
        return resources
    }

    /// Retained winner and result for Already handled responses. It cannot recreate a live request after restart.
    public func historicalOutcome(requestID: Data) throws -> ConsumptionOutcome? {
        try running()
        return try read { try $0.consumptionOutcome(requestID: requestID) }
    }

    public func historicalOutcomeLookup(requestID: Data) throws -> HistoricalJournalLookup<ConsumptionOutcome> {
        try running()
        return try read { try $0.consumptionOutcomeHistory(requestID: requestID) }
    }

    /// Only controller-verified outcomes belong here. This records an observation and grants no permission to execute.
    public func recordOutcome(requestID: Data, expectedRevision: UInt64, event: RequestEvent,
                              now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> ConsumptionOutcome {
        try checkClock(now)
        guard let entry = entries[requestID], entry.state.phase == .authorized || entry.state.phase == .executing else {
            throw ApprovalCoordinatorError.notPending
        }
        let outcome = try write { tx in
            try tx.transitionConsumption(requestID: requestID, expectedRevision: expectedRevision, event: event,
                eventID: random(16), receiptTimeMs: receiptTimeMs, writer: writer, expectedHead: head(tx))
        }
        let reason: RequestStatusReason
        switch outcome.phase {
        case .executing: reason = .none
        case .succeeded, .failed: reason = .verifiedResult
        case .unknown: reason = outcome.event.reason == .authorityRestarted ? .authorityRestarted : .outcomeUnavailable
        case .cancelled: reason = .noDispatchProved
        default: throw ConsumptionOutcomeError.corruptData
        }
        _ = try replace(requestID, phase: outcome.phase, reason: reason, now: now)
        return outcome
    }

    /// Terminal metadata remains in the journal. Forgetting never clears durable consumption or pending expiry cleanup.
    /// An unreported expiry still occupies one bounded request slot until expirePending returns it.
    public func forgetTerminal(requestID: Data) throws {
        try running()
        guard let entry = entries[requestID], entry.state.phase.isTerminal else { throw ApprovalCoordinatorError.notPending }
        entries.removeValue(forKey: requestID)
    }

    private func pending(_ id: Data, now: AuthorityMoment, receiptTimeMs: UInt64?) throws -> RetainedApprovalRequest {
        try checkClock(now)
        guard let entry = entries[id], let retained = entry.retained,
              retained.phase == .queued || retained.phase == .presented else { throw ApprovalCoordinatorError.notPending }
        _ = try read { try head($0) }
        if now.milliseconds >= retained.deadlineMilliseconds {
            _ = try retirePending(requestID: id, reason: .deadlineElapsed, now: now, receiptTimeMs: receiptTimeMs)
            throw ApprovalCoordinatorError.expired
        }
        return retained
    }

    private func replace(_ id: Data, phase: RequestPhase, reason: RequestStatusReason, now: AuthorityMoment,
                         decisionPhoneID: Data? = nil) throws -> ApprovalRequestState {
        guard var entry = entries[id] else { throw ApprovalCoordinatorError.unknownRequest }
        entry.state = ApprovalRequestState(requestKind: entry.state.requestKind, macID: entry.state.macID, accountID: entry.state.accountID,
            requestDigest: entry.state.requestDigest, challenge: entry.state.challenge, reason: reason,
            terminalAt: phase.isTerminal ? now : nil, decisionPhoneID: decisionPhoneID ?? entry.state.decisionPhoneID,
            requestID: id, phase: phase, revision: entry.state.revision + 1,
            firstObservedAt: entry.state.firstObservedAt, deadlineMilliseconds: entry.state.deadlineMilliseconds)
        if phase != .queued && phase != .presented {
            wakePublication.retire(entry.state, now: now)
            deliveryBytes -= entry.frame?.count ?? 0
            entry.frame = nil; entry.frameKey = nil; entry.delivery = nil
        }
        if !phase.isTerminal {
            guard let old = entry.retained else { throw ApprovalCoordinatorError.notPending }
            entry.retained = try .init(payload: old.payload, phase: phase, admittedAt: old.admittedAt, deadlineMilliseconds: old.deadlineMilliseconds)
        } else {
            let terminal: CommandTerminalOutcome
            switch phase {
            case .declined: terminal = .denied
            case .expired: terminal = .expired
            case .cancelled: terminal = .cancelledBeforeStart
            // Generic lifecycle state does not establish a child's exit status or signal.
            default: terminal = .unknown
            }
            notifyCommandTerminal(entry, outcome: terminal)
            entry.command?.close(); entry.command = nil
            entry.activity?.close(); entry.activity = nil
            entry.retained = nil
            retainedBytes -= entry.byteCount
            entry.byteCount = 0
        }
        entries[id] = entry
        if phase == .expired { expiryNotifications[id] = entry.state }
        return entry.state
    }

    /// A lost private reply cannot undo the committed transition or authorize another invocation.
    private func notifyCommandTerminal(_ entry: Entry, outcome: CommandTerminalOutcome) {
        guard let command = entry.command, let callerRequest = entry.callerRequest else { return }
        try? command.sendTerminalOutcome(outcome, request: callerRequest)
    }

    /// Root publisher state only. Private provider data cannot be projected onto an ordinary phone response.
    func currentPhonePushRegistration(_ provider: AuthorityPhonePushRegistration, phoneID: Data, enrollmentEpoch: Data,
                                      now: AuthorityMoment, wall: UInt64) throws -> GatewayCurrentTokenState? {
        try running()
        guard provider.policy.registration.macID == mac, provider.policy.registration.accountID == account else {
            throw GatewayAuthorityError.wrongScope
        }
        try checkClock(now)
        return try read { try provider.current(phoneID: phoneID, enrollmentEpoch: enrollmentEpoch, transaction: $0, now: now, wall: wall) }
    }
    func phonePushPublicationBarrier(_ provider: AuthorityPhonePushRegistration, after revision: UInt64,
                                     now: AuthorityMoment) throws -> UInt64? {
        try running(); try checkClock(now)
        guard provider.policy.registration.macID == mac, provider.policy.registration.accountID == account else {
            throw GatewayAuthorityError.wrongScope
        }
        return try read { try provider.publicationBarrier(after: revision, transaction: $0) }
    }
    func localPhonePushRevocation(_ provider: AuthorityPhonePushRegistration, revision: UInt64,
                                 now: AuthorityMoment) throws -> GatewayAuthorityEnvelope? {
        try checkClock(now)
        return try read { try provider.localRevocation(at: revision, transaction: $0) }
    }

    func localPhonePushRevocation(_ provider: AuthorityPhonePushRegistration, phone: DeliveryRecipient,
                                 now: AuthorityMoment) throws -> GatewayAuthorityEnvelope? {
        try checkClock(now)
        return try read { try provider.localRevocation(for: phone, transaction: $0) }
    }

    func phonePushGrantRetirement(_ provider: AuthorityPhonePushRegistration, after head: UInt64,
                                  now: AuthorityMoment, wall: UInt64) throws -> GatewayGrantRetirement {
        try running(); try checkClock(now)
        guard head < UInt64.max else { return .none }
        return try read { try provider.grantRetirement(at: head + 1, transaction: $0, wall: wall) }
    }

    func abandonPhonePushGrant(_ control: GatewayControlTombstone, provider: AuthorityPhonePushRegistration,
                              now: AuthorityMoment, wall: UInt64) throws -> Data {
        try running(); try checkClock(now)
        if let signature = try read({ try $0.signedGatewayGrantAbandonment(control) }) { return signature }
        // Commit the retirement and its continuity checkpoint before asking the signer for proof.
        try write { try provider.stageAbandonment(control, transaction: $0, wall: wall) }
        return try write { try provider.signAbandonment(control, transaction: $0, wall: wall) }
    }

    func prepareManagedPhoneRevocation(_ provider: AuthorityPhonePushRegistration, now: AuthorityMoment,
                                       wall: UInt64) throws -> Bool {
        try running(); try checkClock(now)
        let registration = provider.policy.registration
        let row = try read { tx in
            try tx.approvalEnrollments().first { row in
                guard row.gatewayRevocation?.registration == registration,
                      row.gatewayRevocation?.progress != .applied else { return false }
                return try tx.gatewayLocalRevocation(for: DeliveryRecipient(row), registration: registration) == nil
            }
        }
        guard let row else { return false }
        do {
            return try write { try provider.prepareManagedRevocation(row, transaction: $0, now: now, wall: wall) != nil }
        } catch GatewayAuthorityError.capacityExceeded {
            try recordManagedPhoneRevocation(DeliveryRecipient(row), registration: registration, progress: .blocked)
            return true
        }
    }

    func recordManagedPhoneRevocation(_ phone: DeliveryRecipient, registration: GatewayRegistrationIdentity,
                                      progress: GatewayRevocationProgress) throws {
        try running()
        let previous = try read { tx in
            try tx.approvalEnrollments().first { DeliveryRecipient($0) == phone }?.gatewayRevocation
        }
        guard let previous, previous.registration == registration,
              previous.progress != progress, previous.progress != .applied else { return }
        try write { try $0.recordGatewayRevocation(phone, registration: registration, progress: progress) }
    }

    /// Automatic expiry/restart recovery retains pairing. A new candidate still requires provider possession proof.
    func renewExpiredPhonePushRegistration(_ provider: AuthorityPhonePushRegistration, phoneID: Data, enrollmentEpoch: Data,
                                          now: AuthorityMoment, wall: UInt64) throws -> GatewayCurrentTokenState? {
        let current = try currentPhonePushRegistration(provider, phoneID: phoneID, enrollmentEpoch: enrollmentEpoch, now: now, wall: wall)
        guard current?.needsRenewal == true else { return current }
        return try write { try provider.renewExpired(phoneID: phoneID, enrollmentEpoch: enrollmentEpoch, transaction: $0, now: now, wall: wall) }
    }

    /// A repeated fresh observation validates history without generating another continuity write.
    func acknowledgePhonePushHead(_ provider: AuthorityPhonePushRegistration, head: VerifiedGatewayHead,
                                  expectedTrustRevision: UUID, now: AuthorityMoment) throws -> GatewayAcknowledgmentResult {
        try running(); try checkClock(now)
        guard head.receivedAt.epoch == now.epoch, head.receivedAt.milliseconds <= now.milliseconds,
              now.milliseconds - head.receivedAt.milliseconds < 5000 else { throw GatewayHeadReplyError.expired }
        let proposed = try read { try provider.acknowledge(head, expectedTrustRevision: expectedTrustRevision, transaction: $0, commit: false) }
        guard proposed.disposition == .recorded else { return proposed }
        return try write { try provider.acknowledge(head, expectedTrustRevision: expectedTrustRevision, transaction: $0, commit: true) }
    }

    func renewMissingPhonePushRegistration(_ provider: AuthorityPhonePushRegistration, observation: VerifiedGatewayMappingState,
                                          expectedTrustRevision: UUID, now: AuthorityMoment, wall: UInt64) throws -> GatewayCurrentTokenState? {
        try running(); try checkClock(now)
        guard observation.receivedAt.epoch == now.epoch, observation.receivedAt.milliseconds <= now.milliseconds,
              now.milliseconds - observation.receivedAt.milliseconds < 5000 else { throw GatewayMappingStateError.expired }
        return try write { try provider.renewMissing(observation, expectedTrustRevision: expectedTrustRevision,
            transaction: $0, now: now, wall: wall) }
    }

    /// Protected startup only. The hardware-bound provider validates Root before initializing its fixed identity.
    func preparePhonePushRegistration(_ provider: AuthorityPhonePushRegistration, now: AuthorityMoment) throws {
        try running()
        guard provider.policy.registration.macID == mac, provider.policy.registration.accountID == account else {
            throw GatewayAuthorityError.wrongScope
        }
        try checkClock(now)
        try write { try provider.configure(transaction: $0) }
    }

    /// Accept only scoped evidence from the active publisher, while its protected lease remains live.
    func recordPhonePushMapping(_ provider: AuthorityPhonePushRegistration, observation: VerifiedGatewayMappingState,
                                session: UUID, expectedTrustRevision: UUID, validUntilMilliseconds: UInt64,
                                now: AuthorityMoment, wall: UInt64) throws {
        try requireWakePublicationSession(session); try checkClock(now)
        guard observation.queriedAt.epoch == now.epoch, observation.receivedAt.epoch == now.epoch,
              observation.queriedAt.milliseconds <= observation.receivedAt.milliseconds, observation.receivedAt.milliseconds <= now.milliseconds,
              now.milliseconds - observation.queriedAt.milliseconds < 5000, now.milliseconds < observation.validUntilMilliseconds,
              now.milliseconds < validUntilMilliseconds,
              observation.scope.registration == provider.policy.registration else { throw GatewayMappingStateError.expired }
        let retained = try read { tx in
            guard try tx.approvalTrustSnapshot().revision == expectedTrustRevision else { throw EnrollmentJournalError.staleRevision }
            return try provider.current(phoneID: observation.scope.phoneID, enrollmentEpoch: observation.scope.enrollmentEpoch,
                transaction: tx, now: now, wall: wall)
        }
        let limits = try CBORLimits(maxBytes: 4096, maxDepth: 8, maxItems: 128)
        guard let retained, observation.scope.matches(try GatewayTokenCandidate.decode(retained.candidate.canonicalPayload, limits: limits).binding) else {
            throw GatewayAuthorityError.superseded
        }
        phonePushMappingObservations = phonePushMappingObservations.filter { $0.value.trustRevision == expectedTrustRevision }
        guard let observed = observation.activation else {
            phonePushMappingObservations.removeValue(forKey: observation.scope.phoneID); return
        }
        guard let activation = retained.activation, try observed.encode(limits: limits) == activation.canonicalPayload else {
            throw GatewayAuthorityError.wrongScope
        }
        phonePushMappingObservations[observation.scope.phoneID] = .init(session: session, trustRevision: expectedTrustRevision,
            candidateOperation: retained.candidate.operationID, activationOperation: activation.operationID,
            queriedAt: observation.queriedAt, validUntilMilliseconds: min(validUntilMilliseconds, observation.validUntilMilliseconds))
    }

    private func observedPhonePushRecovery(_ response: PhonePushRecoveryFrame, binding: AuthorityPeerBinding,
                                          provider: AuthorityPhonePushRegistration, now: AuthorityMoment, wall: UInt64) throws -> PhonePushRecoveryFrame {
        let phone = binding.scope.phoneID
        guard case .state(let correlation, let state) = response, state.phase == .proofCommitted else {
            phonePushMappingObservations.removeValue(forKey: phone); return response
        }
        guard let observed = phonePushMappingObservations[phone] else { return response }
        do { try wakePublication.requireSession(observed.session) }
        catch { phonePushMappingObservations.removeValue(forKey: phone); return response }
        guard observed.trustRevision == binding.revision, observed.candidateOperation == state.metadata.operationID,
              observed.queriedAt.epoch == now.epoch, observed.queriedAt.milliseconds <= now.milliseconds,
              now.milliseconds - observed.queriedAt.milliseconds < 5000, now.milliseconds < observed.validUntilMilliseconds,
              let retained = try currentPhonePushRegistration(provider, phoneID: phone, enrollmentEpoch: binding.scope.enrollmentEpoch, now: now, wall: wall),
              retained.candidate.operationID == observed.candidateOperation, retained.activation?.operationID == observed.activationOperation else {
            phonePushMappingObservations.removeValue(forKey: phone); return response
        }
        return .state(correlationID: correlation, state: try .init(metadata: state.metadata, phase: .mappingObserved,
            observationAgeMilliseconds: now.milliseconds - observed.queriedAt.milliseconds))
    }

    /// Read current retained registration before deciding whether a checkpointed mutation is required.
    /// A lost proof reply never makes this path consume that proof again.
    func phonePushRecovery(_ request: PhonePushRecoveryFrame, binding: AuthorityPeerBinding,
                           provider: AuthorityPhonePushRegistration, now: AuthorityMoment, wall: UInt64,
                           validateTransport: (JournalTransaction) throws -> Void) throws -> PhonePushRecoveryFrame {
        try running()
        guard binding.scope.macID == mac, binding.scope.accountID == account else { throw GatewayAuthorityError.wrongScope }
        guard case .resume = request else { throw AuthorityXPCError.invalidMessage }
        _ = try request.encode(); try checkClock(now)
        if let response = try read({ tx in
            try validateTransport(tx)
            return try provider.inspectRecovery(request, binding: binding, transaction: tx, now: now, wall: wall)
        }) { return try observedPhonePushRecovery(response, binding: binding, provider: provider, now: now, wall: wall) }
        let response = try write { tx in
            try validateTransport(tx)
            return try provider.processRecovery(request, binding: binding, transaction: tx, now: now, wall: wall)
        }
        return try observedPhonePushRecovery(response, binding: binding, provider: provider, now: now, wall: wall)
    }

    /// Fixed token registration operations share this owner's current binding and continuity writer.
    /// No candidate result leaves the owner before durable commit. Callbacks cannot await or reenter it.
    func phonePushRegistration(_ request: PhonePushRegistrationFrame, binding: AuthorityPeerBinding,
                               provider: AuthorityPhonePushRegistration, now: AuthorityMoment, wall: UInt64,
                               validateTransport: (JournalTransaction) throws -> Void) throws -> PhonePushRegistrationFrame {
        try running()
        guard binding.scope.macID == mac, binding.scope.accountID == account else { throw GatewayAuthorityError.wrongScope }
        switch request {
        case .offer, .proof: break
        default: throw AuthorityXPCError.invalidMessage
        }
        _ = try request.encode()
        try checkClock(now)
        return try write { tx in
            try validateTransport(tx)
            return try provider.process(request, binding: binding, transaction: tx, now: now, wall: wall)
        }
    }

    /// Push relay token registration through this owner's binding and continuity writer.
    func pushRelayRegistration(_ request: PhonePushRegistrationFrame, binding: AuthorityPeerBinding,
                               provider: PushRelayRegistration, now: AuthorityMoment, wall: UInt64,
                               validateTransport: (JournalTransaction) throws -> Void) throws -> PhonePushRegistrationFrame {
        try running()
        guard binding.scope.macID == mac, binding.scope.accountID == account else { throw GatewayAuthorityError.wrongScope }
        switch request {
        case .offer, .proof: break
        default: throw AuthorityXPCError.invalidMessage
        }
        _ = try request.encode(); try checkClock(now)
        return try write { tx in
            try validateTransport(tx)
            return try provider.process(request, binding: binding, transaction: tx, wall: wall)
        }
    }

    /// A lost proof reply never consumes the proof again: stored state answers first.
    func pushRelayRecovery(_ request: PhonePushRecoveryFrame, binding: AuthorityPeerBinding,
                           provider: PushRelayRegistration, now: AuthorityMoment, wall: UInt64,
                           validateTransport: (JournalTransaction) throws -> Void) throws -> PhonePushRecoveryFrame {
        try running()
        guard binding.scope.macID == mac, binding.scope.accountID == account else { throw GatewayAuthorityError.wrongScope }
        guard case .resume = request else { throw AuthorityXPCError.invalidMessage }
        _ = try request.encode(); try checkClock(now)
        if let response = try read({ tx in
            try validateTransport(tx)
            return try provider.inspectRecovery(request, binding: binding, transaction: tx, wall: wall)
        }) { return response }
        return try write { tx in
            try validateTransport(tx)
            return try provider.processRecovery(request, binding: binding, transaction: tx, wall: wall)
        }
    }

    /// Reads relay settings, phones and pending removals in one transaction.
    func pushRelaySnapshot() throws -> (settings: PushRelaySettings?, phones: [PushRelayPhone], revocations: [Data]) {
        try running()
        return try read { tx in
            try tx.withPushRelay { relay in
                guard let relay else { return (nil, [], []) }
                return (try relay.settings(), try relay.phones(), try relay.revocations())
            }
        }
    }

    /// Changes relay state with a continuity checkpoint.
    func updatePushRelay<Value>(_ body: (PushRelayJournal) throws -> Value) throws -> Value {
        try running()
        return try write { tx in try tx.updatePushRelay(body) }
    }

    private func append(_ tx: JournalTransaction, requestID: Data, category: AuditCategory, kind: AuditEventKind,
                        outcome: AuditOutcome, reason: AuditReason, receiptTimeMs: UInt64?) throws {
        let current = try head(tx)
        guard current < UInt64.max else { throw AuditJournalError.headMismatch }
        let event = try AuditEventMetadata(eventID: random(16), macID: mac, accountID: account, journalEpoch: writer.epoch,
            sequence: current + 1, requestID: requestID, eventTimeMs: nil, authorityReceiptTimeMs: receiptTimeMs,
            kind: kind, category: category, action: nil, decisionPhoneID: nil, authentication: .system, outcome: outcome,
            reason: reason, droppedEventCount: nil, peerDeviceID: nil)
        try tx.append(event.encode(limits: auditLimits), writer: writer, expectedHead: current)
    }
    private func head(_ tx: JournalTransaction) throws -> UInt64 {
        guard let epoch = try tx.epoch(writer.epoch) else { throw AuditJournalError.unavailableEpoch }
        return epoch.head
    }
    private func read<Value>(_ body: (JournalTransaction) throws -> Value) throws -> Value {
        try running()
        do {
            if let checkpointed { return try checkpointed.read(body) }
            return try database.read(body)
        } catch { retireAfterStorageFailure(); throw error }
    }

    private func write<Value>(_ body: (JournalTransaction) throws -> Value) throws -> Value {
        try running()
        do {
            if let checkpointed { return try checkpointed.write(epoch: writer.epoch, recoverRejectedBody: true, body) }
            return try database.write(body)
        } catch { retireAfterStorageFailure(); throw error }
    }

    private func writeObservingReplayCapacity<Value>(_ counter: ReplayCapacityDiagnostics.Counter?,
                                                      _ body: (JournalTransaction) throws -> Value) throws -> Value {
        guard let counter, let checkpointed else { return try write(body) }
        var observed: ReplayCapacityDiagnostics.WriteObservation?
        do {
            let value = try write { transaction in
                do {
                    let value = try body(transaction)
                    if let usage = try? transaction.permanentReplayUsage(counter) { observed = .completedBody(usage) }
                    return value
                } catch {
                    if counter.isCapacityRefusal(error), let usage = try? transaction.permanentReplayUsage(counter) {
                        observed = .capacityRefusal(usage)
                    }
                    throw error
                }
            }
            if case .completedBody(let usage)? = observed { replayCapacityDiagnostics.observe(usage) }
            return value
        } catch {
            // The checkpointed writer stays usable after a body rejection only if it proved the rollback.
            replayCapacityDiagnostics.observeRejectedWrite(observed, writerRetired: checkpointed.retired)
            throw error
        }
    }

    private func retireAfterStorageFailure() {
        if database.retired || checkpointed?.retired == true { close() }
    }

    private func running() throws {
        if checkpointed?.retired == true { close() }
        if stopped { throw ApprovalCoordinatorError.unavailable }
        do { try releaseActivity?.validate() }
        catch { close(); throw error }
    }
    private func checkClock(_ now: AuthorityMoment) throws {
        try running()
        guard now.epoch == clockEpoch, lastTime == nil || now.milliseconds >= lastTime! else {
            close()
            throw ApprovalCoordinatorError.invalidClock
        }
        lastTime = now.milliseconds
    }
    private func random(_ count: Int) throws -> Data {
        var value = Data(count: count)
        guard value.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }) == errSecSuccess else {
            throw ApprovalCoordinatorError.unavailable
        }
        return value
    }
    private func category(_ kind: RequestKind) -> AuditCategory {
        switch kind {
        case .command: .command
        case .onePasswordAccess: .onePasswordAccess
        case .onePasswordUnlock: .onePasswordUnlock
        case .littleSnitch: .littleSnitch
        }
    }
}

extension ApprovalRequestCoordinator {
    /// Startup refresh owns migration and offer publication. An unchanged offer causes no checkpoint write.
    func refreshUpdateSchedulingOffer(candidate: LiveUpdateSchedulingCandidate,
        verifyHost: (JournalTransaction) throws -> Void) throws -> UpdateSchedulingIntent {
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        let schema = try read { tx in try verifyHost(tx); return try tx.featureTier }
        if schema < 17 { try enableUpdateSchedulingStorage(candidate: candidate, verifyHost: verifyHost) }
        let previous = try read { tx in try verifyHost(tx); return try tx.updateSchedulingIntent() }
        if let previous, previous.snapshot.updateID == candidate.updateID, previous.snapshot.generation == candidate.generation {
            try candidate.requireCurrent(macID: mac, accountID: account)
            try synchronizeUpdateAdmission(previous)
            return previous
        }
        return try retainUpdateSchedulingOffer(candidate: candidate, expected: previous?.snapshot, verifyHost: verifyHost)
    }

    /// The host holds the current machine candidate until the checkpoint and the final recheck finish.
    func enableUpdateSchedulingStorage(candidate: LiveUpdateSchedulingCandidate,
        verifyHost: (JournalTransaction) throws -> Void) throws {
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        try write { tx in
            try verifyHost(tx); try candidate.requireCurrent(macID: mac, accountID: account)
            try tx.installUpdateSchedulingStorage()
        }
        try read { tx in
            try verifyHost(tx)
            guard try tx.featureTier >= 17 else { throw UpdateSchedulingJournalError.unavailableSchema }
        }
        try candidate.requireCurrent(macID: mac, accountID: account)
    }

    func retainUpdateSchedulingOffer(candidate: LiveUpdateSchedulingCandidate, expected: UpdateSchedulingSnapshot?,
        verifyHost: (JournalTransaction) throws -> Void) throws -> UpdateSchedulingIntent {
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        let result = try write { tx in
            try verifyHost(tx)
            return try tx.retainUpdateSchedulingOffer(candidate: candidate, expected: expected)
        }
        try read { tx in
            try verifyHost(tx)
            guard try tx.updateSchedulingIntent() == result else { throw UpdateSchedulingJournalError.corruptData }
        }
        try candidate.requireCurrent(macID: mac, accountID: account)
        try synchronizeUpdateAdmission(result)
        return result
    }

    /// This read never creates an offer, upgrades storage or consumes a challenge.
    func observeUpdateScheduling(candidate: LiveUpdateSchedulingCandidate, binding: AuthorityPeerBinding,
        verifyHost: (JournalTransaction) throws -> Void) throws -> UpdateSchedulingIntent {
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        return try read { tx in
            try verifyHost(tx); try tx.requireDirectApprovalBinding(binding)
            guard let result = try tx.updateSchedulingIntent(), result.snapshot.updateID == candidate.updateID,
                  result.snapshot.generation == candidate.generation else { throw UpdateSchedulingVerificationError.staleSchedulingState }
            try candidate.requireCurrent(macID: mac, accountID: account)
            return result
        }
    }

    func issueUpdateSchedulingChallenge(candidate: LiveUpdateSchedulingCandidate, queryNonce: Data,
        action: UpdateSchedulingAction, expected: UpdateSchedulingSnapshot, binding: AuthorityPeerBinding,
        authorityPublicKey: Data, verifyHost: (JournalTransaction) throws -> Void,
        now: () throws -> AuthorityMoment, wall: () throws -> UInt64, sign: (Data) throws -> Data) throws -> RootUpdateSchedulingReply {
        guard queryNonce.count == 32 else { throw RootUpdateSchedulingChallengeError.invalidNonce }
        _ = try P256.Signing.PublicKey(x963Representation: authorityPublicKey)
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        let issued = try updateSchedulingTime(now: now, wall: wall)
        let control = try write { tx in
            try verifyHost(tx)
            return try tx.issueUpdateSchedulingControl(candidate: candidate, action: action, expected: expected,
                binding: binding, nowUnixMillis: issued.wall, now: issued.moment)
        }
        let bytes = try control.encode(limits: requestLimits)
        let challenge = try RootUpdateSchedulingChallenge(queryNonce: queryNonce, canonicalControl: bytes, limits: requestLimits)
        let payload = try challenge.encode(limits: requestLimits)
        func recheck() throws {
            let sampled = try updateSchedulingTime(now: now, wall: wall)
            let retained = try read { tx in
                try verifyHost(tx)
                return try tx.issuedUpdateSchedulingChallenge(candidate: candidate, canonicalControl: bytes,
                    binding: binding, nowUnixMillis: sampled.wall, now: sampled.moment)
            }
            let checked = try updateSchedulingTime(now: now, wall: wall)
            try retained.requireLive(now: checked.moment, wall: checked.wall)
            try candidate.requireCurrent(macID: mac, accountID: account)
        }
        try recheck()
        let input = try RootUpdateSchedulingChallengeSigningInput.make(wireVersion: 1, canonicalPayload: payload,
            payloadLimits: requestLimits, inputLimits: signingLimits)
        let signature = try sign(input)
        guard try RootUpdateSchedulingChallengeSignature.verify(signature: signature, authorityPublicKey: authorityPublicKey,
            wireVersion: 1, canonicalPayload: payload, payloadLimits: requestLimits, inputLimits: signingLimits) else {
            throw UpdateSchedulingVerificationError.invalidSignature
        }
        try recheck()
        return RootUpdateSchedulingReply(canonicalChallenge: payload, signature: signature)
    }

    func consumeUpdateScheduling(candidate: LiveUpdateSchedulingCandidate, canonicalControl: Data, signature: Data,
        binding: AuthorityPeerBinding, verifyHost: (JournalTransaction) throws -> Void,
        now: () throws -> AuthorityMoment, wall: () throws -> UInt64) throws -> UpdateSchedulingIntent {
        try requirePairingCheckpoint(); try candidate.requireCurrent(macID: mac, accountID: account)
        let previous = try read { try $0.retainedUpdateSchedulingIntentForAdmission() }
        do {
            if updateAdmission != nil {
                let proposed = try UpdateSchedulingControl.decode(canonicalControl, limits: requestLimits)
                if proposed.action == .installWhenCurrentWorkFinishes {
                    let sampled = try updateSchedulingTime(now: now, wall: wall)
                    let verified = try read { tx in
                        try verifyHost(tx)
                        return try tx.verifyUpdateSchedulingControl(candidate: candidate, canonicalControl: canonicalControl,
                            signature: signature, binding: binding, nowUnixMillis: sampled.wall, now: sampled.moment)
                    }
                    try candidate.requireCurrent(macID: mac, accountID: account)
                    let checked = try updateSchedulingTime(now: now, wall: wall)
                    try verified.requireLive(now: checked.moment, wall: checked.wall)
                    try holdUpdateDrain(for: verified.control.action)
                }
            }
            let committed = try write { tx in
                try verifyHost(tx)
                let sampled = try updateSchedulingTime(now: now, wall: wall)
                let retained = try tx.issuedUpdateSchedulingChallenge(candidate: candidate, canonicalControl: canonicalControl,
                    binding: binding, nowUnixMillis: sampled.wall, now: sampled.moment)
                let result = try tx.consumeUpdateSchedulingControl(candidate: candidate, canonicalControl: canonicalControl,
                    signature: signature, binding: binding, nowUnixMillis: sampled.wall, now: sampled.moment)
                try verifyHost(tx); try tx.requireDirectApprovalBinding(binding)
                try candidate.requireCurrent(macID: mac, accountID: account)
                let checked = try updateSchedulingTime(now: now, wall: wall)
                try retained.requireLive(now: checked.moment, wall: checked.wall)
                return (result, retained)
            }
            try read { tx in
                try verifyHost(tx); try tx.requireDirectApprovalBinding(binding)
                guard try tx.updateSchedulingIntent() == committed.0,
                      try tx.consumedUpdateSchedulingRevision(operationID: committed.1.control.operationID) == committed.0.snapshot.revision else {
                    throw UpdateSchedulingJournalError.corruptData
                }
            }
            let checked = try updateSchedulingTime(now: now, wall: wall)
            try committed.1.requireLive(now: checked.moment, wall: checked.wall)
            try candidate.requireCurrent(macID: mac, accountID: account)
            try synchronizeUpdateAdmission(committed.0)
            return committed.0
        } catch {
            let failure = error
            if !retired {
                do {
                    try candidate.requireCurrent(macID: mac, accountID: account)
                    let current = try read { try $0.retainedUpdateSchedulingIntentForAdmission() }
                    if current == previous { try synchronizeUpdateAdmission(current) }
                } catch { }
            }
            throw failure
        }
    }

    private func updateSchedulingTime(now: () throws -> AuthorityMoment, wall: () throws -> UInt64)
        throws -> (moment: AuthorityMoment, wall: UInt64) {
        do {
            let moment = try now(); try checkClock(moment)
            return (moment, try wall())
        } catch { close(); throw error }
    }
}

extension ApprovalRequestCoordinator {
    func updateSchedulingStateFrame(candidate: LiveUpdateSchedulingCandidate, queryNonce: Data, binding: AuthorityPeerBinding,
        authorityPublicKey: Data, verifyHost: (JournalTransaction) throws -> Void, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64, sign: (Data) throws -> Data) throws -> PhoneUpdateSchedulingFrame {
        try signUpdateSchedulingStateFrame(candidate: candidate, queryNonce: queryNonce, binding: binding,
            expected: nil, controlDigest: nil, authorityPublicKey: authorityPublicKey, verifyHost: verifyHost,
            now: now, wall: wall, sign: sign)
    }

    /// Only a complete consumption can create a committed-control reply.
    func consumeUpdateSchedulingFrame(candidate: LiveUpdateSchedulingCandidate, queryNonce: Data, canonicalControl: Data,
        signature: Data, binding: AuthorityPeerBinding, authorityPublicKey: Data,
        verifyHost: (JournalTransaction) throws -> Void, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64, sign: (Data) throws -> Data) throws -> PhoneUpdateSchedulingFrame {
        guard queryNonce.count == 32 else { throw PhoneUpdateSchedulingFrameError.invalidMessage }
        _ = try P256.Signing.PublicKey(x963Representation: authorityPublicKey)
        let accepted = try consumeUpdateScheduling(candidate: candidate, canonicalControl: canonicalControl,
            signature: signature, binding: binding, verifyHost: verifyHost, now: now, wall: wall)
        return try signUpdateSchedulingStateFrame(candidate: candidate, queryNonce: queryNonce, binding: binding,
            expected: accepted, controlDigest: Data(SHA256.hash(data: canonicalControl)), authorityPublicKey: authorityPublicKey,
            verifyHost: verifyHost, now: now, wall: wall, sign: sign)
    }

    /// An accepted digest comes only from the complete consumption above. Observations never synthesize it.
    private func signUpdateSchedulingStateFrame(candidate: LiveUpdateSchedulingCandidate, queryNonce: Data,
        binding: AuthorityPeerBinding, expected: UpdateSchedulingIntent?, controlDigest: Data?, authorityPublicKey: Data,
        verifyHost: (JournalTransaction) throws -> Void, now: () throws -> AuthorityMoment,
        wall: () throws -> UInt64, sign: (Data) throws -> Data) throws -> PhoneUpdateSchedulingFrame {
        guard queryNonce.count == 32 else { throw PhoneUpdateSchedulingFrameError.invalidMessage }
        _ = try P256.Signing.PublicKey(x963Representation: authorityPublicKey)
        _ = try updateSchedulingTime(now: now, wall: wall)
        let observed = try observeUpdateScheduling(candidate: candidate, binding: binding, verifyHost: verifyHost)
        guard expected == nil || observed == expected else { throw UpdateSchedulingJournalError.conflict }
        let payload = try UpdateSchedulingStatusResponse(scope: binding.scope, queryNonce: queryNonce,
            updateID: observed.snapshot.updateID, generation: observed.snapshot.generation, revision: observed.snapshot.revision,
            requestedAction: observed.requestedAction, controlDigest: controlDigest).encode()
        let input = try UpdateSchedulingStatusSigningInput.make(wireVersion: 1, canonicalPayload: payload, inputLimits: signingLimits)
        let signature = try sign(input)
        guard try UpdateSchedulingStatusSignature.verify(signature: signature, authorityPublicKey: authorityPublicKey,
            wireVersion: 1, canonicalPayload: payload, inputLimits: signingLimits) else { throw UpdateSchedulingVerificationError.invalidSignature }
        guard try observeUpdateScheduling(candidate: candidate, binding: binding, verifyHost: verifyHost) == observed else {
            throw UpdateSchedulingJournalError.conflict
        }
        _ = try updateSchedulingTime(now: now, wall: wall)
        try candidate.requireCurrent(macID: mac, accountID: account)
        let frame = PhoneUpdateSchedulingFrame.stateResponse(queryNonce: queryNonce, canonicalPayload: payload, signature: signature)
        _ = try frame.encode()
        return frame
    }
}
