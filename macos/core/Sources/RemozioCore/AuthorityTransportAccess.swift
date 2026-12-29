import Foundation
import RemozioProtocol

public enum AuthorityTransportAccessError: Error, Equatable { case unconfigured, policyMismatch }

/// Binds one listener incarnation to retained transport code. OS identity checks remain mandatory on each invocation.
final class AuthorityTransportAccess: Sendable {
    private let journal: AuthorityJournal
    private let entry: AuthorityCodeEntry
    private let roleRevision: UUID
    private let maximumPayloadBytes: Int
    private let minimumEnvelopeVersion: UInt64
    private let auditVersions: Set<UInt64>

    init(journal: AuthorityJournal, peerPolicy: XPCPeerPolicy, macID: Data, accountID: Data,
         maximumPayloadBytes: Int, minimumEnvelopeVersion: UInt64, auditVersions: Set<UInt64>) throws {
        let binding = try journal.read { transaction in
            let trust = try transaction.directApprovalTrust(maximumPayloadBytes: maximumPayloadBytes,
                minimumEnvelopeVersion: minimumEnvelopeVersion, auditVersions: auditVersions)
            guard trust.macID == macID, trust.accountID == accountID else { throw AuthorityXPCEndpointError.invalidConfiguration }
            guard let snapshot = try transaction.codePolicy(),
                  let entry = snapshot.policy.entries.first(where: { $0.role == .transport }),
                  let revision = snapshot.roleRevisions[.transport] else {
                throw AuthorityTransportAccessError.unconfigured
            }
            guard entry.active else { throw AuthorityTransportAccessError.policyMismatch }
            let retained = try XPCPeerPolicy(teamID: entry.teamID, componentIdentifier: entry.identifier,
                approvedCodeDirectoryHashes: [entry.codeDirectoryHash], expectedUserID: peerPolicy.expectedUserID,
                expectedAuditSessionID: peerPolicy.expectedAuditSessionID)
            guard retained.requirement == peerPolicy.requirement else { throw AuthorityTransportAccessError.policyMismatch }
            return (entry, revision)
        }
        entry = binding.0; roleRevision = binding.1
        self.journal = journal; self.maximumPayloadBytes = maximumPayloadBytes
        self.minimumEnvelopeVersion = minimumEnvelopeVersion; self.auditVersions = auditVersions
    }

    /// Checks hello. Operation handlers check inside the transaction that reads the protected data.
    func verifyCurrent() throws {
        try journal.read { try self.requireCurrent($0) }
    }

    func snapshot(supportsPhoneRepairNotices: Bool = false) throws -> DirectApprovalTrust {
        try journal.read { transaction in
            try self.requireCurrent(transaction)
            return try transaction.directApprovalTrust(maximumPayloadBytes: self.maximumPayloadBytes,
                minimumEnvelopeVersion: self.minimumEnvelopeVersion, auditVersions: self.auditVersions,
                supportsPhoneRepairNotices: supportsPhoneRepairNotices)
        }
    }

    func validate(_ binding: AuthorityPeerBinding) throws -> Bool {
        do {
            try journal.read { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            }
            return true
        } catch EnrollmentJournalError.staleRevision { return false }
          catch EnrollmentJournalError.unavailableEnrollment { return false }
    }

    func requestFrame(binding: AuthorityPeerBinding, requestID: Data,
                      handler: @Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, Data) throws -> Data?) throws -> Data? {
        try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { try handler($0, binding, requestID) })
    }

    /// A phone asks for its pending requests when it opens an approval connection.
    func pendingRequestIDs(binding: AuthorityPeerBinding,
                           handler: @Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding) throws -> [Data]) throws -> [Data] {
        let ids = try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { try handler($0, binding) })
        journal.recordConnection(of: DeliveryRecipient(phoneID: binding.scope.phoneID, enrollmentEpoch: binding.scope.enrollmentEpoch))
        return ids
    }

    func exchangeRequest(binding: AuthorityPeerBinding, query: AuthorityRequestExchange.Query,
                         handler: @Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?,
                         onCommandAuthorized: @Sendable (AuthorityCommandAuthorizationNotice) -> Void = { _ in }) throws -> Data? {
        try journal.withValidatedCommandExchange(requestID: query.requestID, decisionSupplied: query.decisionFrame != nil,
            validate: { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            }, body: { try handler($0, binding, query) }, onCommandAuthorized: onCommandAuthorized)
    }

    func recordPhoneRepairNotice(binding: AuthorityPeerBinding, notice: PhoneRepairNoticeFrame) throws -> Bool {
        try journal.retainPhoneRepairNotice(notice, binding: binding, validateTransport: requireCurrent)
    }

    func pairingReceipt(binding: AuthorityPeerBinding, setupID: Data,
                        handler: AuthorityPairingReceiptProvider) throws -> Data? {
        guard setupID.count == 16 else { throw AuthorityXPCError.invalidMessage }
        return try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { owner in
            try handler(owner, binding, setupID, { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            })
        })
    }

    func pairingLookupHandler(_ provider: @escaping AuthorityPairingLookupProvider) -> AuthorityPairingLookupHandler {
        { query, input, proof in
            try self.pairingLookup(query, signingInput: input, proof: proof, handler: provider)
        }
    }

    private func pairingLookup(_ query: PairingRecoveryQuery, signingInput: Data, proof: Data,
                       handler: AuthorityPairingLookupProvider) throws -> PairingRecoveryFrame {
        try journal.withValidatedRequests(validate: { try self.requireCurrent($0) }) { owner in
            try handler(owner, query, signingInput, proof, { try self.requireCurrent($0) })
        }
    }

    func phonePushRegistration(binding: AuthorityPeerBinding, frame: PhonePushRegistrationFrame,
                               handler: AuthorityPhonePushRegistrationProvider) throws -> PhonePushRegistrationFrame {
        try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { owner in
            try handler(owner, binding, frame, { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            })
        })
    }

    func phonePushRecovery(binding: AuthorityPeerBinding, frame: PhonePushRecoveryFrame,
                               handler: AuthorityPhonePushRecoveryProvider) throws -> PhonePushRecoveryFrame {
        try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { owner in
            try handler(owner, binding, frame, { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            })
        })
    }

    func phoneRelay(binding: AuthorityPeerBinding, frame: PhoneRelayFrame, relay: PushRelayRoot) throws -> PhoneRelayFrame {
        try journal.withRequests { try relay.phoneRelay(frame, owner: $0, binding: binding, validateTransport: self.requireCurrent) }
    }

    func phoneRouting(binding: AuthorityPeerBinding, frame: PhoneRoutingFrame,
                      handler: @Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame) throws -> PhoneRoutingFrame {
        try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { try handler($0, binding, frame) })
    }

    func phoneAudit(binding: AuthorityPeerBinding, frame: PhoneAuditFrame,
                    handler: @Sendable (ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneAuditFrame,
                                        @Sendable (JournalTransaction) throws -> Void) throws -> PhoneAuditFrame) throws -> PhoneAuditFrame {
        guard frame.isQuery, try frame.encode().count <= PhoneAuditFrame.maximumQueryBytes else { throw AuthorityXPCError.invalidMessage }
        return try journal.withValidatedRequests(validate: { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }, body: { owner in
            try handler(owner, binding, frame, { transaction in
                try self.requireCurrent(transaction)
                try transaction.requireDirectApprovalBinding(binding)
            })
        })
    }

    /// Leave the account lock before the provider acquires the machine lease.
    func phoneUpdateScheduling(binding: AuthorityPeerBinding, frame: PhoneUpdateSchedulingFrame,
                               handler: AuthorityPhoneUpdateSchedulingProvider) throws -> PhoneUpdateSchedulingFrame {
        try AuthorityPhoneUpdateSchedulingExchange.request(frame, binding: binding)
        try journal.read { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }
        let result = try handler(journal, binding, frame, { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        })
        try journal.read { transaction in
            try self.requireCurrent(transaction)
            try transaction.requireDirectApprovalBinding(binding)
        }
        try AuthorityPhoneUpdateSchedulingExchange.response(result, to: frame, binding: binding)
        return result
    }

    func requireCurrent(_ transaction: JournalTransaction) throws {
        guard let snapshot = try transaction.codePolicy(), snapshot.roleRevisions[.transport] == roleRevision,
              snapshot.policy.entries.first(where: { $0.role == .transport }) == entry else {
            throw AuthorityTransportAccessError.policyMismatch
        }
    }
}
