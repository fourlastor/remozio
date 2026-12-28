import CryptoKit
import Foundation
import RemozioProtocol

/// Phone token registration through the owner's push relay.
///
/// The phone offers its FCM token over the authenticated phone channel. Root stores it with a new candidate.
/// The publisher then asks the relay to register the token and to send the candidate's challenge through FCM.
/// The phone returns the challenge over its authenticated channel. Only that proof makes the phone a wake target,
/// because only the device that holds the token can receive the challenge.
struct PushRelayRegistration: Sendable {
    static let candidateLifetimeMilliseconds: UInt64 = 300_000
    /// The fixed values of every binding. They come from Root's protected startup configuration.
    let identity: PushRelayBindingIdentity
    private var limits: CBORLimits { get throws { try .init(maxBytes: 4096, maxDepth: 8, maxItems: 128) } }

    func process(_ request: PhonePushRegistrationFrame, binding: AuthorityPeerBinding, transaction tx: JournalTransaction,
                 wall: UInt64) throws -> PhonePushRegistrationFrame {
        try tx.requireDirectApprovalBinding(binding)
        let scope = binding.scope
        guard identity.macID == scope.macID, identity.accountID == scope.accountID else { throw GatewayAuthorityError.wrongScope }
        switch request {
        case .offer(let correlation, let offer):
            guard let settings = try tx.withPushRelay({ try $0?.settings() }), let project = settings.projectID,
                  let package = settings.packageName else { return .outcome(correlationID: correlation, outcome: .unavailable) }
            guard offer.projectID == project, offer.packageName == package,
                  offer.token.utf8.count <= PushRelayFields.maximumTokenBytes else {
                return .outcome(correlationID: correlation, outcome: .incompatible)
            }
            let candidate = try makeCandidate(token: offer.token, scope: scope, transaction: tx, wall: wall)
            try tx.updatePushRelay {
                try $0.offer(phoneID: scope.phoneID, enrollmentEpoch: scope.enrollmentEpoch, token: offer.token,
                    candidate: candidate.encode(limits: limits))
            }
            return .prepared(correlationID: correlation, metadata: try PhonePushRegistrationMetadata(candidate))
        case .proof(let correlation, let proof):
            guard let phone = try tx.withPushRelay({ try $0?.phone(scope.phoneID) }), phone.enrollmentEpoch == scope.enrollmentEpoch,
                  phone.state == .challenge || phone.state == .awaitingProof else { throw GatewayAuthorityError.unconfigured }
            let candidate = try GatewayTokenCandidate.decode(phone.candidate, limits: limits)
            guard proof.binding == candidate.binding else { throw GatewayAuthorityError.wrongScope }
            guard wall < candidate.expiresAtUnixMillis else { throw GatewayAuthorityError.expired }
            try tx.updatePushRelay { _ = try $0.advance(phoneID: phone.phoneID, candidate: phone.candidate, from: phone.state, to: .active) }
            return .outcome(correlationID: correlation, outcome: .proofCommitted)
        default: throw AuthorityXPCError.invalidMessage
        }
    }

    /// Answers from stored state when the same token is already known. Returns nil when a new offer is needed.
    func inspectRecovery(_ request: PhonePushRecoveryFrame, binding: AuthorityPeerBinding,
                         transaction tx: JournalTransaction, wall: UInt64) throws -> PhonePushRecoveryFrame? {
        try tx.requireDirectApprovalBinding(binding)
        guard case .resume(let correlation, let offer) = request else { throw AuthorityXPCError.invalidMessage }
        let scope = binding.scope
        guard identity.macID == scope.macID, identity.accountID == scope.accountID else { throw GatewayAuthorityError.wrongScope }
        guard let settings = try tx.withPushRelay({ try $0?.settings() }), let project = settings.projectID,
              let package = settings.packageName else { return .outcome(correlationID: correlation, failure: .unavailable) }
        guard offer.projectID == project, offer.packageName == package else { return .outcome(correlationID: correlation, failure: .incompatible) }
        guard let phone = try tx.withPushRelay({ try $0?.phone(scope.phoneID) }), phone.enrollmentEpoch == scope.enrollmentEpoch,
              phone.token == offer.token else { return nil }
        let candidate = try GatewayTokenCandidate.decode(phone.candidate, limits: limits)
        if phone.state != .active, wall >= candidate.expiresAtUnixMillis { return nil }
        return .state(correlationID: correlation, state: try .init(metadata: .init(candidate),
            phase: phone.state == .active ? .proofCommitted : .awaitingProviderProof))
    }

    func processRecovery(_ request: PhonePushRecoveryFrame, binding: AuthorityPeerBinding,
                         transaction tx: JournalTransaction, wall: UInt64) throws -> PhonePushRecoveryFrame {
        if let response = try inspectRecovery(request, binding: binding, transaction: tx, wall: wall) { return response }
        guard case .resume(let correlation, let offer) = request else { throw AuthorityXPCError.invalidMessage }
        let response = try process(.offer(correlationID: correlation, offer: offer), binding: binding, transaction: tx, wall: wall)
        switch response {
        case .prepared(_, let metadata): return .state(correlationID: correlation, state: try .init(metadata: metadata, phase: .awaitingProviderProof))
        case .outcome(_, .incompatible): return .outcome(correlationID: correlation, failure: .incompatible)
        case .outcome(_, .unavailable): return .outcome(correlationID: correlation, failure: .unavailable)
        default: throw AuthorityXPCError.invalidMessage
        }
    }

    private func makeCandidate(token: String, scope: ChannelScope, transaction tx: JournalTransaction, wall: UInt64) throws -> GatewayTokenCandidate {
        guard let enrollment = try tx.approvalEnrollments().first(where: {
            $0.approval.phoneID == scope.phoneID && $0.epoch == scope.enrollmentEpoch && $0.approval.active
        }) else { throw EnrollmentJournalError.unavailableEnrollment }
        let (expiry, overflow) = wall.addingReportingOverflow(Self.candidateLifetimeMilliseconds)
        guard !overflow else { throw GatewayAuthorityError.invalidClock }
        let revision = try nextRevision(scope.phoneID, transaction: tx, wall: wall)
        let r = identity
        let binding = try GatewayTokenBinding(ownerID: r.ownerID, macID: r.macID, accountID: r.accountID, relaySenderID: r.relaySenderID,
            lifecycleEpoch: r.lifecycleEpoch, phoneID: scope.phoneID, enrollmentEpoch: scope.enrollmentEpoch,
            candidateID: Self.random(16), tokenDigest: Data(SHA256.hash(data: Data(token.utf8))), challenge: Self.random(32),
            enrollmentTag: enrollment.notificationTag)
        return try GatewayTokenCandidate(binding: binding, revision: revision, operationID: Self.random(16),
            issuedAtUnixMillis: wall, expiresAtUnixMillis: expiry)
    }

    /// The phone refuses a different candidate that is not newer than the last one it proved. The clock keeps the revision
    /// rising after `forget` deletes the row. The stored revision covers a clock that moved back.
    private func nextRevision(_ phoneID: Data, transaction tx: JournalTransaction, wall: UInt64) throws -> UInt64 {
        guard let phone = try tx.withPushRelay({ try $0?.phone(phoneID) }) else { return wall }
        let (next, overflow) = try GatewayTokenCandidate.decode(phone.candidate, limits: limits).revision.addingReportingOverflow(1)
        guard !overflow else { throw GatewayAuthorityError.capacityExceeded }
        return max(next, wall)
    }

    static func random(_ count: Int) -> Data { SymmetricKey(size: .init(bitCount: count * 8)).withUnsafeBytes { Data($0) } }
}

/// The fixed values that every phone token binding carries. Setup creates them once for the installation.
public struct PushRelayBindingIdentity: Equatable, Sendable {
    public let ownerID: Data
    public let macID: Data
    public let accountID: Data
    public let relaySenderID: Data
    public let lifecycleEpoch: Data
    public init(ownerID: Data, macID: Data, accountID: Data, relaySenderID: Data, lifecycleEpoch: Data) throws {
        guard [ownerID, macID, accountID, relaySenderID, lifecycleEpoch].allSatisfy({ $0.count == 16 }) else {
            throw AuthorityServiceConfigurationError.invalidConfiguration
        }
        self.ownerID = ownerID; self.macID = macID; self.accountID = accountID
        self.relaySenderID = relaySenderID; self.lifecycleEpoch = lifecycleEpoch
    }
}
