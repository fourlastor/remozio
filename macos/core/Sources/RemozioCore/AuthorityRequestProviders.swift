import CryptoKit
import Foundation
import RemozioProtocol

/// The transaction validator binds both receipt reads to the current transport policy.
public typealias AuthorityPairingReceiptProvider = @Sendable (
    ApprovalRequestCoordinator, AuthorityPeerBinding, Data, @Sendable (JournalTransaction) throws -> Void
) throws -> Data?

/// Trusted routing provider. Invocation policy and current enrollment must be checked by the journal owner.
public typealias AuthorityPhoneRoutingProvider = @Sendable (
    ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneRoutingFrame, @Sendable () throws -> AuthorityMoment
) throws -> PhoneRoutingFrame

/// The transaction validator binds both audit reads to the current transport policy.
public typealias AuthorityPhoneAuditProvider = @Sendable (
    ApprovalRequestCoordinator, AuthorityPeerBinding, PhoneAuditFrame, @Sendable () throws -> AuthorityMoment,
    @Sendable (JournalTransaction) throws -> Void
) throws -> PhoneAuditFrame

/// A single configured signer, clock contract, and payload budget for all root request operations.
public struct AuthorityRequestProviders: Sendable {
    let configurationBytes: Data
    let requestFrame: AuthorityRequestFrameProvider
    let pendingRequestIDs: AuthorityPendingRequestsProvider
    let exchangeRequest: AuthorityRequestExchangeProvider
    let pairingReceipt: AuthorityPairingReceiptProvider
    private let pairingLookup: @Sendable (@escaping @Sendable () throws -> AuthorityMoment) -> AuthorityPairingLookupProvider
    let phoneRouting: AuthorityPhoneRoutingProvider?
    let phoneAudit: AuthorityPhoneAuditProvider?
    let receiptTime: @Sendable () -> UInt64?

    /// Production requires a restored device-bound key. Callbacks must not reenter the service, journal, or request owner.
    public init(configuration: AuthorityServiceConfiguration, signer: EnclaveAuthorityRequestSigner,
                routing: @escaping @Sendable () throws -> PresenceRouting,
                receiptTime: @escaping @Sendable () -> UInt64? = { nil }) throws {
        guard signer.macID == configuration.macID, signer.accountID == configuration.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        try self.init(configuration: configuration, publicKey: signer.publicKey,
            signing: { try signer.sign($0) }, routing: routing, receiptTime: receiptTime,
            receiptValidation: AuthoritySelfValidation.validate)
    }

    /// The presence runtime reads the durable mode through each serialized request operation.
    public init(configuration: AuthorityServiceConfiguration, signer: EnclaveAuthorityRequestSigner,
                presence: AuthorityPresenceRuntime, routingWallTime: (@Sendable () -> UInt64?)? = nil,
                receiptTime: @escaping @Sendable () -> UInt64? = { nil }) throws {
        guard signer.macID == configuration.macID, signer.accountID == configuration.accountID,
              presence.configuration.macID == configuration.macID, presence.configuration.accountID == configuration.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
        try self.init(configuration: configuration, publicKey: signer.publicKey, signing: { try signer.sign($0) },
            routing: { throw AuthorityPresenceError.unavailable }, receiptTime: receiptTime,
            presence: presence, routingWallTime: routingWallTime, receiptValidation: AuthoritySelfValidation.validate)
    }

    /// Software signing exists only in internal component fixtures, never as a public custody fallback.
    init(configuration: AuthorityServiceConfiguration, publicKey: Data,
         signing: @escaping @Sendable (Data) throws -> Data,
         routing: @escaping @Sendable () throws -> PresenceRouting,
         receiptTime: @escaping @Sendable () -> UInt64? = { nil },
         presence: AuthorityPresenceRuntime? = nil,
         routingWallTime: (@Sendable () -> UInt64?)? = nil,
         receiptValidation: @escaping @Sendable (JournalTransaction) throws -> Void = { _ in }) throws {
        guard publicKey.count == 65, publicKey.first == 4,
              (try? P256.Signing.PublicKey(x963Representation: publicKey)) != nil,
              configuration.maximumPayloadBytes > ApprovalMessage.overheadBytes else {
            throw AuthorityServiceConfigurationError.invalidConfiguration
        }
        if let presence {
            guard presence.configuration.macID == configuration.macID, presence.configuration.accountID == configuration.accountID else {
                throw AuthorityPresenceError.wrongScope
            }
        }
        guard routingWallTime == nil || (presence != nil && configuration.maximumPayloadBytes >= PhoneRoutingFrame.maximumBytes) else {
            throw AuthorityServiceConfigurationError.invalidConfiguration
        }
        configurationBytes = configuration.canonicalBytes
        self.receiptTime = receiptTime
        let bodyBudget = configuration.maximumRequestBodyBytes
        let statusBudget = min(bodyBudget, AuthorityRequestExchange.maximumFrameBytes - ApprovalMessage.overheadBytes)
        requestFrame = { owner, binding, id, clock in
            try Self.requireScope(binding, configuration: configuration)
            let frameRouting = try presence?.deliveryRouting(owner: owner)
            return try owner.retainedDeliveryFrame(binding: binding, requestID: id, authorityPublicKey: publicKey,
                maximumBodyBytes: bodyBudget, now: clock, routing: { try frameRouting?(clock()) ?? routing() }, receiptTimeMs: receiptTime(), signer: signing)
        }
        pendingRequestIDs = { owner, binding, clock in
            try Self.requireScope(binding, configuration: configuration)
            let moment = try clock()
            return try owner.pendingDeliveryRequestIDs(binding: binding, routing: presence?.routing(owner: owner, now: moment) ?? routing(), now: moment)
        }
        exchangeRequest = { owner, binding, query, clock in
            try Self.requireScope(binding, configuration: configuration)
            return try owner.exchangeRequest(binding: binding, requestID: query.requestID, decisionFrame: query.decisionFrame,
                refusalAttempt: query.refusalAttempt, authorityPublicKey: publicKey,
                maximumBodyBytes: statusBudget, now: clock, receiptTimeMs: receiptTime(), signer: signing)
        }
        if let presence, let routingWallTime {
            phoneRouting = { owner, binding, frame, clock in
                try Self.requireScope(binding, configuration: configuration)
                return try owner.phoneRouting(frame, binding: binding, authorityPublicKey: publicKey, now: clock,
                    wallTime: routingWallTime, routing: { try presence.routing(owner: $0, now: $1) }, signer: signing)
            }
        } else { phoneRouting = nil }
        if configuration.auditVersions.contains(1), configuration.maximumPayloadBytes > PhoneAuditFrame.overheadBytes {
            let maximum = min(configuration.maximumPayloadBytes, PhoneAuditFrame.maximumBytes)
            phoneAudit = { owner, binding, frame, clock, validateTransport in
                try Self.requireScope(binding, configuration: configuration)
                return try owner.phoneAudit(frame, binding: binding, authorityPublicKey: publicKey,
                    maximumFrameBytes: maximum, now: clock, validateTransport: validateTransport, signer: signing)
            }
        } else { phoneAudit = nil }
        pairingLookup = { clock in
            { owner, query, input, proof, validateTransport in
                try owner.recoverPairing(query, signingInput: input, proof: proof, authorityPublicKey: publicKey,
                    now: clock, verifyHost: { transaction in
                        try receiptValidation(transaction)
                        try validateTransport(transaction)
                    }, sign: signing)
            }
        }
        pairingReceipt = { owner, binding, setupID, validateTransport in
            try Self.requireScope(binding, configuration: configuration)
            guard setupID.count == 16 else { throw AuthorityXPCError.invalidMessage }
            return try owner.pairingReceipt(setupID: setupID, binding: binding, authorityPublicKey: publicKey,
                verifyHost: { transaction in
                    try receiptValidation(transaction)
                    try validateTransport(transaction)
                }, sign: signing)
        }
    }
    func pairingLookupProvider(clock: @escaping @Sendable () throws -> AuthorityMoment) -> AuthorityPairingLookupProvider {
        pairingLookup(clock)
    }

    func expirePending(_ owner: ApprovalRequestCoordinator, clock: @Sendable () throws -> AuthorityMoment) throws -> [ApprovalRequestState] {
        let now = try clock(), receipt = receiptTime()
        do {
            try owner.retirePendingForUninstall(now: now, receiptTimeMs: receipt)
            try owner.retireAbandoned(now: now, receiptTimeMs: receipt)
        } catch UpdateAdmissionBarrierError.busy { return [] }
        return try owner.expirePending(now: now, receiptTimeMs: receipt)
    }
    func requireConfiguration(_ configuration: AuthorityServiceConfiguration) throws {
        guard configuration.canonicalBytes == configurationBytes else { throw AuthorityServiceConfigurationError.invalidConfiguration }
    }
    private static func requireScope(_ binding: AuthorityPeerBinding, configuration: AuthorityServiceConfiguration) throws {
        guard binding.scope.macID == configuration.macID, binding.scope.accountID == configuration.accountID else {
            throw AuthorityRequestSignerError.wrongIdentity
        }
    }
}
