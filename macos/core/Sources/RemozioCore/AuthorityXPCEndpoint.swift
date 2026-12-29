import Foundation
import RemozioProtocol

public enum AuthorityXPCEndpointError: Error { case invalidConfiguration, unavailable }

/// Share one budget across all authority transport endpoints. Admission never queues waiting work.
public final class AuthorityXPCWorkBudget: @unchecked Sendable {
    private let lock = NSLock()
    let maximum: Int
    private var active = 0
    public init(maximum: Int = 8) throws {
        guard (1...64).contains(maximum) else { throw AuthorityXPCEndpointError.invalidConfiguration }
        self.maximum = maximum
    }
    func acquire() -> Bool { lock.withLock { guard active < maximum else { return false }; active += 1; return true } }
    func release() { lock.withLock { active -= 1 } }
}

/// One exported transport connection. Handlers execute synchronously and must use the root owner's serialized journal access.
/// Request-frame handlers do not expose arbitrary signing, credential release, or target execution.
public final class AuthorityXPCEndpoint: NSObject, TransportAuthorityXPCProtocol, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let verify: () throws -> Void
    private let verifyHandshakePolicy: @Sendable () throws -> Void
    private let invalidate: () -> Void
    private let onHandshake: @Sendable () -> Void
    private var pairingProofs: AuthorityPairingProofLinks?
    private let pairingProofBootstrap = AuthorityPairingProofBootstrap()
    private let verifyProofPeer: (() throws -> XPCPeerCredentials)?
    private let snapshot: @Sendable () throws -> DirectApprovalTrust
    private let validate: @Sendable (AuthorityPeerBinding) throws -> Bool
    private let activityJournal: AuthorityJournal?
    private let budget: AuthorityXPCWorkBudget
    private let macID: Data
    private let accountID: Data
    private let frame: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
    private let pendingRequests: (@Sendable (AuthorityPeerBinding) throws -> [Data])?
    private let exchange: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)?
    private let phoneRepairNotice: (@Sendable (AuthorityPeerBinding, PhoneRepairNoticeFrame) throws -> Bool)?
    private let receipt: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)?
    private let routingExchange: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)?
    private let updateSchedulingExchange: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)?
    private let auditExchange: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)?
    private let pushRecovery: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)?
    private let pushRegistration: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)?
    private let relayAccess: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)?
    private let pushRelay: PushRelayRoot?
    private var pushRelayReady = false
    private var routingReady = false
    private var updateSchedulingReady = false
    private var auditReady = false
    private var recoveryReady = false
    private var registrationReady = false
    private var relayAccessReady = false
    private let pairingLookupHandler: AuthorityPairingLookupHandler?
    private var pairingLookupReady = false
    private let pairingLookupBudget: AuthorityXPCWorkBudget?
    private var pairingLookupAdmitted = false
    private var pairingLookupState = PairingRecoveryLookup()
    private var receiptReady = false
    private var exchangeReady = false
    private var discoveryReady = false
    private var deliveryReady = false
    private var ready = false
    private var closed = false
    private var busy = false

    /// The listener must enforce the same peer policy and own the accepted connection. Activate it only after this initializer succeeds.
    public convenience init(connection: NSXPCConnection, peerPolicy: XPCPeerPolicy, macID: Data, accountID: Data,
                            budget: AuthorityXPCWorkBudget, activityJournal: AuthorityJournal? = nil,
                            verifyHandshakePolicy: @escaping @Sendable () throws -> Void = {},
                            onHandshake: @escaping @Sendable () -> Void = {}, onClose: @escaping @Sendable () -> Void = {},
                            snapshot: @escaping @Sendable () throws -> DirectApprovalTrust,
                            validate: @escaping @Sendable (AuthorityPeerBinding) throws -> Bool,
                            requestFrame: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
                            pendingRequestIDs: (@Sendable (AuthorityPeerBinding) throws -> [Data])? = nil,
                            exchangeRequest: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)? = nil,
                            recordPhoneRepairNotice: (@Sendable (AuthorityPeerBinding, PhoneRepairNoticeFrame) throws -> Bool)? = nil,
                            pairingReceipt: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
                            pairingLookup: AuthorityPairingLookupHandler? = nil,
         pairingLookupBudget: AuthorityXPCWorkBudget? = nil,
                            phonePushRegistration: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)? = nil,
         phonePushRecovery: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)? = nil,
         phoneAudit: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)? = nil,
         phoneRouting: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)? = nil,
         phoneUpdateScheduling: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)? = nil,
         phoneRelay: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)? = nil,
         pushRelay: PushRelayRoot? = nil) throws {
        guard peerPolicy.expectedUserID != 0, macID.count == 16, accountID.count == 16 else { throw AuthorityXPCEndpointError.invalidConfiguration }
        _ = try peerPolicy.verifyCredentials(connection)
        let invocation = XPCInvocationGuard(connection: connection, policy: peerPolicy)
        self.init(macID: macID, accountID: accountID, budget: budget, activityJournal: activityJournal,
            verify: { _ = try invocation.verifyInvocation() },
            verifyProofPeer: { try invocation.verifyInvocation() }, verifyHandshakePolicy: verifyHandshakePolicy, invalidate: { [weak connection] in connection?.invalidate(); onClose() }, onHandshake: onHandshake,
            snapshot: snapshot, validate: validate, requestFrame: requestFrame, pendingRequestIDs: pendingRequestIDs,
            exchangeRequest: exchangeRequest, recordPhoneRepairNotice: recordPhoneRepairNotice, pairingReceipt: pairingReceipt, pairingLookup: pairingLookup, pairingLookupBudget: pairingLookupBudget, phonePushRegistration: phonePushRegistration, phonePushRecovery: phonePushRecovery, phoneAudit: phoneAudit, phoneRouting: phoneRouting, phoneUpdateScheduling: phoneUpdateScheduling, phoneRelay: phoneRelay, pushRelay: pushRelay)
        peerPolicy.configure(connection)
        connection.exportedInterface = NSXPCInterface(with: TransportAuthorityXPCProtocol.self)
        connection.exportedObject = self
        connection.interruptionHandler = { [weak self] in self?.close() }
        connection.invalidationHandler = { [weak self] in self?.close() }
    }
    init(macID: Data, accountID: Data, budget: AuthorityXPCWorkBudget, activityJournal: AuthorityJournal? = nil,
         verify: @escaping () throws -> Void, pairingProofs: AuthorityPairingProofLinks? = nil,
         verifyProofPeer: (() throws -> XPCPeerCredentials)? = nil,
         verifyHandshakePolicy: @escaping @Sendable () throws -> Void = {}, invalidate: @escaping () -> Void,
         onHandshake: @escaping @Sendable () -> Void = {},
         snapshot: @escaping @Sendable () throws -> DirectApprovalTrust,
         validate: @escaping @Sendable (AuthorityPeerBinding) throws -> Bool,
         requestFrame: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
         pendingRequestIDs: (@Sendable (AuthorityPeerBinding) throws -> [Data])? = nil,
         exchangeRequest: (@Sendable (AuthorityPeerBinding, AuthorityRequestExchange.Query) throws -> Data?)? = nil,
         recordPhoneRepairNotice: (@Sendable (AuthorityPeerBinding, PhoneRepairNoticeFrame) throws -> Bool)? = nil,
         pairingReceipt: (@Sendable (AuthorityPeerBinding, Data) throws -> Data?)? = nil,
         pairingLookup: AuthorityPairingLookupHandler? = nil,
         pairingLookupBudget: AuthorityXPCWorkBudget? = nil,
         phonePushRegistration: (@Sendable (AuthorityPeerBinding, PhonePushRegistrationFrame) throws -> PhonePushRegistrationFrame)? = nil,
         phonePushRecovery: (@Sendable (AuthorityPeerBinding, PhonePushRecoveryFrame) throws -> PhonePushRecoveryFrame)? = nil,
         phoneAudit: (@Sendable (AuthorityPeerBinding, PhoneAuditFrame) throws -> PhoneAuditFrame)? = nil,
         phoneRouting: (@Sendable (AuthorityPeerBinding, PhoneRoutingFrame) throws -> PhoneRoutingFrame)? = nil,
         phoneUpdateScheduling: (@Sendable (AuthorityPeerBinding, PhoneUpdateSchedulingFrame) throws -> PhoneUpdateSchedulingFrame)? = nil,
         phoneRelay: (@Sendable (AuthorityPeerBinding, PhoneRelayFrame) throws -> PhoneRelayFrame)? = nil,
         pushRelay: PushRelayRoot? = nil) {
        self.activityJournal = activityJournal
        self.pairingProofs = pairingProofs
        self.verifyProofPeer = verifyProofPeer
        self.pairingLookupHandler = pairingLookup
        self.pairingLookupBudget = pairingLookupBudget
        self.macID = macID; self.accountID = accountID; self.budget = budget
        self.verify = verify; self.verifyHandshakePolicy = verifyHandshakePolicy; self.invalidate = invalidate; self.onHandshake = onHandshake; self.snapshot = snapshot; self.validate = validate; self.frame = requestFrame; self.pendingRequests = pendingRequestIDs; self.exchange = exchangeRequest
        self.phoneRepairNotice = recordPhoneRepairNotice
        self.relayAccess = phoneRelay; self.pushRelay = pushRelay; self.receipt = pairingReceipt; self.pushRegistration = phonePushRegistration; self.pushRecovery = phonePushRecovery; self.auditExchange = phoneAudit; self.routingExchange = phoneRouting; self.updateSchedulingExchange = phoneUpdateScheduling
    }
    deinit {
        pairingProofBootstrap.close()
        pairingProofs?.retire(bootstrap: pairingProofBootstrap)
    }

    // The native listener supplies this before activating the accepted connection.
    func preparePairingProofs(_ proofs: AuthorityPairingProofLinks?) {
        lock.withLock {
            guard !closed, !ready, pairingProofs == nil else { return }
            pairingProofs = proofs
        }
    }

    public func close() {
        let notify = lock.withLock {
            guard !closed else { return false }
            closed = true
            ready = false
            pairingProofBootstrap.close()
            if pairingLookupAdmitted {
                pairingLookupAdmitted = false
                pairingLookupBudget?.release()
            }
            return true
        }
        if notify {
            pairingProofs?.retire(bootstrap: pairingProofBootstrap)
            invalidate()
        }
    }

    public func openPairingProof(reply: @escaping @Sendable (UInt64, NSXPCListenerEndpoint?) -> Void) {
        openPairingProof(rendezvousID: nil, reply: reply)
    }

    public func openPairingProofV2(_ rendezvousID: Data, reply: @escaping @Sendable (UInt64, NSXPCListenerEndpoint?) -> Void) {
        openPairingProof(rendezvousID: rendezvousID, reply: reply)
    }

    private func openPairingProof(rendezvousID: Data?, reply: @escaping @Sendable (UInt64, NSXPCListenerEndpoint?) -> Void) {
        do {
            let completed = try work {
                guard let pairingProofs, let verifyProofPeer else { return (UInt64(0), nil as NSXPCListenerEndpoint?) }
                let peer = try verifyProofPeer()
                let endpoint = try? pairingProofs.offer(bootstrap: pairingProofBootstrap, peer: peer, rendezvousID: rendezvousID)
                return (UInt64(1), endpoint)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value.0, completed.value.1) }
        } catch { close(); reply(0, nil) }
    }

    public func hello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work(handshake: true) {
                try lock.withLock {
                    guard !closed else { throw AuthorityXPCEndpointError.unavailable }
                    ready = true
                }
                onHandshake()
            }
            defer { completed.activity?.close() }
            send { reply(1) }
        } catch { close(); reply(0) }
    }
    public func requestDeliveryVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                let supported = frame != nil
                lock.withLock { deliveryReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func requestDiscoveryVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                let supported = pendingRequests != nil
                lock.withLock { discoveryReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func pendingRequestIDs(_ binding: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ discoveryReady }), let pendingRequests else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                return try AuthorityPendingRequests.encode(pendingRequests(peer), binding: peer)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func requestFrame(_ binding: Data, requestID: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ deliveryReady }), let frame, requestID.count == 16 else {
                    throw AuthorityXPCEndpointError.unavailable
                }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                // The handler rechecks enrollment and code policy inside the root's request-owner lock.
                guard let result = try frame(peer, requestID) else { return Data() }
                try AuthorityRequestFrame.validate(result, binding: peer, requestID: requestID)
                return result
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func requestExchangeVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                let supported = exchange != nil
                lock.withLock { exchangeReady = supported }
                return supported ? AuthorityRequestExchange.version : 0
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func pairingReceiptVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                let supported = receipt != nil
                lock.withLock { receiptReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func pairingReceipt(_ binding: Data, setupID: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ receiptReady }), let receipt, setupID.count == 16 else {
                    throw AuthorityXPCEndpointError.unavailable
                }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                guard let signature = try receipt(peer, setupID) else { return Data() }
                guard signature.count == 64 else { throw AuthorityXPCError.invalidMessage }
                return signature
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func pairingLookupVersion(reply: @escaping @Sendable (UInt64, UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let quota = pairingLookupHandler == nil ? 0 : pairingLookupBudget?.maximum ?? 0
                lock.withLock { pairingLookupReady = quota > 0 }
                return UInt64(quota)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value > 0 ? 1 : 0, completed.value) }
        } catch { close(); reply(0, 0) }
    }

    public func pairingLookup(_ request: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ pairingLookupReady }), let pairingLookupHandler else {
                    throw AuthorityXPCEndpointError.unavailable
                }
                try verifyHandshakePolicy()
                switch try PairingRecoveryIPC.decode(request) {
                case let .begin(query, exporter, deadline):
                    let nonce = try lock.withLock {
                        guard !closed, !pairingLookupAdmitted, let pairingLookupBudget, pairingLookupBudget.acquire() else {
                            throw AuthorityXPCEndpointError.unavailable
                        }
                        pairingLookupAdmitted = true
                        return try pairingLookupState.begin(query: query, exporter: exporter, deadline: deadline)
                    }
                    return try PairingRecoveryFrame.challenge(nonce).encode()
                case let .finish(proof):
                    guard let attempt = lock.withLock({ pairingLookupState.consume() }) else {
                        return try PairingRecoveryFrame.refused.encode()
                    }
                    let response = try pairingLookupHandler(attempt.query, attempt.signingInput(), proof)
                    try verifyHandshakePolicy()
                    try verify()
                    guard DispatchTime.now().uptimeNanoseconds < attempt.deadline else {
                        return try PairingRecoveryFrame.refused.encode()
                    }
                    return try response.encode()
                }
            }
            defer { completed.activity?.close() }
            try completed.activity?.validate()
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }

    public func phoneAuditVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = auditExchange != nil
                lock.withLock { auditReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phoneAudit(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ auditReady }), let auditExchange else { throw AuthorityXPCEndpointError.unavailable }
                guard frame.count <= PhoneAuditFrame.maximumQueryBytes else { throw AuthorityXPCError.invalidMessage }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhoneAuditFrame.decode(frame)
                try AuthorityPhoneAuditExchange.request(request)
                let result = try auditExchange(peer, request)
                try AuthorityPhoneAuditExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func phoneUpdateSchedulingVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = updateSchedulingExchange != nil
                lock.withLock { updateSchedulingReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phoneUpdateScheduling(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ updateSchedulingReady }), let updateSchedulingExchange else {
                    throw AuthorityXPCEndpointError.unavailable
                }
                guard frame.count <= PhoneUpdateSchedulingFrame.maximumBytes else { throw AuthorityXPCError.invalidMessage }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhoneUpdateSchedulingFrame.decode(frame)
                try AuthorityPhoneUpdateSchedulingExchange.request(request, binding: peer)
                let result = try updateSchedulingExchange(peer, request)
                try AuthorityPhoneUpdateSchedulingExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func phoneRoutingVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = routingExchange != nil
                lock.withLock { routingReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phoneRouting(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ routingReady }), let routingExchange else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhoneRoutingFrame.decode(frame)
                try AuthorityPhoneRoutingExchange.request(request, binding: peer)
                let result = try routingExchange(peer, request)
                try AuthorityPhoneRoutingExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func phonePushRecoveryVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = pushRecovery != nil
                lock.withLock { recoveryReady = supported }
                return supported ? UInt64(2) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phonePushRecovery(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ recoveryReady }), let pushRecovery else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhonePushRecoveryFrame.decode(frame)
                try AuthorityPhonePushRecoveryExchange.request(request, binding: peer)
                let result = try pushRecovery(peer, request)
                try AuthorityPhonePushRecoveryExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func phonePushRegistrationVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = pushRegistration != nil
                lock.withLock { registrationReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phonePushRegistration(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ registrationReady }), let pushRegistration else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhonePushRegistrationFrame.decode(frame)
                try AuthorityPhonePushExchange.request(request, binding: peer)
                let result = try pushRegistration(peer, request)
                try AuthorityPhonePushExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func phoneRelayVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = relayAccess != nil
                lock.withLock { relayAccessReady = supported }
                return supported ? UInt64(1) : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func phoneRelay(_ binding: Data, frame: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ relayAccessReady }), let relayAccess else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try PhoneRelayFrame.decode(frame)
                try AuthorityPhoneRelayExchange.request(request)
                let result = try relayAccess(peer, request)
                try AuthorityPhoneRelayExchange.response(result, to: request, binding: peer)
                return try result.encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    /// Push relay forwarding. Transport negotiates it on its own connection.
    public func pushRelayVersion(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                let supported = pushRelay != nil
                lock.withLock { pushRelayReady = supported }
                return supported ? PushRelayForwarder.version : UInt64(0)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(0) }
    }
    public func pushRelayWork(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                guard lock.withLock({ pushRelayReady }), let pushRelay else { throw AuthorityXPCEndpointError.unavailable }
                return try pushRelay.work().encode()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func pushRelayResult(_ result: Data, reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                guard lock.withLock({ pushRelayReady }), let pushRelay else { throw AuthorityXPCEndpointError.unavailable }
                try pushRelay.result(PushRelayWorkResult.decode(result))
                return true
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(false) }
    }
    public func phoneRelayUpgrade(_ connection: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                try verifyHandshakePolicy()
                guard lock.withLock({ pushRelayReady }), let pushRelay else { throw AuthorityXPCEndpointError.unavailable }
                return try pushRelay.phoneRelayUpgrade(connection: connection.isEmpty ? nil : connection)?.encode() ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func exchangeRequest(_ binding: Data, query: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ exchangeReady }), let exchange else { throw AuthorityXPCEndpointError.unavailable }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                let request = try AuthorityRequestExchange.decode(query)
                guard let result = try exchange(peer, request) else { return Data() }
                try AuthorityRequestExchange.validateResponse(result, binding: peer, requestID: request.requestID,
                    decisionFrame: request.decisionFrame, refusalAttempt: request.refusalAttempt)
                return result
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func recordPhoneRepairNotice(_ binding: Data, notice: Data, reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let completed = try work {
                guard lock.withLock({ exchangeReady }), let phoneRepairNotice else { return false }
                let peer = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                return try phoneRepairNotice(peer, PhoneRepairNoticeFrame.decode(notice))
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { reply(false) }
    }
    public func trustSnapshot(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try work {
                let trust = try snapshot()
                guard trust.macID == macID, trust.accountID == accountID else { throw AuthorityXPCEndpointError.unavailable }
                return try AuthorityTrustCodec.encodeSnapshot(trust)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func validatePeer(_ binding: Data, reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let completed = try work {
                let decoded = try AuthorityTrustCodec.decodeBinding(binding, expectedMacID: macID, expectedAccountID: accountID)
                return try validate(decoded)
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(false) }
    }
    private func work<T>(handshake: Bool = false, _ body: () throws -> T) throws -> (value: T, activity: ReleaseActivityToken?) {
        try begin(handshake: handshake); defer { end() }
        let activity = try activityJournal?.acquireReleaseActivity()
        var transferred = false
        defer { if !transferred { activity?.close() } }
        if handshake { try verifyHandshakePolicy() }
        let value = try body()
        try activity?.validate()
        transferred = true
        return (value, activity)
    }
    private func begin(handshake: Bool) throws {
        try verify()
        try lock.withLock {
            guard !closed, ready != handshake, !busy, budget.acquire() else { throw AuthorityXPCEndpointError.unavailable }
            busy = true
        }
    }
    private func end() { lock.withLock { budget.release(); busy = false } }
    private func send(_ reply: () -> Void) { lock.withLock { if !closed { reply() } } }
}
