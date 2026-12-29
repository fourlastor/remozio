import Foundation
import Security
import RemozioProtocol

/// Why a transport incarnation ended, for the service log. It holds no request, phone or key data.
public enum DirectTransportStop: Error, Equatable { case closed, listenerFailed, authority(AuthorityXPCError) }

/// Owns one transport incarnation. Authority reconnection requires a new service instance.
public actor DirectApprovalTransportService {
    private let feed: AuthorityTrustFeed
    private let host: DirectApprovalTransportHost
    private let useDefaultDelivery: Bool
    private let requestDeliveryTimeoutMilliseconds: UInt64
    private let requestRefreshMilliseconds: UInt64
    private var started = false
    private var closed = false

    public init(macID: Data, accountID: Data, identity: sending SecIdentity,
                authorityServiceName: String, authorityPolicy: XPCPeerPolicy,
                binding: DirectApprovalListener.Binding = .localNetwork,
                maximumConnections: Int = 8, timeoutMilliseconds: UInt64 = 15_000,
                authorityTimeoutMilliseconds: UInt64 = 5000, refreshMilliseconds: UInt64 = 5000,
                maximumWaiting: Int = 8, requestDeliveryTimeoutMilliseconds: UInt64 = 30_000,
                requestRefreshMilliseconds: UInt64 = 5000, phoneRelayPort: PhoneRelayPort? = nil,
                handler: (@Sendable (DirectApprovalSession, NegotiatedNetworkChannel) async throws -> Void)? = nil) throws {
        guard (1...60_000).contains(requestDeliveryTimeoutMilliseconds),
              (1...60_000).contains(requestRefreshMilliseconds) else { throw DirectListenerError.invalidConfiguration }
        self.requestDeliveryTimeoutMilliseconds = requestDeliveryTimeoutMilliseconds
        self.requestRefreshMilliseconds = requestRefreshMilliseconds
        let feed = try AuthorityTrustFeed(serviceName: authorityServiceName, peerPolicy: authorityPolicy,
            macID: macID, accountID: accountID, timeoutMilliseconds: authorityTimeoutMilliseconds,
            refreshMilliseconds: refreshMilliseconds,
            // Relayed phones have their own connections, and all of them can ask Root at the same time.
            maximumWaiting: phoneRelayPort == nil ? maximumWaiting : min(64, maximumWaiting + maximumConnections))
        self.feed = feed
        useDefaultDelivery = handler == nil
        host = try DirectApprovalTransportHost(macID: macID, accountID: accountID, identity: identity,
            binding: binding, maximumConnections: maximumConnections, timeoutMilliseconds: timeoutMilliseconds,
            phoneRelayPort: phoneRelayPort, validatePeer: { try await feed.validatePeer($0, revision: $1) },
            handler: handler ?? { _, _ in throw DirectHostError.stopped })
    }

    init(feed: AuthorityTrustFeed, host: DirectApprovalTransportHost, useDefaultDelivery: Bool = false, requestRefreshMilliseconds: UInt64 = 5000) {
        self.feed = feed; self.host = host; self.useDefaultDelivery = useDefaultDelivery
        requestDeliveryTimeoutMilliseconds = 30_000
        self.requestRefreshMilliseconds = requestRefreshMilliseconds
    }

    deinit {
        let feed = feed, host = host
        Task { await feed.close(); await host.closeAndWait(); await feed.closeAndWait() }
    }

    public var state: DirectHostState { get async { await host.state } }
    /// Read this only after `state` shows that the service cannot continue.
    public var stop: DirectTransportStop {
        get async {
            if let failure = await feed.failure { return .authority(failure) }
            switch await host.state {
            case .failed: return .listenerFailed
            case .authorityUnavailable: return .authority(.closed)
            default: return .closed
            }
        }
    }

    /// Fetches trust now instead of at the next periodic refresh, and waits until the listener accepts this phone.
    /// This grants no trust: Root alone decides which phones the snapshot lists. False means the limit passed first.
    /// The refresh belongs to the feed, so the limit or a cancelled caller never cancels an authority call.
    @discardableResult
    public func waitUntilAccepting(_ scope: ChannelScope, timeoutMilliseconds: UInt64) async -> Bool {
        let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int64(min(timeoutMilliseconds, 60_000))))
        while started, !closed {
            if await host.accepts(scope) { return true }
            guard ContinuousClock.now < deadline else { return false }
            // A refresh that was already running can hold a snapshot from before the pairing, so ask again.
            if !(await host.trusts(scope)) { await feed.scheduleRefresh() }
            do { try await Task.sleep(for: .milliseconds(50)) } catch { return false }
        }
        return false
    }

    public func start() async throws {
        guard !started, !closed else { throw DirectHostError.stopped }
        started = true
        do {
            try Task.checkCancellation()
            if useDefaultDelivery {
                let timeout = requestDeliveryTimeoutMilliseconds, refresh = requestRefreshMilliseconds
                try await host.configureHandler { [weak self] session, channel in
                    guard let self else { throw DirectHostError.stopped }
                    switch channel.purpose {
                    case .approvals:
                        try await self.runRequestExchange(for: session, over: channel, timeoutMilliseconds: timeout, refreshMilliseconds: refresh)
                    case .pairingReceipt:
                        try await self.runPairingReceiptRecovery(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .pendingSnapshot:
                        try await self.runPendingRequestSnapshot(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .pushRegistration:
                        try await self.runPhonePushRegistration(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .pushRecovery:
                        try await self.runPhonePushRecovery(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .relay:
                        try await self.runPhoneRelay(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .routing:
                        try await self.runPhoneRouting(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .audit:
                        try await self.runPhoneAudit(for: session, over: channel, timeoutMilliseconds: timeout)
                    case .updateScheduling:
                        try await self.runPhoneUpdateScheduling(for: session, over: channel, timeoutMilliseconds: timeout)
                    }
                }
            }
            try await feed.start(host: host)
            if useDefaultDelivery {
                let deliveryResultsSupported = try await feed.supportsRequestExchange()
                try await host.configureRequestDeliveryResultSupport(deliveryResultsSupported)
                let pairingLookupQuota: Int
                do { pairingLookupQuota = try await feed.withPairingLookup { try await $0.requirePairingLookupSupport() } }
                catch is CancellationError { throw CancellationError() }
                catch { pairingLookupQuota = 0 }
                if pairingLookupQuota > 0 {
                    try await host.configurePairingRecovery(quota: pairingLookupQuota) { [weak self] channel, exporter, uptimeDeadline, deadline in
                        guard let self else { throw DirectHostError.stopped }
                        try await self.runPairingLookup(on: channel, exporter: exporter,
                            uptimeDeadline: uptimeDeadline, deadline: deadline)
                    }
                }
                let routingSupported: Bool
                do { try await feed.requirePhoneRoutingSupport(); routingSupported = true }
                catch is CancellationError { throw CancellationError() }
                catch { routingSupported = false }
                try Task.checkCancellation()
                try await host.configurePhoneRoutingSupport(routingSupported)
                let auditSupported: Bool
                do { try await feed.requirePhoneAuditSupport(); auditSupported = true }
                catch is CancellationError { throw CancellationError() }
                catch { auditSupported = false }
                try Task.checkCancellation()
                try await host.configurePhoneAuditSupport(auditSupported)
                let updateSupported: Bool
                do { try await feed.requirePhoneUpdateSchedulingSupport(); updateSupported = true }
                catch is CancellationError { throw CancellationError() }
                catch { updateSupported = false }
                try Task.checkCancellation()
                try await host.configurePhoneUpdateSchedulingSupport(updateSupported)
            }
            guard !closed else { throw DirectHostError.stopped }
            try Task.checkCancellation()
            try await host.start()
            guard !closed else { throw DirectHostError.stopped }
            try Task.checkCancellation()
        } catch { await close(); throw error }
    }

    /// Retrieves a frame for this live phone session. It neither acknowledges delivery nor grants an action.
    public func requestFrame(for session: DirectApprovalSession, requestID: Data) async throws -> Data? {
        guard started, !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        let frame = try await feed.requestFrame(session.peer, revision: session.revision, requestID: requestID)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        return frame
    }

    /// Discover requests for this live phone session. Fetch and verify each returned request separately.
    public func pendingRequestIDs(for session: DirectApprovalSession) async throws -> [Data] {
        guard started, !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        let ids = try await feed.pendingRequestIDs(session.peer, revision: session.revision)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        return ids
    }

    /// Exchange state for this live session. A lost response does not prove that a submitted decision lost.
    public func exchangeRequest(for session: DirectApprovalSession, requestID: Data, decisionFrame: Data? = nil,
                                refusalAttempt: DecisionRefusalFrame.Attempt? = nil) async throws -> Data? {
        guard started, !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        let status = try await feed.exchangeRequest(session.peer, revision: session.revision,
            requestID: requestID, decisionFrame: decisionFrame, refusalAttempt: refusalAttempt)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
        return status
    }

    func recordPhoneRepairNotice(for session: DirectApprovalSession, notice: PhoneRepairNoticeFrame) async throws -> Bool {
        try await validate(session)
        let retained = try await feed.recordPhoneRepairNotice(session.peer, revision: session.revision, notice: notice)
        try await validate(session)
        return retained
    }

    /// Sends one bounded discovery snapshot over the admitted channel. Writes are not phone receipts or approvals.
    /// Custom handlers may continue with other operations after this snapshot.
    /// Failure closes the channel. Missing or incompatible frames do not imply a terminal request outcome.
    public func deliverPendingRequests(for session: DirectApprovalSession, over channel: NegotiatedNetworkChannel,
                                       timeoutMilliseconds: UInt64 = 30_000) async throws {
        try await withTaskCancellationHandler {
            do {
                guard started, !closed else { throw DirectHostError.stopped }
                guard (1...60_000).contains(timeoutMilliseconds) else { throw ApprovalChannelError.invalidInput }
                let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int64(timeoutMilliseconds)))
                let metadata = try await channel.negotiated()
                guard metadata.peer.role == .phone, metadata.peer.scope == session.peer.scope,
                      metadata.envelopeVersion == 1,
                      session.peer.requests.contains(where: { local in
                          metadata.peer.requests.contains { $0.kind == local.kind && $0.wireVersion == local.wireVersion &&
                              $0.schemaVersion == local.schemaVersion }
                      }) else { throw ApprovalChannelError.invalidInput }
                let ids = try await pendingRequestIDs(for: session)
                for id in ids {
                    try Task.checkCancellation()
                    guard ContinuousClock.now < deadline else { throw ApprovalChannelError.timedOut }
                    guard let frame = try await requestFrame(for: session, requestID: id) else { continue }
                    guard try Self.supports(frame, maximumBytes: session.peer.maximumPayloadBytes,
                        local: session.peer.requests, remote: metadata.peer.requests) else { continue }
                    try await host.validate(session)
                    try Task.checkCancellation()
                    guard !closed else { throw DirectHostError.stopped }
                    try await Self.send(frame, over: channel, deadline: deadline)
                }
                try Task.checkCancellation()
                guard !closed else { throw DirectHostError.stopped }
                guard ContinuousClock.now < deadline else { throw ApprovalChannelError.timedOut }
            } catch {
                await channel.closeAndWait()
                throw error
            }
        } onCancel: { channel.close() }
    }

    /// Runs until EOF, cancellation, or loss of the authority session. Decisions are never retried automatically.
    public func runRequestExchange(for session: DirectApprovalSession, over channel: NegotiatedNetworkChannel,
                                   timeoutMilliseconds: UInt64 = 30_000, refreshMilliseconds: UInt64 = 5000) async throws {
        try await withTaskCancellationHandler {
            do {
                guard (1...60_000).contains(timeoutMilliseconds), (1...60_000).contains(refreshMilliseconds) else {
                    throw ApprovalChannelError.invalidInput
                }
                try await validate(session)
                let metadata = try await channel.negotiated()
                guard metadata.peer.role == .phone, metadata.peer.scope == session.peer.scope, metadata.envelopeVersion == 1,
                      session.peer.requests.contains(where: { local in metadata.peer.requests.contains {
                          $0.kind == local.kind && $0.wireVersion == local.wireVersion && $0.schemaVersion == local.schemaVersion
                      } }) else { throw ApprovalChannelError.invalidInput }
                guard try await feed.supportsRequestExchange() else {
                    try await deliverPendingRequests(for: session, over: channel, timeoutMilliseconds: timeoutMilliseconds)
                    return
                }
                let deliveryResultSchemas = try await channel.requestDeliveryResultSchemas()
                let supportsDecisionRefusals = try await channel.supportsDecisionRefusals()
                try await DirectApprovalRequestExchangeLoop(service: self, session: session, channel: channel,
                    remoteRequests: metadata.peer.requests, deliveryResultSchemas: deliveryResultSchemas,
                    supportsDecisionRefusals: supportsDecisionRefusals,
                    supportsPhoneRepairNotices: try await channel.supportsPhoneRepairNotices(),
                    timeoutMilliseconds: timeoutMilliseconds,
                    refreshMilliseconds: refreshMilliseconds).run()
            } catch {
                await channel.closeAndWait()
                throw error
            }
        } onCancel: { channel.close() }
    }

    /// Returns only a bounded registration reply from the current authority. No application request is replayed.
    public func phonePushRegistration(for session: DirectApprovalSession, frame: PhonePushRegistrationFrame) async throws -> PhonePushRegistrationFrame {
        try await validate(session)
        let response: PhonePushRegistrationFrame
        do { response = try await feed.phonePushRegistration(session.peer, revision: session.revision, frame: frame) }
        catch AuthorityXPCError.unsupportedPhonePushRegistration { response = .outcome(correlationID: frame.correlationID, outcome: .incompatible) }
        try await validate(session)
        return response
    }

    /// The phone repeats the same request to learn when the relay accepted its secret, so a failure needs no repeat here.
    func phoneRelay(for session: DirectApprovalSession, frame: PhoneRelayFrame) async throws -> PhoneRelayFrame {
        let binding = AuthorityPeerBinding(peer: session.peer, revision: session.revision)
        try AuthorityPhoneRelayExchange.request(frame)
        try await validate(session)
        let response: PhoneRelayFrame
        do { response = try await feed.phoneRelay(session.peer, revision: session.revision, frame: frame) }
        catch AuthorityXPCError.unsupportedPhoneRelay { response = .failure(correlationID: frame.correlationID, failure: .incompatible) }
        catch is CancellationError { throw CancellationError() }
        catch { response = .failure(correlationID: frame.correlationID, failure: .unavailable) }
        try AuthorityPhoneRelayExchange.response(response, to: frame, binding: binding)
        try await validate(session)
        return response
    }

    /// Preflight sends no provider token. An ambiguous failure remains unavailable.
    func phonePushRecoveryReadiness(for session: DirectApprovalSession) async throws -> PhonePushRecoveryFailure? {
        try await validate(session)
        let failure: PhonePushRecoveryFailure?
        do { try await feed.requirePhonePushRecoverySupport(); failure = nil }
        catch AuthorityXPCError.unsupportedPhonePushRecovery { failure = .incompatible }
        catch is CancellationError { throw CancellationError() }
        catch { failure = .unavailable }
        try await validate(session)
        return failure
    }

    /// Recovers through the current authority once. An uncertain operation is not replayed.
    public func phonePushRecovery(for session: DirectApprovalSession, frame: PhonePushRecoveryFrame) async throws -> PhonePushRecoveryFrame {
        try await validate(session)
        let response = try await feed.phonePushRecovery(session.peer, revision: session.revision, frame: frame)
        try await validate(session)
        return response
    }

    private func runPairingLookup(on channel: NetworkByteChannel, exporter: Data, uptimeDeadline: UInt64,
                                  deadline: ContinuousClock.Instant) async throws {
        guard started, !closed else { throw DirectHostError.stopped }
        let feed = feed
        let exchange = PairingRecoveryNetworkExchange(channel: channel, deadline: deadline)
        try await exchange.run(lookup: { query, exchange in
            try await feed.withPairingLookup { link in
                let challenge = try await link.beginPairingLookup(query, exporter: exporter, deadline: uptimeDeadline)
                try await feed.requirePairingLookupAuthority()
                let proof = try await exchange.receiveProof(challenge: challenge)
                return try await link.finishPairingLookup(proof)
            }
        }, verifyReply: { try await feed.requirePairingLookupAuthority() })
    }

    /// Returns only the existing commit proof for this admitted phone and retained setup ID.
    public func pairingReceipt(for session: DirectApprovalSession, setupID: Data) async throws -> Data? {
        try await validate(session)
        let signature = try await feed.pairingReceipt(session.peer, revision: session.revision, setupID: setupID)
        try await validate(session)
        return signature
    }

    /// One bounded read-only exchange. An unavailable receipt cannot establish an absent enrollment.
    public func runPairingReceiptRecovery(for session: DirectApprovalSession, over channel: NegotiatedNetworkChannel,
                                         timeoutMilliseconds: UInt64 = 30_000) async throws {
        try await withTaskCancellationHandler {
            do {
                guard (1...60_000).contains(timeoutMilliseconds), channel.purpose == .pairingReceipt else {
                    throw ApprovalChannelError.invalidInput
                }
                try await validate(session)
                let metadata = try await channel.negotiated()
                guard metadata.peer.role == .phone, metadata.peer.scope == session.peer.scope,
                      metadata.envelopeVersion == 1 else { throw ApprovalChannelError.invalidInput }
                let deadline = ContinuousClock.now.advanced(by: .milliseconds(Int64(timeoutMilliseconds)))
                try await withThrowingTaskGroup(of: Void.self) { group in
                    group.addTask {
                        guard let bytes = try await channel.receive(maximumBytes: min(session.peer.maximumPayloadBytes, PairingReceiptFrame.maximumBytes)),
                              case .query(let setupID) = try PairingReceiptFrame.decode(bytes) else { throw ApprovalChannelError.invalidInput }
                        let signature = try await self.pairingReceipt(for: session, setupID: setupID)
                        let response = try PairingReceiptFrame.response(setupID: setupID, signature: signature).encode()
                        guard response.count <= session.peer.maximumPayloadBytes else { throw ApprovalChannelError.invalidInput }
                        try await self.validate(session)
                        try await Self.send(response, over: channel, deadline: deadline)
                    }
                    group.addTask {
                        try await ContinuousClock().sleep(until: deadline)
                        channel.close()
                        throw ApprovalChannelError.timedOut
                    }
                    defer { group.cancelAll() }
                    _ = try await group.next()
                }
                await channel.closeAndWait()
            } catch { await channel.closeAndWait(); throw error }
        } onCancel: { channel.close() }
    }

    func validate(_ session: DirectApprovalSession) async throws {
        try Task.checkCancellation()
        guard started, !closed else { throw DirectHostError.stopped }
        try await host.validate(session)
        try Task.checkCancellation()
        guard !closed else { throw DirectHostError.stopped }
    }

    static func supports(_ frame: Data, maximumBytes: Int,
                         local: [ChannelRequestCapability], remote: [ChannelRequestCapability]) throws -> Bool {
        try supportedRequest(frame, maximumBytes: maximumBytes, local: local, remote: remote) != nil
    }

    static func supportedRequest(_ frame: Data, maximumBytes: Int, local: [ChannelRequestCapability],
                                 remote: [ChannelRequestCapability]) throws
        -> (message: ApprovalMessage, fields: [UInt64: CBORValue], limits: CBORLimits)? {
        guard frame.count <= maximumBytes, maximumBytes > ApprovalMessage.overheadBytes else {
            throw ApprovalChannelError.invalidInput
        }
        let message = try ApprovalMessage.decode(frame, maximumBodyBytes: maximumBytes - ApprovalMessage.overheadBytes)
        let limits = try CBORLimits(maxBytes: maximumBytes, maxDepth: 32, maxItems: 262_144)
        guard message.type == .request, message.purpose == .issuedRequest,
              case .map(let body) = try DeterministicCBOR.decode(message.body, limits: limits),
              case .unsigned(let kind) = body[5], case .unsigned(let schema) = body[6],
              case .array(let values) = body[7], values.count <= 64 else { throw ApprovalChannelError.invalidInput }
        var features = Set<UInt64>(), previous: UInt64?
        for value in values {
            guard case .unsigned(let feature) = value, previous == nil || feature > previous! else {
                throw ApprovalChannelError.invalidInput
            }
            features.insert(feature); previous = feature
        }
        func accepts(_ capabilities: [ChannelRequestCapability]) -> Bool {
            capabilities.contains { $0.kind == kind && $0.wireVersion == message.wireVersion &&
                $0.schemaVersion == schema && features.isSubset(of: $0.features) }
        }
        guard accepts(local), accepts(remote) else { return nil }
        return (message, body, limits)
    }

    static func send(_ frame: Data, over channel: NegotiatedNetworkChannel,
                             deadline: ContinuousClock.Instant) async throws {
        guard ContinuousClock.now < deadline else { throw ApprovalChannelError.timedOut }
        do {
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask { try await channel.send(frame) }
                group.addTask {
                    try await ContinuousClock().sleep(until: deadline)
                    channel.close()
                    throw ApprovalChannelError.timedOut
                }
                defer { group.cancelAll() }
                _ = try await group.next()
            }
        } catch {
            if !Task.isCancelled, ContinuousClock.now >= deadline { throw ApprovalChannelError.timedOut }
            throw error
        }
    }

    /// Audit responses grant no action authority. The phone retains only independently verified evidence.
    public func phoneAudit(for session: DirectApprovalSession, frame: PhoneAuditFrame) async throws -> PhoneAuditFrame {
        try await validate(session)
        let response: PhoneAuditFrame
        do { response = try await feed.phoneAudit(session.peer, revision: session.revision, frame: frame) }
        catch AuthorityXPCError.unsupportedPhoneAudit { response = .failure(queryNonce: frame.queryNonce, reason: .incompatible) }
        try await validate(session)
        return response
    }

    /// Read or apply once through the current Root incarnation. A missing acknowledgment never causes a replay.
    public func phoneRouting(for session: DirectApprovalSession, frame: PhoneRoutingFrame) async throws -> PhoneRoutingFrame {
        try await validate(session)
        let response: PhoneRoutingFrame
        do { response = try await feed.phoneRouting(session.peer, revision: session.revision, frame: frame) }
        catch AuthorityXPCError.unsupportedPhoneRouting { response = .failure(queryNonce: frame.queryNonce, reason: .incompatible) }
        try await validate(session)
        return response
    }

    /// A missing reply never permits replay. The enrolled phone must verify the signed response.
    public func phoneUpdateScheduling(for session: DirectApprovalSession, frame: PhoneUpdateSchedulingFrame) async throws -> PhoneUpdateSchedulingFrame {
        try await validate(session)
        let response: PhoneUpdateSchedulingFrame
        do { response = try await feed.phoneUpdateScheduling(session.peer, revision: session.revision, frame: frame) }
        catch AuthorityXPCError.unsupportedPhoneUpdateScheduling { response = .failure(queryNonce: frame.queryNonce, reason: .incompatible) }
        try await validate(session)
        return response
    }

    public func close() async {
        closed = true
        await host.close()
        await feed.close()
    }
    /// External lifetime owners join all handlers and refresh work. A handler must not await its own settlement.
    public func closeAndWait() async {
        await close()
        await host.closeAndWait()
        await feed.closeAndWait()
    }
}
