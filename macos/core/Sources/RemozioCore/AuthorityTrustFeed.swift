import Foundation
import RemozioProtocol

/// Invalidation is synchronous, including while actor callbacks are waiting to run.
final class AuthorityTrustLease: @unchecked Sendable {
    private let lock = NSLock()
    private var active = true
    var isActive: Bool { lock.withLock { active } }
    func invalidate() { lock.withLock { active = false } }
}

/// One authenticated authority incarnation, owned by the dedicated transport service.
/// Keep the host alive separately. Reconnection uses a new feed and a fresh handshake.
public actor AuthorityTrustFeed {
    typealias Factory = @Sendable (@escaping @Sendable () -> Void) throws -> AuthorityXPCChannel
    private let macID: Data
    private let accountID: Data
    private let factory: Factory
    private let refreshMilliseconds: UInt64
    private let maximumWaiting: Int
    private let lease = AuthorityTrustLease()
    private weak var host: DirectApprovalTransportHost?
    private var channel: AuthorityXPCChannel?
    private var routingLink: (id: UUID, channel: AuthorityXPCChannel)?
    private var updateSchedulingLink: (id: UUID, channel: AuthorityXPCChannel)?
    private var auditLink: (id: UUID, channel: AuthorityXPCChannel)?
    private var auditAdvertised = false
    private var emptyTrustSnapshot = false
    private var recoveryLink: (id: UUID, channel: AuthorityXPCChannel)?
    private var pairingLookups: [UUID: AuthorityXPCChannel] = [:]
    private var registrationLink: (id: UUID, channel: AuthorityXPCChannel)?
    private var timer: Task<Void, Never>?
    private var retiredTimer: Task<Void, Never>?
    private let refreshWork = OwnedTaskHandoffRegistry()
    private var inFlightOperations = 0
    private var operationDrainers: [CheckedContinuation<Void, Never>] = []
    private var lastSnapshot: Data?
    private var started = false
    private var ready = false
    private var closed = false
    private(set) var failure: AuthorityXPCError?
    private var busy = false
    private var refreshDue = false
    private var scheduledRefresh = false
    var waitingOperationCount: Int { waiters.count }
    private var waiters: [(UUID, CheckedContinuation<Void, Error>)] = []

    public init(serviceName: String, peerPolicy: XPCPeerPolicy, macID: Data, accountID: Data,
                timeoutMilliseconds: UInt64 = 5000, refreshMilliseconds: UInt64 = 5000,
                maximumWaiting: Int = 8) throws {
        guard macID.count == 16, accountID.count == 16, (500...60_000).contains(refreshMilliseconds),
              (0...64).contains(maximumWaiting) else { throw AuthorityXPCError.invalidConfiguration }
        self.macID = macID; self.accountID = accountID
        self.refreshMilliseconds = refreshMilliseconds; self.maximumWaiting = maximumWaiting
        factory = { onClose in try AuthorityXPCChannel(serviceName: serviceName, peerPolicy: peerPolicy,
            timeoutMilliseconds: timeoutMilliseconds, onClose: onClose) }
    }
    init(macID: Data, accountID: Data, refreshMilliseconds: UInt64 = 60_000, maximumWaiting: Int = 8,
         factory: @escaping Factory) {
        self.macID = macID; self.accountID = accountID; self.refreshMilliseconds = refreshMilliseconds
        self.maximumWaiting = maximumWaiting; self.factory = factory
    }
    deinit {
        lease.invalidate(); timer?.cancel(); channel?.abort(); registrationLink?.channel.abort(); recoveryLink?.channel.abort(); auditLink?.channel.abort(); routingLink?.channel.abort(); updateSchedulingLink?.channel.abort()
        for value in pairingLookups.values { value.abort() }
        let host = host, lease = lease
        Task { await host?.authorityDisconnected(lease) }
    }

    public func start(host: DirectApprovalTransportHost) async throws {
        guard !started, !closed else { throw AuthorityXPCError.invalidState }
        inFlightOperations += 1; defer { finishOperation() }
        started = true; busy = true; self.host = host
        defer { release() }
        do {
            try await host.beginAuthority(lease)
            try requireActive()
            let value = try factory { [weak self, lease] in
                lease.invalidate()
                Task { await self?.close() }
            }
            channel = value
            try await value.start()
            try await update(value)
            try requireActive(); ready = true
            timer = Task { [weak self, refreshMilliseconds] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .milliseconds(Int64(refreshMilliseconds))) } catch { return }
                    guard let self else { return }
                    await self.scheduleRefresh()
                }
            }
        } catch { await close(after: error); throw error }
    }
    func scheduleRefresh() {
        guard ready, !closed, !scheduledRefresh else { return }
        refreshDue = true
        if !busy { busy = true; release() }
    }
    private func runScheduledRefresh() async {
        defer { scheduledRefresh = false; release() }
        do { try await update(try activeChannel()) }
        catch { await close(after: error) }
    }
    public func refresh() async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do { try await shared { try await self.update($0) } }
        catch { await close(after: error); throw error }
    }
    /// Every call reaches the authority. A previous allow result is never cached.
    public func validatePeer(_ peer: DirectApprovalPeer, revision: UUID) async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        let allowed: Bool
        do {
            allowed = try await shared { try await $0.validatePeer(AuthorityPeerBinding(peer: peer, revision: revision)) }
        } catch { await close(after: error); throw error }
        guard allowed else { throw DirectHostError.staleSession }
    }
    /// Fetch through the same ordered authority connection as trust refreshes and peer validation.
    /// The root rechecks the binding atomically with request access. Absence is not a terminal status.
    public func requestFrame(_ peer: DirectApprovalPeer, revision: UUID, requestID: Data) async throws -> Data? {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID, requestID.count == 16 else {
            throw AuthorityXPCError.invalidMessage
        }
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do {
            let frame = try await shared {
                try await $0.requestFrame(binding: AuthorityPeerBinding(peer: peer, revision: revision), requestID: requestID)
            }
            return frame
        } catch AuthorityXPCError.unsupportedRequestDelivery {
            try requireActive()
            throw AuthorityXPCError.unsupportedRequestDelivery
        } catch { await close(after: error); throw error }
    }
    /// Discover through the ordered authority connection. IDs are hints, never terminal request statuses.
    public func pendingRequestIDs(_ peer: DirectApprovalPeer, revision: UUID) async throws -> [Data] {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do {
            let ids = try await shared { try await $0.pendingRequestIDs(binding: AuthorityPeerBinding(peer: peer, revision: revision)) }
            return ids
        } catch AuthorityXPCError.unsupportedRequestDiscovery {
            try requireActive()
            throw AuthorityXPCError.unsupportedRequestDiscovery
        } catch { await close(after: error); throw error }
    }
    func supportsRequestExchange() async throws -> Bool {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do {
            let supported = try await shared { try await $0.supportsRequestExchange() }
            return supported
        } catch { await close(after: error); throw error }
    }
    /// Status and signed decisions share the ordered authority connection. No decision is retried after an uncertain reply.
    public func exchangeRequest(_ peer: DirectApprovalPeer, revision: UUID, requestID: Data, decisionFrame: Data? = nil,
                                refusalAttempt: DecisionRefusalFrame.Attempt? = nil) async throws -> Data? {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        _ = try AuthorityRequestExchange.encode(requestID: requestID, decisionFrame: decisionFrame, refusalAttempt: refusalAttempt)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do {
            let status = try await shared {
                try await $0.exchangeRequest(binding: AuthorityPeerBinding(peer: peer, revision: revision),
                    requestID: requestID, decisionFrame: decisionFrame, refusalAttempt: refusalAttempt)
            }
            return status
        } catch AuthorityXPCError.unsupportedRequestExchange {
            try requireActive()
            throw AuthorityXPCError.unsupportedRequestExchange
        } catch { await close(after: error); throw error }
    }
    func recordPhoneRepairNotice(_ peer: DirectApprovalPeer, revision: UUID, notice: PhoneRepairNoticeFrame) async throws -> Bool {
        guard peer.scope == notice.scope, peer.scope.macID == macID, peer.scope.accountID == accountID else {
            throw AuthorityXPCError.invalidMessage
        }
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        let accepted = try await shared { try await $0.recordPhoneRepairNotice(binding: AuthorityPeerBinding(peer: peer, revision: revision), notice: notice) }
        return accepted
    }

    /// Each network exchange owns a separate Root connection and one challenge.
    func withPairingLookup<Value: Sendable>(
        _ body: @Sendable (AuthorityXPCChannel) async throws -> Value
    ) async throws -> Value {
        try requirePairingLookupAuthority()
        let id = UUID()
        let link = try factory({})
        pairingLookups[id] = link
        inFlightOperations += 1
        defer { pairingLookups[id] = nil; finishOperation() }
        do {
            try await link.start()
            _ = try await link.requirePairingLookupSupport()
            try requirePairingLookupAuthority()
            let value = try await body(link)
            try requirePairingLookupAuthority()
            await link.close()
            return value
        } catch {
            await link.close()
            throw error
        }
    }

    func requirePairingLookupAuthority() throws {
        _ = try activeChannel()
    }

    /// Receipt recovery shares the same ordered authority connection and current trust revision.
    public func pairingReceipt(_ peer: DirectApprovalPeer, revision: UUID, setupID: Data) async throws -> Data? {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID, setupID.count == 16 else {
            throw AuthorityXPCError.invalidMessage
        }
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        do {
            let receipt = try await shared { try await $0.pairingReceipt(binding: AuthorityPeerBinding(peer: peer, revision: revision), setupID: setupID) }
            return receipt
        } catch AuthorityXPCError.unsupportedPairingReceipt {
            try requireActive()
            throw AuthorityXPCError.unsupportedPairingReceipt
        } catch { await close(after: error); throw error }
    }
    /// The transport performs this harmless preflight before accepting private recovery fields.
    public func requirePhonePushRecoverySupport() async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openRecoveryLink()
        do {
            try await link.channel.requirePhonePushRecoverySupport()
            try requireActive()
            guard recoveryLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
        } catch AuthorityXPCError.unsupportedPhonePushRecovery {
            try requireActive(); throw AuthorityXPCError.unsupportedPhonePushRecovery
        } catch { retireRecoveryLink(link.id); try requireActive(); throw error }
    }
    public func phonePushRecovery(_ peer: DirectApprovalPeer, revision: UUID,
                                  frame: PhonePushRecoveryFrame) async throws -> PhonePushRecoveryFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        let binding = AuthorityPeerBinding(peer: peer, revision: revision)
        try AuthorityPhonePushRecoveryExchange.request(frame, binding: binding)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openRecoveryLink()
        do {
            let response = try await link.channel.phonePushRecovery(binding: binding, frame: frame)
            try requireActive()
            guard recoveryLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhonePushRecovery {
            try requireActive(); throw AuthorityXPCError.unsupportedPhonePushRecovery
        } catch { retireRecoveryLink(link.id); try requireActive(); throw error }
    }
    private func openRecoveryLink() async throws -> (id: UUID, channel: AuthorityXPCChannel) {
        try requireActive()
        if let recoveryLink {
            if recoveryLink.channel.lifetimeActive { return recoveryLink }
            retireRecoveryLink(recoveryLink.id)
        }
        let id = UUID()
        let value = try factory { [weak self] in Task { await self?.retireRecoveryLink(id) } }
        recoveryLink = (id, value)
        do {
            try await value.start(); try requireActive()
            guard recoveryLink?.id == id, value.lifetimeActive else { throw AuthorityXPCError.closed }
            return (id, value)
        } catch { retireRecoveryLink(id); throw error }
    }
    private func retireRecoveryLink(_ id: UUID) {
        guard recoveryLink?.id == id else { return }
        let value = recoveryLink?.channel; recoveryLink = nil; value?.abort()
    }

    /// Serialize optional registration with this authority lease, using a separate RPC connection.
    /// An older Root can reject the optional selector without retiring ordinary approval delivery.
    public func phonePushRegistration(_ peer: DirectApprovalPeer, revision: UUID,
                                      frame: PhonePushRegistrationFrame) async throws -> PhonePushRegistrationFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        let binding = AuthorityPeerBinding(peer: peer, revision: revision)
        try AuthorityPhonePushExchange.request(frame, binding: binding)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire()
        defer { release() }
        let link = try await openRegistrationLink()
        do {
            let response = try await link.channel.phonePushRegistration(binding: binding, frame: frame)
            try requireActive()
            guard registrationLink?.id == link.id else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhonePushRegistration {
            try requireActive()
            throw AuthorityXPCError.unsupportedPhonePushRegistration
        } catch {
            retireRegistrationLink(link.id)
            try requireActive()
            throw error
        }
    }
    /// Uses the same separate Root connection as the token registration.
    func phoneRelay(_ peer: DirectApprovalPeer, revision: UUID, frame: PhoneRelayFrame) async throws -> PhoneRelayFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        try AuthorityPhoneRelayExchange.request(frame)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openRegistrationLink()
        do {
            let response = try await link.channel.phoneRelay(binding: AuthorityPeerBinding(peer: peer, revision: revision), frame: frame)
            try requireActive()
            guard registrationLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhoneRelay {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneRelay
        } catch { retireRegistrationLink(link.id); try requireActive(); throw error }
    }
    private func openRegistrationLink() async throws -> (id: UUID, channel: AuthorityXPCChannel) {
        try requireActive()
        if let registrationLink {
            if registrationLink.channel.lifetimeActive { return registrationLink }
            retireRegistrationLink(registrationLink.id)
        }
        let id = UUID()
        let value = try factory { [weak self] in Task { await self?.retireRegistrationLink(id) } }
        registrationLink = (id, value)
        do {
            try await value.start()
            try requireActive()
            guard registrationLink?.id == id else { throw AuthorityXPCError.closed }
            return (id, value)
        } catch { retireRegistrationLink(id); throw error }
    }
    private func retireRegistrationLink(_ id: UUID) {
        guard registrationLink?.id == id else { return }
        let value = registrationLink?.channel; registrationLink = nil
        value?.abort()
    }

    /// Empty trust requires an isolated Root probe before listener admission. Nonempty legacy trust skips that probe.
    public func requirePhoneAuditSupport() async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        guard auditAdvertised || emptyTrustSnapshot else { throw AuthorityXPCError.unsupportedPhoneAudit }
        let link = try await openAuditLink()
        do {
            try await link.channel.requirePhoneAuditSupport()
            try requireActive()
            guard auditLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
        } catch AuthorityXPCError.unsupportedPhoneAudit {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneAudit
        } catch { retireAuditLink(link.id); try requireActive(); throw error }
    }
    public func phoneAudit(_ peer: DirectApprovalPeer, revision: UUID, frame: PhoneAuditFrame) async throws -> PhoneAuditFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        guard peer.auditVersions.contains(1) else { throw AuthorityXPCError.unsupportedPhoneAudit }
        let binding = AuthorityPeerBinding(peer: peer, revision: revision)
        try AuthorityPhoneAuditExchange.request(frame)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        guard auditAdvertised else { throw AuthorityXPCError.unsupportedPhoneAudit }
        let link = try await openAuditLink()
        do {
            let response = try await link.channel.phoneAudit(binding: binding, frame: frame)
            try requireActive()
            guard auditLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhoneAudit {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneAudit
        } catch { retireAuditLink(link.id); try requireActive(); throw error }
    }
    private func openAuditLink() async throws -> (id: UUID, channel: AuthorityXPCChannel) {
        try requireActive()
        if let auditLink {
            if auditLink.channel.lifetimeActive { return auditLink }
            retireAuditLink(auditLink.id)
        }
        let id = UUID()
        let value = try factory { [weak self] in Task { await self?.retireAuditLink(id) } }
        auditLink = (id, value)
        do {
            try await value.start(); try requireActive()
            guard auditLink?.id == id, value.lifetimeActive else { throw AuthorityXPCError.closed }
            return (id, value)
        } catch { retireAuditLink(id); throw error }
    }
    private func retireAuditLink(_ id: UUID) {
        guard auditLink?.id == id else { return }
        let value = auditLink?.channel; auditLink = nil; value?.abort()
    }

    /// Probe on a separate RPC link. A missing optional selector cannot retire ordinary approval delivery.
    public func requirePhoneRoutingSupport() async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openRoutingLink()
        do {
            try await link.channel.requirePhoneRoutingSupport()
            try requireActive()
            guard routingLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
        } catch AuthorityXPCError.unsupportedPhoneRouting {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneRouting
        } catch { retireRoutingLink(link.id); try requireActive(); throw error }
    }
    /// A response can acknowledge an earlier commit. This owner never retries an application operation.
    public func phoneRouting(_ peer: DirectApprovalPeer, revision: UUID, frame: PhoneRoutingFrame) async throws -> PhoneRoutingFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        let binding = AuthorityPeerBinding(peer: peer, revision: revision)
        try AuthorityPhoneRoutingExchange.request(frame, binding: binding)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openRoutingLink()
        do {
            let response = try await link.channel.phoneRouting(binding: binding, frame: frame)
            try requireActive()
            guard routingLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhoneRouting {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneRouting
        } catch { retireRoutingLink(link.id); try requireActive(); throw error }
    }
    private func openRoutingLink() async throws -> (id: UUID, channel: AuthorityXPCChannel) {
        try requireActive()
        if let routingLink {
            if routingLink.channel.lifetimeActive { return routingLink }
            retireRoutingLink(routingLink.id)
        }
        let id = UUID()
        let value = try factory { [weak self] in Task { await self?.retireRoutingLink(id) } }
        routingLink = (id, value)
        do {
            try await value.start(); try requireActive()
            guard routingLink?.id == id, value.lifetimeActive else { throw AuthorityXPCError.closed }
            return (id, value)
        } catch { retireRoutingLink(id); throw error }
    }
    private func retireRoutingLink(_ id: UUID) {
        guard routingLink?.id == id else { return }
        let value = routingLink?.channel; routingLink = nil; value?.abort()
    }

    /// Probe on a separate RPC link. A missing optional selector cannot retire ordinary approval delivery.
    public func requirePhoneUpdateSchedulingSupport() async throws {
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openUpdateSchedulingLink()
        do {
            try await link.channel.requirePhoneUpdateSchedulingSupport()
            try requireActive()
            guard updateSchedulingLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
        } catch AuthorityXPCError.unsupportedPhoneUpdateScheduling {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneUpdateScheduling
        } catch { retireUpdateSchedulingLink(link.id); try requireActive(); throw error }
    }
    /// A response can acknowledge an earlier commit. This owner never retries an application operation.
    public func phoneUpdateScheduling(_ peer: DirectApprovalPeer, revision: UUID, frame: PhoneUpdateSchedulingFrame) async throws -> PhoneUpdateSchedulingFrame {
        guard peer.scope.macID == macID, peer.scope.accountID == accountID else { throw AuthorityXPCError.invalidMessage }
        let binding = AuthorityPeerBinding(peer: peer, revision: revision)
        try AuthorityPhoneUpdateSchedulingExchange.request(frame, binding: binding)
        inFlightOperations += 1; defer { finishOperation() }
        try await acquire(); defer { release() }
        let link = try await openUpdateSchedulingLink()
        do {
            let response = try await link.channel.phoneUpdateScheduling(binding: binding, frame: frame)
            try requireActive()
            guard updateSchedulingLink?.id == link.id, link.channel.lifetimeActive else { throw AuthorityXPCError.closed }
            return response
        } catch AuthorityXPCError.unsupportedPhoneUpdateScheduling {
            try requireActive(); throw AuthorityXPCError.unsupportedPhoneUpdateScheduling
        } catch { retireUpdateSchedulingLink(link.id); try requireActive(); throw error }
    }
    private func openUpdateSchedulingLink() async throws -> (id: UUID, channel: AuthorityXPCChannel) {
        try requireActive()
        if let updateSchedulingLink {
            if updateSchedulingLink.channel.lifetimeActive { return updateSchedulingLink }
            retireUpdateSchedulingLink(updateSchedulingLink.id)
        }
        let id = UUID()
        let value = try factory { [weak self] in Task { await self?.retireUpdateSchedulingLink(id) } }
        updateSchedulingLink = (id, value)
        do {
            try await value.start(); try requireActive()
            guard updateSchedulingLink?.id == id, value.lifetimeActive else { throw AuthorityXPCError.closed }
            return (id, value)
        } catch { retireUpdateSchedulingLink(id); throw error }
    }
    private func retireUpdateSchedulingLink(_ id: UUID) {
        guard updateSchedulingLink?.id == id else { return }
        let value = updateSchedulingLink?.channel; updateSchedulingLink = nil; value?.abort()
    }

    /// Keeps the first useful cause for the service log. A call that only found the connection closed says nothing new.
    private func close(after error: any Error) async {
        if failure == nil || failure == .closed, let cause = error as? AuthorityXPCError { failure = cause }
        await close()
    }
    public func close() async {
        if !closed {
            closed = true; ready = false; refreshDue = false; lease.invalidate()
            retiredTimer = timer; timer?.cancel(); timer = nil; refreshWork.cancelAll()
            channel?.abort(); channel = nil; lastSnapshot = nil; auditAdvertised = false; emptyTrustSnapshot = false
            if let id = registrationLink?.id { retireRegistrationLink(id) }
            if let id = recoveryLink?.id { retireRecoveryLink(id) }
            if let id = auditLink?.id { retireAuditLink(id) }
            if let id = routingLink?.id { retireRoutingLink(id) }
            if let id = updateSchedulingLink?.id { retireUpdateSchedulingLink(id) }
            for link in pairingLookups.values { link.abort() }
            let pending = waiters; waiters.removeAll()
            for (_, waiter) in pending { waiter.resume(throwing: AuthorityXPCError.closed) }
        }
        await host?.authorityDisconnected(lease)
    }
    /// External owners join admitted operations and refresh tasks after closing admission. Internal failures use close alone.
    public func closeAndWait() async {
        await close(); await retiredTimer?.value; await refreshWork.waitAll()
        await withCheckedContinuation { continuation in
            if inFlightOperations == 0 { continuation.resume() }
            else { operationDrainers.append(continuation) }
        }
        retiredTimer = nil
    }
    private func finishOperation() {
        precondition(inFlightOperations > 0)
        inFlightOperations -= 1
        if inFlightOperations == 0 {
            let pending = operationDrainers; operationDrainers.removeAll()
            for continuation in pending { continuation.resume() }
        }
    }
    private func update(_ channel: AuthorityXPCChannel) async throws {
        let trust = try await channel.fetchTrust(expectedMacID: macID, expectedAccountID: accountID)
        try requireActive()
        let bytes = try AuthorityTrustCodec.encodeSnapshot(trust)
        guard bytes != lastSnapshot else { return }
        guard let host else { throw AuthorityXPCError.closed }
        try await host.replaceTrust(trust, authority: lease)
        try requireActive(); lastSnapshot = bytes; auditAdvertised = trust.peers.contains { $0.auditVersions.contains(1) }
        emptyTrustSnapshot = trust.peers.isEmpty
    }
    /// Every phone session uses this one connection. A session that ends cancels its task, and a cancelled call retires
    /// its connection. So each call runs in a task of its own: only its time limit, a failure or `close` ends it.
    /// A cancelled caller keeps its place until the reply arrives. The service then discards the result.
    private func shared<Value: Sendable>(_ call: @escaping @Sendable (AuthorityXPCChannel) async throws -> Value) async throws -> Value {
        try requireOpen()
        guard let channel else { throw AuthorityXPCError.closed }
        let value = try await Task { try await call(channel) }.value
        try requireOpen()
        return value
    }
    private func requireActive() throws {
        try Task.checkCancellation()
        try requireOpen()
    }
    private func requireOpen() throws {
        guard !closed, lease.isActive, channel?.lifetimeActive != false else { throw AuthorityXPCError.closed }
    }
    private func activeChannel() throws -> AuthorityXPCChannel {
        try requireActive()
        guard let channel else { throw AuthorityXPCError.closed }; return channel
    }
    private func acquire() async throws {
        try requireActive()
        guard ready else { throw AuthorityXPCError.invalidState }
        if !busy { busy = true; return }
        guard waiters.count < maximumWaiting else { throw AuthorityXPCError.concurrentOperation }
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { waiters.append((id, $0)) }
        } onCancel: { Task { await self.cancel(id) } }
        do { try requireActive() } catch { release(); throw error }
    }
    private func cancel(_ id: UUID) {
        guard let index = waiters.firstIndex(where: { $0.0 == id }) else { return }
        waiters.remove(at: index).1.resume(throwing: CancellationError())
    }
    private func release() {
        if refreshDue, !closed {
            refreshDue = false; scheduledRefresh = true
            let work = refreshWork.reserve()
            work.install(Task { await self.runScheduledRefresh() })
        } else if waiters.isEmpty { busy = false }
        else { waiters.removeFirst().1.resume() }
    }
}
