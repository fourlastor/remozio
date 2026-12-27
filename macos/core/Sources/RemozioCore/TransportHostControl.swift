import Foundation

/// Transport's own control: setup's readiness listener and the push relay forwarder.
/// A forwarder whose handshake fails is closed, and a fresh one starts after the retry delay.
/// A started forwarder keeps its own retry and stop rules for the rest of the process.
actor TransportHostControl: OwnedTransportSettingsControl {
    private let listener: any OwnedGatewaySettingsConsumerListener
    private let activity: any OwnedReleaseActivity
    private let makeForwarder: @Sendable () throws -> TransportPushRelayRuntime
    private let retryDelay: Duration
    private var retryAt = ContinuousClock.now
    private var forwarder: TransportPushRelayRuntime?
    private var forwarderStarted = false
    private var started = false
    private var retiring = false
    private var settled = false
    private var closing: (id: UUID, task: Task<Void, Error>)?

    init(listener: any OwnedGatewaySettingsConsumerListener, activity: any OwnedReleaseActivity, retryMilliseconds: Int = 1000,
         makeForwarder: @escaping @Sendable () throws -> TransportPushRelayRuntime) throws {
        guard (100...60000).contains(retryMilliseconds) else { throw GatewayPreparationError.invalidRecord }
        self.listener = listener; self.activity = activity; self.makeForwarder = makeForwarder
        retryDelay = .milliseconds(retryMilliseconds)
    }
    func start() throws {
        guard !started, !retiring else { throw GatewayServiceError.unavailable }
        started = true
        do { try activity.validate(); try listener.start(); try activity.validate() }
        catch { retiring = true; listener.close(); throw error }
    }
    /// Forwarder failure keeps the listener and direct routes available. A changed release still stops this host.
    /// The host checks the release before each poll. This poll checks it again only before it makes a forwarder.
    func poll() async throws {
        guard started, !retiring else { throw GatewayServiceError.unavailable }
        guard !forwarderStarted, forwarder == nil, ContinuousClock.now >= retryAt else { return }
        try activity.validatePolling()
        let instance: TransportPushRelayRuntime
        do { instance = try makeForwarder() } catch { retryAt = ContinuousClock.now.advanced(by: retryDelay); return }
        forwarder = instance
        do {
            try await instance.start()
            guard !retiring else { throw GatewayServiceError.unavailable }
            forwarderStarted = true
        } catch {
            if retiring { throw error }
            do { try await instance.closeAndWait() } catch {}
            if forwarder === instance { forwarder = nil }
            retryAt = ContinuousClock.now.advanced(by: retryDelay)
        }
        try activity.validate()
    }
    func close() async throws {
        retiring = true; listener.close(); forwarder?.retire()
        if settled { return }
        let pending: (id: UUID, task: Task<Void, Error>)
        if let closing { pending = closing }
        else {
            let listener = listener, forwarder = forwarder, activity = activity
            pending = (UUID(), Task {
                try await forwarder?.closeAndWait()
                await listener.closeAndWait()
                activity.close()
            })
            closing = pending
        }
        do {
            try await pending.task.value
            if closing?.id == pending.id { closing = nil; settled = true }
        } catch {
            if closing?.id == pending.id { closing = nil }
            throw error
        }
    }
    deinit {
        if settled { return }
        let listener = listener, forwarder = forwarder, activity = activity, pending = closing?.task
        listener.close(); forwarder?.retire()
        Task {
            if let pending, (try? await pending.value) != nil { return }
            try? await forwarder?.closeAndWait()
            await listener.closeAndWait()
            activity.close()
        }
    }
}
