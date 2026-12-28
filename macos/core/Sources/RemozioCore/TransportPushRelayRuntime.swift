import Foundation
import Synchronization

/// Owns only push relay forwarding. Direct approval, pairing and relay services have separate owners.
actor TransportPushRelayRuntime {
    private final class State: Sendable {
        struct Value {
            var retired = false
            var attempt: PushRelayForwardingAttempt?
            var opening: Task<Void, Error>?
            var worker: Task<Void, Never>?
            var status = PushRelayForwardingStatus.idle
        }
        let value = Mutex(Value())
        let report: @Sendable (PushRelayForwardingStatus) -> Void
        init(report: @escaping @Sendable (PushRelayForwardingStatus) -> Void) { self.report = report }
        func requireLive() throws {
            try Task.checkCancellation()
            guard !value.withLock({ $0.retired }) else { throw PushRelayForwardingRuntimeError.closed }
        }
        func retain(_ attempt: PushRelayForwardingAttempt) throws {
            let live = try value.withLock { value in
                guard value.attempt == nil else { throw PushRelayForwardingRuntimeError.busy }
                value.attempt = attempt
                return !value.retired
            }
            guard live else { throw PushRelayForwardingRuntimeError.closed }
        }
        func retire() {
            let tasks = value.withLock { value in value.retired = true; return (value.opening, value.worker) }
            tasks.0?.cancel(); tasks.1?.cancel()
        }
        func opening(_ task: Task<Void, Error>?) {
            let retired = value.withLock { $0.opening = task; return $0.retired }
            if retired { task?.cancel() }
        }
        func worker(_ task: Task<Void, Never>?) {
            let retired = value.withLock { $0.worker = task; return $0.retired }
            if retired { task?.cancel() }
        }
        func update(_ status: PushRelayForwardingStatus) {
            let changed = value.withLock {
                guard (!$0.retired || status == .closed), $0.status != status else { return false }
                $0.status = status; return true
            }
            if changed { report(status) }
        }
        func closeCurrent() async {
            guard let attempt = value.withLock({ $0.attempt }) else { return }
            await attempt.close()
            value.withLock { if $0.attempt?.id == attempt.id { $0.attempt = nil } }
        }
    }
    private nonisolated let state: State
    private let verifyCurrent: @Sendable () throws -> Void
    private let verifyPolling: @Sendable () throws -> Void
    private let makeAttempt: @Sendable () async throws -> PushRelayForwardingAttempt
    private let interval: UInt64
    private let initialRetry: UInt64
    private let maximumRetry: UInt64
    private var opening: Task<Void, Error>?
    private var worker: Task<Void, Never>?
    private var closing: Task<Void, Never>?
    private var started = false
    private var settled = false

    /// How long the forwarder waits between Root work fetches while Root has nothing to send. While Root has work it
    /// fetches again after 50 ms. The value is fixed on purpose. Before the gateway was removed, it came from the gateway's
    /// Transport wake configuration, and every setup wrote 1000 ms there. Transport's own configuration has no poll field,
    /// and Transport cannot read Root's configuration, so adding one would need a new Transport configuration format
    /// for a value that no install changes.
    static let idlePollMilliseconds: UInt64 = 1000
    /// Opens a fresh Root connection with Transport's own identity for each attempt.
    static func native(transport: ApprovalTransportConfiguration, intervalMilliseconds: UInt64 = idlePollMilliseconds,
                       verifyCurrent: @escaping @Sendable () throws -> Void,
                       verifyPolling: (@Sendable () throws -> Void)? = nil, phoneRelayPort: PhoneRelayPort? = nil,
                       report: @escaping @Sendable (PushRelayForwardingStatus) -> Void = { _ in }) throws -> TransportPushRelayRuntime {
        try .init(intervalMilliseconds: intervalMilliseconds, verifyCurrent: verifyCurrent, verifyPolling: verifyPolling, makeAttempt: { verify in
            try transport.requireNativeProcess()
            try verify()
            return try .native(transport: transport, intervalMilliseconds: intervalMilliseconds, phoneRelayPort: phoneRelayPort)
        }, report: report)
    }
    /// Owned attempts exercise lifetime races. This constructor does not perform native admission.
    init(intervalMilliseconds: UInt64 = 1000, initialRetryMilliseconds: UInt64 = 1000,
         maximumRetryMilliseconds: UInt64 = 30000, verifyCurrent: @escaping @Sendable () throws -> Void,
         verifyPolling: (@Sendable () throws -> Void)? = nil,
         makeAttempt: @escaping @Sendable (@escaping @Sendable () throws -> Void) async throws -> PushRelayForwardingAttempt,
         report: @escaping @Sendable (PushRelayForwardingStatus) -> Void = { _ in }) throws {
        guard (10...60000).contains(intervalMilliseconds), (100...60000).contains(initialRetryMilliseconds),
              (initialRetryMilliseconds...300000).contains(maximumRetryMilliseconds) else { throw PushRelayForwardingRuntimeError.invalidConfiguration }
        let state = State(report: report)
        let verify: @Sendable () throws -> Void = { try state.requireLive(); try verifyCurrent(); try state.requireLive() }
        let verifyPolling = verifyPolling ?? verifyCurrent
        self.verifyPolling = { try state.requireLive(); try verifyPolling(); try state.requireLive() }
        self.state = state; self.verifyCurrent = verify; self.makeAttempt = { try await makeAttempt(verify) }
        interval = intervalMilliseconds; initialRetry = initialRetryMilliseconds; maximumRetry = maximumRetryMilliseconds
    }
    nonisolated var status: PushRelayForwardingStatus { state.value.withLock { $0.status } }
    nonisolated func retire() { state.retire() }
    /// A returned start has completed the actual channel handshake, rather than only queuing a retry worker.
    func start() async throws {
        guard !started else { throw PushRelayForwardingRuntimeError.closed }
        try state.requireLive(); started = true
        let state = state, verify = verifyCurrent, make = makeAttempt, interval = interval
        state.update(.starting)
        let attempt = Task {
            try verify()
            let backend = try await make()
            try state.retain(backend)
            try verify(); try Self.validateInterval(backend.intervalMilliseconds ?? interval)
            try await backend.start(); try verify()
        }
        opening = attempt; state.opening(attempt)
        do {
            try await attempt.value; try verify()
            state.update(.ready); opening = nil; state.opening(nil)
            let initialRetry = initialRetry, maximumRetry = maximumRetry, verifyPolling = verifyPolling
            let polling = Task {
                await Self.run(state: state, make: make, verify: verify, verifyPolling: verifyPolling, interval: interval,
                    initialRetry: initialRetry, maximumRetry: maximumRetry)
            }
            worker = polling; state.worker(polling)
        } catch { retire(); throw error }
    }
    private static func validateInterval(_ milliseconds: UInt64) throws {
        guard (10...60000).contains(milliseconds) else { throw PushRelayForwardingRuntimeError.invalidConfiguration }
    }
    private static func run(state: State, make: @escaping @Sendable () async throws -> PushRelayForwardingAttempt,
                            verify: @escaping @Sendable () throws -> Void,
                            verifyPolling: @escaping @Sendable () throws -> Void, interval: UInt64,
                            initialRetry: UInt64, maximumRetry: UInt64) async {
        var retry = initialRetry
        while true {
            do {
                if state.value.withLock({ $0.attempt == nil }) {
                    try verifyPolling()
                    state.update(.starting)
                    let backend = try await make()
                    try state.retain(backend)
                    try verify(); try validateInterval(backend.intervalMilliseconds ?? interval)
                    try await backend.start(); try verify(); state.update(.ready)
                }
                guard let backend = state.value.withLock({ $0.attempt }) else { throw PushRelayForwardingRuntimeError.closed }
                // Each round can send push requests, so it starts with a check.
                try verifyPolling(); try await backend.poll()
                retry = initialRetry
                try await Task.sleep(for: .milliseconds(backend.intervalMilliseconds ?? interval))
            } catch {
                await state.closeCurrent()
                do { try verifyPolling() } catch { state.update(.failed); return }
                guard PushRelayForwardingAttempt.isRetryable(error) else { state.update(.failed); return }
                state.update(.waiting(retryMilliseconds: retry))
                do { try await Task.sleep(for: .milliseconds(retry)) } catch { return }
                retry = min(retry * 2, maximumRetry)
            }
        }
    }
    /// Cancellation stops admission immediately. Every closer joins factory, handshake, polling and channel cleanup.
    func closeAndWait() async throws {
        retire()
        if settled { return }
        let cleanup: Task<Void, Never>
        if let closing { cleanup = closing }
        else {
            let opening = opening, worker = worker, state = state
            cleanup = Task {
                _ = await opening?.result; await worker?.value; await state.closeCurrent()
                state.opening(nil); state.worker(nil); state.update(.closed)
            }
            closing = cleanup
        }
        await cleanup.value
        settled = true; opening = nil; worker = nil; closing = nil
    }
    deinit {
        state.retire()
        if settled { return }
        let state = state, pending = closing, opening = opening, worker = worker
        Task {
            if let pending { await pending.value }
            else {
                _ = await opening?.result; await worker?.value; await state.closeCurrent()
                state.opening(nil); state.worker(nil); state.update(.closed)
            }
        }
    }
}
