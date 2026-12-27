import Synchronization

/// A process keeps its selected mode. This timer only requests retirement.
final class RetainedSetupHealthLifetime: Sendable {
    private struct State {
        var idleDeadline: ContinuousClock.Instant?
        var completedAndDrained = false
    }
    private let now: @Sendable () -> ContinuousClock.Instant
    private let earliestExit: ContinuousClock.Instant
    private let state = Mutex(State())

    init(processStarted: ContinuousClock.Instant, now: @escaping @Sendable () -> ContinuousClock.Instant = { .now }) {
        self.now = now
        earliestExit = processStarted.advanced(by: .seconds(15))
    }

    func listenerReady() {
        let deadline = now().advanced(by: .seconds(300))
        state.withLock { if $0.idleDeadline == nil { $0.idleDeadline = deadline } }
    }

    func retireAfterCompletedSession() {
        state.withLock { $0.completedAndDrained = true }
    }

    func shouldRetire() -> Bool {
        let instant = now()
        return state.withLock { state in
            guard let idleDeadline = state.idleDeadline else { return false }
            return instant >= idleDeadline || (instant >= earliestExit && state.completedAndDrained)
        }
    }
}
