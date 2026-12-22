import Dispatch
import Foundation

/// Bounds how long a service relies on its last successful account check, so frequent polls need not repeat it.
/// Trust is counted from the moment a check started, on the clock that stops while the Mac sleeps.
/// A check that fails, hangs or finishes late never extends it, and lost trust never returns in this process.
final class ServiceAccountTrust: @unchecked Sendable {
    enum Failure: Error { case lost }
    /// The longest time from an account change to the moment the service stops trusting the account.
    static let maximumNanoseconds: UInt64 = 5_000_000_000
    /// Trust ends before the maximum. The rest is for macOS to show a group change, which took up to 0.73 s in a VM,
    /// for the expiry timer to run, and for the host to begin closing.
    static let lifetimeNanoseconds: UInt64 = 4_000_000_000
    static let intervalNanoseconds: UInt64 = 2_000_000_000

    private let lock = NSLock()
    private let interval: UInt64
    private let lifetime: UInt64
    private let now: @Sendable () -> UInt64
    private let check: @Sendable () throws -> Void
    private let lost: @Sendable () -> Void
    private var confirmed: UInt64
    private var revoked = false
    private var stopped = false
    private var checkTimer: (any DispatchSourceTimer)?
    private var expiryTimer: (any DispatchSourceTimer)?

    /// Runs the first check before it returns. `lost` runs at most once, and never for a failed first check.
    init(intervalNanoseconds: UInt64 = ServiceAccountTrust.intervalNanoseconds,
         lifetimeNanoseconds: UInt64 = ServiceAccountTrust.lifetimeNanoseconds,
         now: @escaping @Sendable () -> UInt64 = { DispatchTime.now().uptimeNanoseconds },
         check: @escaping @Sendable () throws -> Void, lost: @escaping @Sendable () -> Void) throws {
        guard intervalNanoseconds > 0, intervalNanoseconds < lifetimeNanoseconds,
              lifetimeNanoseconds < Self.maximumNanoseconds else { throw GatewayPreparationError.invalidRecord }
        interval = intervalNanoseconds; lifetime = lifetimeNanoseconds
        self.now = now; self.check = check; self.lost = lost
        let began = now()
        confirmed = began
        try check()
        guard now() - began < lifetimeNanoseconds else { throw Failure.lost }
    }
    deinit { checkTimer?.cancel(); expiryTimer?.cancel() }

    /// The two timers use separate queues, so a check that hangs cannot delay the expiry.
    func start() {
        lock.withLock {
            guard !stopped, !revoked, checkTimer == nil else { return }
            let checks = DispatchSource.makeTimerSource(flags: .strict, queue: DispatchQueue(label: "dev.remozio.service-account.check"))
            checks.schedule(deadline: .now() + .nanoseconds(Int(interval)), repeating: .nanoseconds(Int(interval)), leeway: .milliseconds(50))
            checks.setEventHandler { [weak self] in self?.refresh() }
            let expiry = DispatchSource.makeTimerSource(flags: .strict, queue: DispatchQueue(label: "dev.remozio.service-account.expiry"))
            expiry.schedule(deadline: .now() + .nanoseconds(Int(lifetime)), leeway: .milliseconds(10))
            expiry.setEventHandler { [weak self] in self?.expireOrWait() }
            checkTimer = checks; expiryTimer = expiry
            checks.activate(); expiry.activate()
        }
    }
    /// Ends the checks without reporting a loss. The owner is already closing.
    func stop() {
        lock.withLock {
            stopped = true
            checkTimer?.cancel(); expiryTimer?.cancel(); checkTimer = nil; expiryTimer = nil
        }
    }
    func require() throws {
        guard remaining() != nil else { revoke(); throw Failure.lost }
    }
    /// Does not hold the lock while it checks, so callers of `require` keep the deadline during a slow check.
    func refresh() {
        let began = now()
        do { try check() } catch { revoke(); return }
        let current = lock.withLock { () -> Bool in
            guard !revoked, !stopped, now() - confirmed < lifetime else { return false }
            confirmed = began; return true
        }
        if !current { revoke() }
    }
    private func expireOrWait() {
        guard let wait = remaining() else { revoke(); return }
        lock.withLock { expiryTimer?.schedule(deadline: .now() + .nanoseconds(Int(wait)), leeway: .milliseconds(10)) }
    }
    private func remaining() -> UInt64? {
        lock.withLock {
            guard !revoked, !stopped else { return nil }
            let elapsed = now() - confirmed
            return elapsed < lifetime ? lifetime - elapsed : nil
        }
    }
    private func revoke() {
        let first = lock.withLock { () -> Bool in
            guard !revoked, !stopped else { return false }
            revoked = true; checkTimer?.cancel(); expiryTimer?.cancel(); checkTimer = nil; expiryTimer = nil
            return true
        }
        if first { lost() }
    }
}
