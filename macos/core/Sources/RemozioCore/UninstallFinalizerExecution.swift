import Darwin
import Foundation

/// The driver authenticates the private handoff and holds the exclusive journal lease for this lifetime.
struct UninstallFinalizerExecution {
    enum Failure: Error, Equatable { case expired, wrongSession, wrongAttempt, registrationUnverified, retirementUnverified }
    enum Registration: Equatable { case notRegistered, unverified }
    enum Retirement: Equatable { case exact, retired }

    struct Session: Equatable {
        let pid: pid_t
        let processGroup: pid_t
        let session: pid_t

        func verify(daemon: pid_t) throws {
            guard pid > 1, pid != daemon, processGroup == pid, session == pid else { throw Failure.wrongSession }
        }
    }

    struct UnregisterResult: Equatable {
        let attempt: UUID
        let registration: Registration
    }

    static let maximumLifetime: Duration = .seconds(180)
    let journal: UninstallFinalizerJournal
    let plan: UninstallRemovalPlan
    let binding: UninstallFinalizerBinding
    let session: Session
    let started: ContinuousClock.Instant
    let now: () -> ContinuousClock.Instant
    let verifyOwnership: () throws -> Void
    let verifyJobsAbsent: () throws -> Void
    let inspectRetirement: () throws -> Retirement
    let retire: () throws -> Void
    var enter: (UninstallFinalizerEntry.Step) -> Void = { _ in }

    /// Only call with a new result received from this attempt's authenticated app channel.
    func complete(_ unregister: UnregisterResult) throws {
        try verifyLive()
        guard unregister.attempt == binding.attempt else { throw Failure.wrongAttempt }
        guard unregister.registration == .notRegistered else { throw Failure.registrationUnverified }
        guard try journal.phase(plan, binding: binding) == .mayHaveBeenDelivered else { throw Failure.wrongAttempt }
        try verifyQuiet()
        try journal.advance(to: .unregisterVerified, plan: plan, binding: binding, verify: verifyQuiet)
        try journal.advance(to: .retirementIntent, plan: plan, binding: binding, verify: verifyQuiet)
        if try inspectRetirement() == .exact {
            try verifyQuiet()
            enter(.moveFiles)
            try retire()
        }
        try verifyLive()
        guard try inspectRetirement() == .retired else { throw Failure.retirementUnverified }
        try journal.advance(to: .complete, plan: plan, binding: binding, verify: verifyQuiet)
    }

    func verifyLive() throws {
        guard now() < started + Self.maximumLifetime else { throw Failure.expired }
        try session.verify(daemon: binding.daemonPID)
        try verifyOwnership()
        guard now() < started + Self.maximumLifetime else { throw Failure.expired }
    }

    private func verifyQuiet() throws {
        try verifyLive()
        try verifyJobsAbsent()
        try verifyLive()
        enter(.recordProgress)
    }
}
