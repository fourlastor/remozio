import Darwin
import Foundation
import OSLog

/// The Root owner's single in-memory reservation for compound Setup.
final class SetupRunAdmission: @unchecked Sendable {
    struct Binding: Equatable, Sendable {
        let peer: XPCPeerCredentials
        let incarnation: UUID
        let installationID: Data
        let releaseDigest: Data
        let inventoryRevision: Data
        let enrollmentRevision: Data?
        let owner: LocalAccountIdentity
        let target: LocalAccountIdentity
        let commandTargets: [LocalAccountIdentity]
        let request: AccountEnrollmentRequest
        let fileCustodyAccepted: Bool
    }

    enum Revocation: String, Equatable, Sendable {
        case cancelled, disconnected, expired, inactive, retired
        case consoleChanged, auditSessionChanged, callerChanged
        case policyChanged, installationChanged
    }

    enum Event: Equatable, Sendable {
        case admitted(deadlineSeconds: Int)
        case revoked(Revocation)
    }

    private struct Run {
        let binding: Binding
        let deadline: ContinuousClock.Instant
        let release: @Sendable () -> Void
        var idleDeadline: ContinuousClock.Instant?
        var workerAttached = false
        var revoked = false
        var retainedLoanUsed = false
        var retainedLoanID: UUID?
        var observers = [Task<Void, Never>]()
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "setup-run")
    static func logPhase(_ phase: SetupPhaseStatus.Phase, state: SetupPhaseStatus.State) {
        logger.notice("setup phase \(phase.rawValue, privacy: .public) state \(state.rawValue, privacy: .public)")
    }
    static func logOutcome(_ outcome: SetupRunWire.Outcome) {
        logger.notice("setup run finished; outcome \(outcome.rawValue, privacy: .public)")
    }

    private static let ordinaryDeadlineSeconds = 600
    private static let retainedDeadlineSeconds = 35 * 60
    private static let idleWindow: Duration = .seconds(60)
    private let process = getpid()
    private let lock = NSLock()
    private let now: @Sendable () -> ContinuousClock.Instant
    private let report: @Sendable (Event) -> Void
    private var active: Run?
    private var closed = false

    init(now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
         report: @escaping @Sendable (Event) -> Void = { event in
             switch event {
             case .admitted(let deadlineSeconds):
                 SetupRunAdmission.logger.notice("setup run admitted; deadline \(deadlineSeconds, privacy: .public) seconds")
             case .revoked(let reason):
                 SetupRunAdmission.logger.notice("setup run revoked; cause \(reason.rawValue, privacy: .public)")
             }
         }) {
        self.now = now
        self.report = report
    }

    func admit(_ binding: Binding, release: @escaping @Sendable () -> Void) throws {
        guard getpid() == process, binding.peer.userID == binding.owner.uid,
              binding.installationID.count == 16, binding.releaseDigest.count == 32,
              binding.inventoryRevision.count == 16, binding.fileCustodyAccepted else {
            throw AdministrativeSetupError.invalidConfiguration
        }
        try lock.withLock {
            guard !closed, active == nil else { throw AdministrativeSetupError.unavailable }
            let started = now()
            let deadlineSeconds = binding.target == binding.owner ? Self.ordinaryDeadlineSeconds : Self.retainedDeadlineSeconds
            active = Run(binding: binding, deadline: started + .seconds(deadlineSeconds), release: release,
                idleDeadline: started + Self.idleWindow)
            report(.admitted(deadlineSeconds: deadlineSeconds))
        }
    }

    func addObserver(_ observer: Task<Void, Never>, incarnation: UUID) {
        guard getpid() == process else { observer.cancel(); return }
        let registered = lock.withLock {
            guard active?.binding.incarnation == incarnation, active?.revoked == false else { return false }
            active?.observers.append(observer)
            return true
        }
        if !registered { observer.cancel() }
    }

    private func expiration(of run: Run) -> Revocation? {
        let current = now()
        if current >= run.deadline { return .expired }
        if let idle = run.idleDeadline, current >= idle { return .inactive }
        return nil
    }

    /// Observation and revocation use a single locked snapshot of the active reservation.
    func checkExpiry(incarnation: UUID) {
        revoke(incarnation: incarnation, when: expiration(of:))
    }

    func revoke(incarnation: UUID, reason: Revocation) {
        revoke(incarnation: incarnation, when: { _ in reason })
    }

    private func revoke(incarnation: UUID?, when reason: (Run) -> Revocation?) {
        guard getpid() == process else { return }
        let retired = lock.withLock { () -> (Run, Bool)? in
            guard let run = active, !run.revoked, incarnation == nil || run.binding.incarnation == incarnation,
                  let cause = reason(run) else { return nil }
            if run.workerAttached {
                active?.revoked = true
                active?.observers.removeAll()
            } else {
                active = nil
            }
            report(.revoked(cause))
            return (run, !run.workerAttached)
        }
        if let (run, settled) = retired {
            run.observers.forEach { $0.cancel() }
            if settled { run.release() }
        }
    }

    func attachWorker(_ binding: Binding) throws {
        try requireCurrent(binding, peer: binding.peer)
        try lock.withLock {
            guard !closed, active?.binding == binding, active?.revoked == false,
                  active?.workerAttached == false else { throw AdministrativeSetupError.unavailable }
            active?.workerAttached = true
        }
    }

    func beginStep(_ binding: Binding, peer: XPCPeerCredentials) throws {
        try requireCurrent(binding, peer: peer)
        try lock.withLock {
            guard !closed, let run = active, run.binding == binding, !run.revoked, run.workerAttached,
                  run.idleDeadline != nil, expiration(of: run) == nil else { throw AdministrativeSetupError.unavailable }
            active?.idleDeadline = nil
        }
    }

    func endStep(_ binding: Binding, peer: XPCPeerCredentials) throws {
        try requireCurrent(binding, peer: peer)
        try lock.withLock {
            guard !closed, let run = active, run.binding == binding, !run.revoked, run.workerAttached,
                  run.idleDeadline == nil, run.retainedLoanID == nil, expiration(of: run) == nil else { throw AdministrativeSetupError.unavailable }
            active?.idleDeadline = now() + Self.idleWindow
        }
    }

    /// One retained worker borrows the run without taking ownership of its release callback.
    struct RetainedLoan {
        let binding: Binding
        fileprivate let id: UUID
        fileprivate let admission: SetupRunAdmission

        func verify(peer: XPCPeerCredentials, incarnation: UUID) throws {
            guard binding.incarnation == incarnation else { throw XPCPeerPolicyError.wrongConnection }
            try admission.requireCurrent(binding, peer: peer)
            try admission.lock.withLock {
                guard !admission.closed, let run = admission.active, run.retainedLoanID == id,
                      !run.revoked, admission.expiration(of: run) == nil else { throw JournalLeaseError.invalidated }
            }
        }
    }

    func withRetainedLoan<Value>(_ binding: Binding, peer: XPCPeerCredentials,
        _ body: (RetainedLoan) throws -> Value) throws -> Value {
        try requireCurrent(binding, peer: peer)
        let loan = try lock.withLock {
            guard !closed, let run = active, run.binding == binding, !run.revoked, run.workerAttached,
                  run.idleDeadline == nil, !run.retainedLoanUsed, binding.target != binding.owner,
                  expiration(of: run) == nil else { throw AdministrativeSetupError.unavailable }
            let id = UUID()
            active?.retainedLoanUsed = true
            active?.retainedLoanID = id
            return RetainedLoan(binding: binding, id: id, admission: self)
        }
        defer {
            lock.withLock { if active?.retainedLoanID == loan.id { active?.retainedLoanID = nil } }
        }
        try loan.verify(peer: peer, incarnation: binding.incarnation)
        let value = try body(loan)
        try loan.verify(peer: peer, incarnation: binding.incarnation)
        return value
    }

    /// A revoked worker keeps the reservation until its final boundary returns.
    func finishWorker(_ binding: Binding) -> Bool {
        checkExpiry(incarnation: binding.incarnation)
        let settled = lock.withLock { () -> (run: Run, accepted: Bool)? in
            guard let run = active, run.binding == binding, run.workerAttached, run.retainedLoanID == nil else { return nil }
            active = nil
            return (run, !closed && !run.revoked && expiration(of: run) == nil)
        }
        settled?.run.observers.forEach { $0.cancel() }
        settled?.run.release()
        return settled?.accepted == true
    }

    func checkEnvironment(_ binding: Binding, consoleUID: uid_t?, verifyPolicy: () throws -> Void,
                          verifyInstallation: () throws -> Void) {
        guard (try? requireCurrent(binding, peer: binding.peer)) != nil else { return }
        guard consoleUID == binding.owner.uid else {
            revoke(incarnation: binding.incarnation, reason: .consoleChanged)
            return
        }
        do { try verifyPolicy() } catch {
            revoke(incarnation: binding.incarnation, reason: .policyChanged)
            return
        }
        do { try verifyInstallation() } catch {
            revoke(incarnation: binding.incarnation, reason: .installationChanged)
        }
    }

    func close() {
        guard getpid() == process else { return }
        lock.withLock { closed = true }
        revoke(incarnation: nil, when: { _ in .retired })
    }

    /// A worker may use the admitted scope only at a validated operation boundary.
    /// This checks the identity and time without exposing a transferable grant.
    func requireCurrent(_ binding: Binding, peer: XPCPeerCredentials) throws {
        guard getpid() == process else { throw AdministrativeSetupError.unavailable }
        checkExpiry(incarnation: binding.incarnation)
        if peer != binding.peer {
            let cause: Revocation = peer.auditSessionID != binding.peer.auditSessionID ? .auditSessionChanged : .callerChanged
            revoke(incarnation: binding.incarnation, reason: cause)
            throw AdministrativeSetupError.wrongAccount
        }
        try lock.withLock {
            guard !closed, let run = active, run.binding == binding, !run.revoked, expiration(of: run) == nil else {
                throw AdministrativeSetupError.unavailable
            }
        }
    }
}
