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
        case admitted, revoked(Revocation)
    }

    private struct Run {
        let binding: Binding
        let deadline: ContinuousClock.Instant
        let release: @Sendable () -> Void
        let idleDeadline: ContinuousClock.Instant
        var observers = [Task<Void, Never>]()
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "setup-run")
    private static let lifetime: Duration = .seconds(35 * 60)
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
             case .admitted:
                 SetupRunAdmission.logger.notice("setup run admitted; deadline 2100 seconds")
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
            active = Run(binding: binding, deadline: started + Self.lifetime, release: release,
                idleDeadline: started + Self.idleWindow)
            report(.admitted)
        }
    }

    func addObserver(_ observer: Task<Void, Never>, incarnation: UUID) {
        guard getpid() == process else { observer.cancel(); return }
        let registered = lock.withLock {
            guard active?.binding.incarnation == incarnation else { return false }
            active?.observers.append(observer)
            return true
        }
        if !registered { observer.cancel() }
    }

    private func expiration(of run: Run) -> Revocation? {
        let current = now()
        if current >= run.deadline { return .expired }
        if current >= run.idleDeadline { return .inactive }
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
        let retired = lock.withLock { () -> Run? in
            guard let run = active, incarnation == nil || run.binding.incarnation == incarnation,
                  let cause = reason(run) else { return nil }
            active = nil
            report(.revoked(cause))
            return run
        }
        retired?.observers.forEach { $0.cancel() }
        retired?.release()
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
            guard !closed, active?.binding == binding else { throw AdministrativeSetupError.unavailable }
        }
    }
}
