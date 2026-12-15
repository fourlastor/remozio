import Darwin
import Foundation
import Security

/// The installed service owns the drain independent of the XPC connection that started it.
/// The lock serializes the uninstall selectors with the background drain.
final class SetupUninstallServiceOwner: @unchecked Sendable {
    private let lock = NSLock()
    private let openCoordinator: () throws -> UninstallDrainCoordinator
    private let requireFenceAbsent: () throws -> Void
    typealias VerifyHost = @Sendable (SetupUninstallDiagnostics.Operation?) throws -> Void
    typealias ProveHost = @Sendable (SetupUninstallDiagnostics.Operation, SetupUninstallHostProof,
                                     SetupUninstallHostProof.Scope?) throws -> SetupUninstallHostProof.Snapshot?
    private let verifyHost: VerifyHost
    private let proveHost: ProveHost?
    private let admissionReopened: @Sendable () -> Void
    private let removalPolicy: AuthorityCodePolicy?
    private var coordinator: UninstallDrainCoordinator?
    private var session: UninstallDrainCoordinator.Session?
    private var worker: Task<Void, Never>?
    private var retriedIO = false
    private var quiescenceHeld = false
    private var drainDeadline: ContinuousClock.Instant?
    private var timedOut = false
    private var needsRecovery = false
    private let maximumWait: Duration = .seconds(60)
    private var closed = false

    convenience init(configuration: AdministrativeSetupConfiguration, verifyHost: @escaping VerifyHost,
                     proveHost: @escaping ProveHost,
                     admissionReopened: @escaping @Sendable () -> Void) {
        self.init(openCoordinator: { try UninstallDrainCoordinator.open(configuration: configuration) },
            requireFenceAbsent: {
                let placement = try ReleaseDestinationLease.acquire(path: configuration.machineDirectory)
                try placement.withDirectory { try UninstallDrainJournal.requireAbsent(parent: $0) }
            }, verifyHost: verifyHost, proveHost: proveHost, admissionReopened: admissionReopened,
            removalPolicy: configuration.codePolicy)
    }

    private init(openCoordinator: @escaping () throws -> UninstallDrainCoordinator,
                 requireFenceAbsent: @escaping () throws -> Void,
                 verifyHost: @escaping VerifyHost, proveHost: ProveHost? = nil,
                 admissionReopened: @escaping @Sendable () -> Void, removalPolicy: AuthorityCodePolicy? = nil) {
        self.openCoordinator = openCoordinator; self.requireFenceAbsent = requireFenceAbsent
        self.verifyHost = verifyHost; self.proveHost = proveHost
        self.admissionReopened = admissionReopened; self.removalPolicy = removalPolicy
    }

    // Ordinary-owner fixtures drive the same service critical section and worker tick.
    static func openOwned(coordinator: UninstallDrainCoordinator) throws -> SetupUninstallServiceOwner {
        try RuntimeMaintenanceOwnedControl.require()
        return .init(openCoordinator: { coordinator }, requireFenceAbsent: { throw UpdateAdmissionBarrierError.busy },
            verifyHost: { _ in }, admissionReopened: {})
    }

    private func checkedCoordinator(uninstallOperation: SetupUninstallDiagnostics.Operation? = nil,
                                    willOpen: () -> Void = {}) throws -> UninstallDrainCoordinator {
        try checkedCoordinator(verifying: { try verifyHost(uninstallOperation) }, willOpen: willOpen)
    }

    private func checkedCoordinator(verifying check: () throws -> Void,
                                    willOpen: () -> Void) throws -> UninstallDrainCoordinator {
        guard !closed else { throw JournalLeaseError.closed }
        try check()
        if let coordinator { return coordinator }
        willOpen()
        let opened = try openCoordinator()
        coordinator = opened
        return opened
    }

    func start() {
        lock.withLock {
            guard !closed, session == nil, worker == nil else { return }
            // Normal startup performs no open or lock for uninstall. Recover only a retained fence.
            do {
                try requireFenceAbsent()
            } catch UpdateAdmissionBarrierError.busy {
                scheduleDrainLocked()
            } catch {
                // Normal admission checks the same path and fails closed. Status reports the checked read failure.
            }
        }
    }

    func begin(authorization: Data, invocation: XPCInvocationGuard,
               willStage: (SetupUninstallDiagnostics.Stage) -> Void) throws -> UninstallDrainStatus {
        try lock.withLock {
            guard session == nil else { throw UninstallDrainError.alreadyStarted }
            willStage(.verifyHost)
            let coordinator = try checkedCoordinator(uninstallOperation: .begin) { willStage(.openCoordinator) }
            session = try coordinator.begin(authorization: authorization, invocation: invocation, willStage: willStage)
            timedOut = false
            needsRecovery = false
            drainDeadline = nil
            scheduleDrainLocked()
            return .admissionClosed
        }
    }

    func advance(invocation: XPCInvocationGuard, proof: SetupUninstallHostProof,
                 willStage: (SetupUninstallDiagnostics.Stage) -> Void)
        throws -> UninstallFinalizerHandoff.Armed? {
        try lock.withLock {
            willStage(.verifyHost)
            guard let removalPolicy else { throw AdministrativeSetupError.unavailable }
            var snapshot: SetupUninstallHostProof.Snapshot?
            _ = try checkedCoordinator(verifying: {
                if quiescenceHeld, let session, let proveHost {
                    let scope = try proof.hasEvidence ? session.hostProofScope(invocation: invocation) : nil
                    snapshot = try proveHost(.prepareFinalizer, proof, scope)
                } else {
                    proof.clear()
                    try verifyHost(.prepareFinalizer)
                }
            }) { willStage(.openCoordinator) }
            willStage(.finalizerQuiescence)
            if timedOut { throw UninstallDrainError.activityTimedOut }
            guard !needsRecovery else { throw PackageBootstrapError.uninstallRecoveryRequired }
            guard let session else { throw AdministrativeSetupError.unavailable }
            guard quiescenceHeld else { return nil }
            let armed = try session.prepareFinalizer(invocation: invocation, policy: removalPolicy, beforeArm: {
                proof.clear()
                willStage(.verifyHost)
                try verifyHost(.prepareFinalizer)
            }, willStage: willStage)
            if armed == nil, let snapshot, let scope = try session.hostProofScope(invocation: invocation) {
                proof.retain(snapshot, scope: scope)
            }
            return armed
        }
    }

    func status(invocation: XPCInvocationGuard, proof: SetupUninstallHostProof,
                diagnostic: inout SetupUninstallDiagnostics) throws -> UninstallDrainStatus {
        try withStatusLock {
            let provenCoordinator: UninstallDrainCoordinator?
            if !closed, proof.hasEvidence, let proveHost, let session, let coordinator, quiescenceHeld {
                diagnostic.begin(.verifyHost)
                let scope = try session.hostProofScope(invocation: invocation)
                _ = try proveHost(.status, proof, scope)
                provenCoordinator = coordinator
            } else {
                proof.clear()
                provenCoordinator = nil
            }
            do {
                if provenCoordinator == nil { diagnostic.begin(.verifyHost) }
                let coordinator = try provenCoordinator ?? checkedCoordinator(uninstallOperation: .status) {
                    diagnostic.begin(.openCoordinator)
                }
                let status = statusLocked(try coordinator.status(invocation: invocation) { diagnostic.begin($0) })
                if status != .removalCommitted { proof.clear() }
                return status
            } catch let error where error is XPCPeerPolicyError || error is UninstallRemovalPermission ||
                (error as? UninstallDrainError) == .wrongPeer {
                throw error
            } catch {
                proof.clear()
                diagnostic.failed(error, reply: nil, fallback: true)
                let readFailure = UninstallDrainStatus.readFailure(error)
                // Refuse an unreadable scope even when registration cannot be reconstructed at startup.
                guard !closed else { throw JournalLeaseError.closed }
                diagnostic.begin(.fallbackHost)
                try verifyHost(.status)
                diagnostic.begin(.fallbackOperator)
                try UninstallDrainCoordinator.requireOperator(invocation)
                do {
                    diagnostic.begin(.fallbackFence)
                    try requireFenceAbsent()
                    return readFailure
                } catch UpdateAdmissionBarrierError.busy { return readFailure }
                catch { return .readFailure(error) }
            }
        } busy: {
            diagnostic.begin(.operatorIdentity)
            try UninstallDrainCoordinator.requireOperator(invocation)
            return .retry
        }
    }

    private func statusLocked(_ status: UninstallDrainStatus) -> UninstallDrainStatus {
        guard !needsRecovery else { return .recoveryRequired }
        guard !quiescenceHeld else { return status }
        switch status {
        case .inactive where timedOut: return .activityTimedOut
        case .admissionClosed, .activityQuiesced, .removalCommitted:
            // A verified read can resume a parked worker. The durable fence remains closed.
            scheduleDrainLocked()
            return .admissionClosed
        case .inactive, .retry, .recoveryRequired, .cancelOnly, .activityTimedOut:
            return status
        }
    }

    func statusOwned() throws -> UninstallDrainStatus {
        try RuntimeMaintenanceOwnedControl.require()
        return try withStatusLock {
            statusLocked(try checkedCoordinator().statusOwned())
        } busy: {
            .retry
        }
    }

    private func withStatusLock(_ read: () throws -> UninstallDrainStatus,
                                busy: () throws -> UninstallDrainStatus) rethrows -> UninstallDrainStatus {
        guard lock.try() else { return try busy() }
        defer { lock.unlock() }
        return try read()
    }

    func cancelOwned(observe: () throws -> UninstallDrainCoordinator.Caller, authorizeRecovery: () throws -> Void) throws {
        try RuntimeMaintenanceOwnedControl.require()
        _ = try lock.withLock {
            try cancelLocked { try $0.cancelOwned(observe: observe, authorizeRecovery: authorizeRecovery) }
        }
    }

    func drainOnceOwned() throws -> Bool {
        try RuntimeMaintenanceOwnedControl.require()
        return drainOnce()
    }

    private func cancelLocked(_ perform: (UninstallDrainCoordinator.Session) throws -> Void) throws -> UninstallDrainStatus {
        let coordinator = try checkedCoordinator()
        if let session {
            try perform(session)
        } else if let temporary = try coordinator.resumeForCancellation() {
            // A cancellation-only session must never become the worker's service-owned drain.
            defer { temporary.close() }
            try perform(temporary)
        } else {
            return .inactive
        }
        session = nil
        quiescenceHeld = false
        worker?.cancel(); worker = nil
        admissionReopened()
        return .inactive
    }

    func disconnected(_ incarnation: UUID) {
        lock.withLock { session?.detachCaller(incarnation) }
    }

    func close() {
        lock.withLock {
            closed = true
            worker?.cancel(); worker = nil
            session?.close(); session = nil
        }
    }

    private func scheduleDrainLocked() {
        guard worker == nil else { return }
        retriedIO = false
        worker = Task { [weak self] in
            while !Task.isCancelled {
                guard self?.drainOnce() == true else { return }
                do { try await Task.sleep(for: .seconds(1)) }
                catch { return }
            }
        }
    }

    private func drainOnce() -> Bool {
        lock.withLock {
            // A cancelled tick may have already been waiting for this lock when Cancel finished.
            guard !closed, !Task.isCancelled else { return false }
            let deadline = drainDeadline ?? ContinuousClock.now + maximumWait
            drainDeadline = deadline
            do {
                if session == nil { session = try checkedCoordinator(uninstallOperation: .drain).resume() }
                guard let session else { worker = nil; return false }
                try verifyHost(.drain)
                let progress: UninstallDrainCoordinator.Session.Progress
                do {
                    let diagnostic = SetupUninstallDiagnostics(.drain, stage: .sessionPoll)
                    defer { diagnostic.finishedStage() }
                    progress = try session.poll()
                }
                retriedIO = false
                if progress == .waitingForActivity {
                    if .now >= deadline {
                        try session.abortBeforeRemoval()
                        self.session = nil
                        timedOut = true
                        admissionReopened()
                    } else { return true }
                } else {
                    quiescenceHeld = true
                }
            } catch {
                let deadlineReached = ContinuousClock.now >= deadline
                if UninstallDrainStatus.readFailure(error) == .retry || (error as? UpdateAdmissionBarrierError) == .busy {
                    if !deadlineReached { return true }
                }
                quiescenceHeld = false
                // Give an isolated I/O failure one more tick. Status reads the record independently.
                if !deadlineReached, UninstallDrainStatus.isIOFailure(error), !retriedIO {
                    retriedIO = true
                    return true
                }
                // The fence remains authoritative. The installed recovery path can still inspect the retained operation.
                if deadlineReached { needsRecovery = true }
            }
            worker = nil
            return false
        }
    }
}

protocol SetupUninstallLane: AnyObject {
    func begin(authorization: Data) throws -> Data
    func status() throws -> Data
    func advance() throws -> UninstallFinalizerHandoff.Armed?
    func close()
}

/// The verified connection can drive an operation owned by Setup.
final class SetupUninstallConnection: SetupUninstallLane {
    private let lock = NSLock()
    private let owner: SetupUninstallServiceOwner
    private let invocation: XPCInvocationGuard
    private let hostProof = SetupUninstallHostProof()
    private var closed = false

    init(owner: SetupUninstallServiceOwner, invocation: XPCInvocationGuard) {
        self.owner = owner; self.invocation = invocation
    }

    func begin(authorization: Data) throws -> Data {
        var diagnostic = SetupUninstallDiagnostics(.begin, stage: .connectionLock)
        do {
            return try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                hostProof.clear()
                guard authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw SetupAdministratorAuthorizationError.invalidExternalForm
                }
                diagnostic.begin(.ownerLock)
                let status = try owner.begin(authorization: authorization, invocation: invocation) { diagnostic.begin($0) }
                diagnostic.begin(.response)
                let reply = try SetupUninstallWire.status(status)
                SetupUninstallDiagnostics.recordStatus(status, operation: .begin)
                diagnostic.finishedStage()
                return reply
            }
        } catch {
            diagnostic.failed(error, reply: SetupUninstallReplyError(error))
            throw error
        }
    }

    func advance() throws -> UninstallFinalizerHandoff.Armed? {
        var diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .connection)
        do {
            let result = try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                return try hostProof.clearingOnFailure {
                    try owner.advance(invocation: invocation, proof: hostProof) { diagnostic.begin($0) }
                }
            }
            diagnostic.finishedStage()
            return result
        } catch {
            diagnostic.failed(error, reply: SetupUninstallReplyError(error))
            throw error
        }
    }

    func status() throws -> Data {
        var diagnostic = SetupUninstallDiagnostics(.status, stage: .connectionLock)
        do {
            return try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                diagnostic.begin(.ownerLock)
                let status = try hostProof.clearingOnFailure {
                    try owner.status(invocation: invocation, proof: hostProof, diagnostic: &diagnostic)
                }
                diagnostic.begin(.response)
                let reply = try SetupUninstallWire.status(status)
                SetupUninstallDiagnostics.recordStatus(status, operation: .status)
                diagnostic.finishedStage()
                return reply
            }
        } catch {
            diagnostic.failed(error, reply: SetupUninstallReplyError(error))
            throw error
        }
    }

    func close() {
        invocation.retireConnection()
        lock.withLock {
            guard !closed else { return }
            closed = true
            hostProof.clear()
            owner.disconnected(invocation.incarnation)
        }
    }
}
