import Darwin
import Foundation
import Security

/// The installed service owns the drain independent of the XPC connection that started it.
/// The lock serializes the uninstall selectors with the background drain.
final class SetupUninstallServiceOwner: @unchecked Sendable {
    private let lock = NSLock()
    private let openCoordinator: () throws -> UninstallDrainCoordinator
    private let requireFenceAbsent: () throws -> Void
    private let verifyHost: @Sendable () throws -> Void
    private let admissionReopened: @Sendable () -> Void
    private let removalPolicy: AuthorityCodePolicy?
    private var coordinator: UninstallDrainCoordinator?
    private var session: UninstallDrainCoordinator.Session?
    private var worker: Task<Void, Never>?
    private var retriedIO = false
    private var quiescenceHeld = false
    private var closed = false

    convenience init(configuration: AdministrativeSetupConfiguration, verifyHost: @escaping @Sendable () throws -> Void,
                     admissionReopened: @escaping @Sendable () -> Void) {
        self.init(openCoordinator: { try UninstallDrainCoordinator.open(configuration: configuration) },
            requireFenceAbsent: {
                let placement = try ReleaseDestinationLease.acquire(path: configuration.machineDirectory)
                try placement.withDirectory { try UninstallDrainJournal.requireAbsent(parent: $0) }
            }, verifyHost: verifyHost, admissionReopened: admissionReopened, removalPolicy: configuration.codePolicy)
    }

    private init(openCoordinator: @escaping () throws -> UninstallDrainCoordinator,
                 requireFenceAbsent: @escaping () throws -> Void,
                 verifyHost: @escaping @Sendable () throws -> Void,
                 admissionReopened: @escaping @Sendable () -> Void, removalPolicy: AuthorityCodePolicy? = nil) {
        self.openCoordinator = openCoordinator; self.requireFenceAbsent = requireFenceAbsent
        self.verifyHost = verifyHost; self.admissionReopened = admissionReopened; self.removalPolicy = removalPolicy
    }

    // Ordinary-owner fixtures drive the same service critical section and worker tick.
    static func openOwned(coordinator: UninstallDrainCoordinator) throws -> SetupUninstallServiceOwner {
        try RuntimeMaintenanceOwnedControl.require()
        return .init(openCoordinator: { coordinator }, requireFenceAbsent: { throw UpdateAdmissionBarrierError.busy },
            verifyHost: {}, admissionReopened: {})
    }

    private func checkedCoordinator(willOpen: () -> Void = {}) throws -> UninstallDrainCoordinator {
        guard !closed else { throw JournalLeaseError.closed }
        try verifyHost()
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

    func offer(invocation: XPCInvocationGuard, willStage: (SetupUninstallDiagnostics.Stage) -> Void) throws
        -> UninstallDrainCoordinator.Offer {
        try lock.withLock {
            willStage(.verifyHost)
            let coordinator = try checkedCoordinator { willStage(.openCoordinator) }
            return try coordinator.offer(invocation: invocation, willStage: willStage)
        }
    }

    func begin(_ request: UninstallDrainRequest, offer: UninstallDrainCoordinator.Offer,
               authorization: Data, invocation: XPCInvocationGuard) throws -> UninstallDrainStatus {
        try lock.withLock {
            guard session == nil else { throw UninstallDrainError.alreadyStarted }
            session = try checkedCoordinator().begin(request, offer: offer, authorization: authorization, invocation: invocation)
            scheduleDrainLocked()
            return .admissionClosed
        }
    }

    func prepareFinalizer(_ previewDigest: Data, authorization: Data,
                          invocation: XPCInvocationGuard, willStage: (SetupUninstallDiagnostics.Stage) -> Void)
        throws -> UninstallFinalizerHandoff.Armed? {
        try lock.withLock {
            willStage(.verifyHost)
            guard let removalPolicy else { throw AdministrativeSetupError.unavailable }
            _ = try checkedCoordinator { willStage(.openCoordinator) }
            willStage(.finalizerQuiescence)
            guard quiescenceHeld, let session else { throw UpdateAdmissionBarrierError.busy }
            return try session.prepareFinalizer(previewDigest: previewDigest, invocation: invocation,
                authorization: authorization, policy: removalPolicy, willStage: willStage)
        }
    }

    func status(invocation: XPCInvocationGuard, diagnostic: inout SetupUninstallDiagnostics) throws -> UninstallDrainStatus {
        try lock.withLock {
            do {
                diagnostic.begin(.verifyHost)
                let coordinator = try checkedCoordinator { diagnostic.begin(.openCoordinator) }
                return statusLocked(try coordinator.status(invocation: invocation) { diagnostic.begin($0) })
            } catch let error where error is XPCPeerPolicyError || (error as? UninstallDrainError) == .wrongPeer {
                throw error
            } catch {
                diagnostic.failed(error, reply: nil, fallback: true)
                let readFailure = UninstallDrainStatus.readFailure(error)
                // Refuse an unreadable scope even when registration cannot be reconstructed at startup.
                guard !closed else { throw JournalLeaseError.closed }
                diagnostic.begin(.fallbackHost)
                try verifyHost()
                diagnostic.begin(.fallbackOperator)
                try UninstallDrainCoordinator.requireOperator(invocation)
                do {
                    diagnostic.begin(.fallbackFence)
                    try requireFenceAbsent()
                    return readFailure
                } catch UpdateAdmissionBarrierError.busy { return readFailure }
                catch { return .readFailure(error) }
            }
        }
    }

    private func statusLocked(_ status: UninstallDrainStatus) -> UninstallDrainStatus {
        guard !quiescenceHeld else { return status }
        switch status {
        case .admissionClosed, .activityQuiesced, .removalCommitted:
            // A verified read can resume a parked worker. The durable fence remains closed.
            scheduleDrainLocked()
            return status == .removalCommitted ? .removalCommitted : .admissionClosed
        case .inactive, .retry, .recoveryRequired, .cancelOnly:
            return status
        }
    }

    func removalScope(invocation: XPCInvocationGuard) throws -> UninstallPreview? {
        try lock.withLock {
            let coordinator = try checkedCoordinator()
            guard quiescenceHeld else { return nil }
            return try coordinator.removalScope(invocation: invocation)
        }
    }

    func statusOwned() throws -> UninstallDrainStatus {
        try RuntimeMaintenanceOwnedControl.require()
        return try lock.withLock { statusLocked(try checkedCoordinator().statusOwned()) }
    }

    func cancel(invocation: XPCInvocationGuard, authorization: Data?) throws -> UninstallDrainStatus {
        try lock.withLock {
            try UninstallDrainCoordinator.requireOperator(invocation)
            return try cancelLocked { try $0.cancel(invocation: invocation, authorization: authorization) }
        }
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
            do {
                if session == nil { session = try checkedCoordinator().resume() }
                guard let session else { worker = nil; return false }
                try verifyHost()
                let progress = try session.poll()
                retriedIO = false
                if progress == .waitingForActivity { return true }
                quiescenceHeld = true
            } catch JournalLeaseError.busy {
                return true
            } catch UpdateAdmissionBarrierError.busy {
                return true
            } catch {
                if UninstallDrainStatus.readFailure(error) == .retry { return true }
                quiescenceHeld = false
                // Give an isolated I/O failure one more tick. Status reads the record independently.
                if UninstallDrainStatus.isIOFailure(error), !retriedIO {
                    retriedIO = true
                    return true
                }
                // The fence remains authoritative. The authenticated status/cancel lane can still recover.
            }
            worker = nil
            return false
        }
    }
}

protocol SetupUninstallLane: AnyObject {
    func makeOffer() throws -> Data
    func begin(_ request: Data, authorization: Data) throws -> Data
    func status() throws -> Data
    func removalScope() throws -> Data
    func prepareFinalizer(_ previewDigest: Data, authorization: Data) throws -> UninstallFinalizerHandoff.Armed?
    func cancel(authorization: Data?) throws -> Data
    func close()
}

/// The connection retains just its unconsumed offer. Closing it never drops the service's drain.
final class SetupUninstallConnection: SetupUninstallLane {
    private let lock = NSLock()
    private let owner: SetupUninstallServiceOwner
    private let invocation: XPCInvocationGuard
    private var offer: UninstallDrainCoordinator.Offer?
    private var closed = false

    init(owner: SetupUninstallServiceOwner, invocation: XPCInvocationGuard) {
        self.owner = owner; self.invocation = invocation
    }

    func makeOffer() throws -> Data {
        var diagnostic = SetupUninstallDiagnostics(.offer, stage: .connection)
        do {
            return try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                offer = nil
                let current = try owner.offer(invocation: invocation) { diagnostic.begin($0) }
                diagnostic.begin(.response)
                let reply = try SetupUninstallWire.offer(request: current.request, preview: current.preview)
                offer = current
                diagnostic.finishedStage()
                return reply
            }
        } catch {
            diagnostic.failed(error, reply: SetupUninstallReplyError(error))
            throw error
        }
    }

    func begin(_ request: Data, authorization: Data) throws -> Data {
        try lock.withLock {
            guard !closed, let offer else { throw UninstallDrainError.invalidOffer }
            self.offer = nil
            guard authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                throw SetupAdministratorAuthorizationError.invalidExternalForm
            }
            return try SetupUninstallWire.status(owner.begin(SetupUninstallWire.begin(request), offer: offer,
                authorization: authorization, invocation: invocation))
        }
    }

    func prepareFinalizer(_ previewDigest: Data, authorization: Data) throws -> UninstallFinalizerHandoff.Armed? {
        var diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .connection)
        do {
            let result = try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                guard previewDigest.count == 32, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupChannelError.invalidMessage
                }
                return try owner.prepareFinalizer(previewDigest, authorization: authorization, invocation: invocation) {
                    diagnostic.begin($0)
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
        var diagnostic = SetupUninstallDiagnostics(.status, stage: .connection)
        do {
            return try lock.withLock {
                guard !closed else { throw JournalLeaseError.closed }
                let status = try owner.status(invocation: invocation, diagnostic: &diagnostic)
                diagnostic.begin(.response)
                let reply = try SetupUninstallWire.status(status)
                diagnostic.finishedStage()
                return reply
            }
        } catch {
            diagnostic.failed(error, reply: SetupUninstallReplyError(error))
            throw error
        }
    }

    func removalScope() throws -> Data {
        try lock.withLock {
            guard !closed else { throw JournalLeaseError.closed }
            return try SetupUninstallWire.removalScope(owner.removalScope(invocation: invocation))
        }
    }

    func cancel(authorization: Data?) throws -> Data {
        try lock.withLock {
            guard !closed else { throw JournalLeaseError.closed }
            if let authorization, authorization.count != MemoryLayout<AuthorizationExternalForm>.size {
                throw SetupAdministratorAuthorizationError.invalidExternalForm
            }
            return try SetupUninstallWire.status(owner.cancel(invocation: invocation, authorization: authorization))
        }
    }

    func close() {
        invocation.retireConnection()
        lock.withLock {
            guard !closed else { return }
            closed = true; offer = nil
            owner.disconnected(invocation.incarnation)
        }
    }
}
