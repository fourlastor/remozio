import Darwin
import Foundation
import Security

/// Owns one retained invocation through work, reply and explicit cleanup. It cannot create native loans.
final class SetupRetainedInvocation: @unchecked Sendable, CustomStringConvertible, CustomReflectable {
    struct RightsState: Equatable, Sendable { let cancelled: Bool, expired: Bool }
    private final class RightsOwner {
        private let lock = NSLock(), process = getpid()
        private var release: (() -> Void)?
        init(_ release: @escaping () -> Void) { self.release = release }
        func close() {
            guard getpid() == process else { return }
            let action = lock.withLock { let action = release; release = nil; return action }
            action?()
        }
        deinit { close() }
    }

    /// Ordinary-owner capture fixtures. The native guard and Root path never accept these callbacks.
    struct OwnedCapture {
        let invocation: XPCInvocationGuard
        let verifyPeer: () throws -> XPCPeerCredentials
        let binding: () throws -> SetupRetainedCallerBinding
        let maintenance: () throws -> SetupAccountOwner.RetainedMaintenanceCapture
    }
    private let verifyPeer: (XPCInvocationGuard) throws -> XPCPeerCredentials
    let peer: XPCPeerCredentials
    private let capture: (XPCInvocationGuard, SignedReleaseEvidence) throws -> SetupRetainedCallerBinding
    private let captureMaintenance: (XPCInvocationGuard, SignedReleaseEvidence) throws -> SetupAccountOwner.RetainedMaintenanceCapture
    private let recaptureMaintenance: (SetupAccountOwner.RetainedMaintenanceCapture, [PreparationIntentStore.RuntimeMaintenanceTransition],
        RuntimeMaintenanceStopCapture, AuthorityJournalCutoverInspection, SignedReleaseEvidence, () throws -> Void) throws -> SetupAccountOwner.RetainedMaintenanceCapture
    let acceptedPolicy: XPCPeerPolicy
    let incarnation: UUID
    private let processID = getpid(), processOwner = getuid()
    private let lock = NSRecursiveLock()
    private let cancellation = SetupAuditUpgradeCancellation()
    private let verifyRights: () throws -> Void
    private let closeRights: () -> Void
    private let verifyReservation: () throws -> Void
    private let reservation: SetupRetainedInvocationReservation
    private var active = false, invoked = false, closing = false, closed = false
    private var context: SetupRetainedInvocationContext?
    private let contextWorker = NSLock()
    private var contextThread: pthread_t?
    private var contextMintFailed = false
    var description: String { "SetupRetainedInvocation(redacted)" }
    var customMirror: Mirror { Mirror(self, children: EmptyCollection<Mirror.Child>()) }

    /// Import on the actual exported invocation. No external form crosses dispatch or enters storage.
    static func open(owner: SetupAccountOwner, invocation: XPCInvocationGuard, externalForm: Data) throws -> Self {
        guard getuid() == 0, geteuid() == 0 else { throw SetupAdministratorAuthorizationError.wrongProcess }
        let peer = try invocation.verifyInvocation()
        guard peer.userID > 0, peer.userID < UInt32.max else { throw SetupAdministratorAuthorizationError.wrongProcess }
        let authenticatedOwner = try LocalAccountDirectory.lookup(uid: peer.userID)
        let reference = try SetupAdministratorNative.importCurrentRights(externalForm: externalForm)
        let result = try begin(owner: owner, peer: peer, incarnation: invocation.incarnation, policy: invocation.acceptedPeerPolicy, authenticatedOwner: authenticatedOwner, verifyRights: {
            try SetupAdministratorNative.validatePolicy()
            try SetupAdministratorNative.copyRights(reference, flags: [])
            try SetupAdministratorNative.validatePolicy()
        }, closeRights: { _ = AuthorizationFree(reference, []) })
        do { try result.installContext { try .open(owner: result, invocation: invocation) }; return result }
        catch { try? result.close(); throw error }
    }
    /// Ordinary-owner controls cannot import Root rights. An alternate incarnation tests attachment refusal only.
    static func openOwned(owner: SetupAccountOwner, binding: SetupRetainedCallerBinding, policy: XPCPeerPolicy,
                          verifyRights: @escaping () throws -> Void, closeRights: @escaping () -> Void = {},
                          rejectedIncarnation: UUID? = nil, ownedCapture: OwnedCapture? = nil) throws -> Self {
        guard getuid() > 0, getuid() == geteuid() else { throw SetupAdministratorAuthorizationError.wrongProcess }
        return try begin(owner: owner, peer: binding.peer, incarnation: binding.incarnation, policy: policy,
            authenticatedOwner: binding.authorityOwner, verifyRights: verifyRights, closeRights: closeRights, rejectedIncarnation: rejectedIncarnation, ownedCapture: ownedCapture)
    }
    /// Ordinary-owner fixtures supply a completed protected capture. Root cannot use this seam.
    func captureOwnedBinding(_ binding: SetupRetainedCallerBinding) throws {
        try RuntimeMaintenanceOwnedControl.require()
        try lock.withLock {
            guard !active, !invoked else { throw AdministrativeSetupError.unavailable }
            try validateLifetime(); try reservation.bind(binding, invocation: self)
        }
    }
    private static func begin(owner: SetupAccountOwner, peer: XPCPeerCredentials, incarnation: UUID, policy: XPCPeerPolicy,
        authenticatedOwner: LocalAccountIdentity, verifyRights: @escaping () throws -> Void, closeRights: @escaping () -> Void,
        rejectedIncarnation: UUID? = nil, ownedCapture: OwnedCapture? = nil) throws -> Self {
        if ownedCapture != nil { try RuntimeMaintenanceOwnedControl.require() }
        let rights = RightsOwner(closeRights)
        do {
            if let rejectedIncarnation {
                guard rejectedIncarnation != incarnation else { throw XPCPeerPolicyError.wrongConnection }
            }
            try verifyRights()
            let reservation = try owner.reserveRetainedInvocation(authenticatedPeer: peer, incarnation: incarnation, authenticatedOwner: authenticatedOwner)
            do {
                try verifyRights(); try reservation.verify()
                let value = Self(peer: peer, incarnation: rejectedIncarnation ?? incarnation, policy: policy,
                    verifyRights: verifyRights, closeRights: rights.close,
                    verifyReservation: reservation.verify, reservation: reservation.record, verifyPeer: { actual in
                        if let ownedCapture {
                            try RuntimeMaintenanceOwnedControl.require()
                            guard actual === ownedCapture.invocation else { throw XPCPeerPolicyError.wrongConnection }
                            return try ownedCapture.verifyPeer()
                        }
                        return try actual.verifyInvocation()
                    }, capture: { invocation, candidate in
                        if let ownedCapture { try RuntimeMaintenanceOwnedControl.require(); return try ownedCapture.binding() }
                        return try owner.retainedCallerBinding(invocation: invocation, candidate: candidate, admission: reservation.record.admission)
                    }, captureMaintenance: { invocation, candidate in
                        if let ownedCapture { try RuntimeMaintenanceOwnedControl.require(); return try ownedCapture.maintenance() }
                        return try owner.retainedMaintenanceCapture(invocation: invocation, candidate: candidate, admission: reservation.record.admission)
                    }, recaptureMaintenance: { expected, transitions, capture, pair, candidate, current in
                        try owner.recaptureRetainedMaintenance(expected: expected, transitions: transitions, capture: capture,
                            pair: pair, candidate: candidate, admission: reservation.record.admission, current: current)
                    })
                try reservation.record.attach(value)
                return value
            } catch { rights.close(); reservation.record.abortConstruction(); throw error }
        } catch { rights.close(); throw error }
    }
    private init(peer: XPCPeerCredentials, incarnation: UUID, policy: XPCPeerPolicy,
                 verifyRights: @escaping () throws -> Void, closeRights: @escaping () -> Void,
                 verifyReservation: @escaping () throws -> Void, reservation: SetupRetainedInvocationReservation,
                 verifyPeer: @escaping (XPCInvocationGuard) throws -> XPCPeerCredentials,
                 capture: @escaping (XPCInvocationGuard, SignedReleaseEvidence) throws -> SetupRetainedCallerBinding,
                 captureMaintenance: @escaping (XPCInvocationGuard, SignedReleaseEvidence) throws -> SetupAccountOwner.RetainedMaintenanceCapture,
                 recaptureMaintenance: @escaping (SetupAccountOwner.RetainedMaintenanceCapture, [PreparationIntentStore.RuntimeMaintenanceTransition],
                    RuntimeMaintenanceStopCapture, AuthorityJournalCutoverInspection, SignedReleaseEvidence, () throws -> Void) throws -> SetupAccountOwner.RetainedMaintenanceCapture) {
        self.peer = peer; self.incarnation = incarnation; acceptedPolicy = policy; self.capture = capture
        self.captureMaintenance = captureMaintenance; self.recaptureMaintenance = recaptureMaintenance
        self.verifyRights = verifyRights; self.closeRights = closeRights
        self.verifyReservation = verifyReservation; self.reservation = reservation; self.verifyPeer = verifyPeer
    }
    func belongs(to reservation: SetupRetainedInvocationReservation) -> Bool {
        getpid() == processID && self.reservation === reservation
    }
    /// Capture on the exported invocation after this owner exists. Failure keeps its reservation for cleanup.
    func callerBinding(invocation: XPCInvocationGuard, candidate: SignedReleaseEvidence) throws -> SetupRetainedCallerBinding {
        guard getpid() == processID else { throw AdministrativeSetupError.unavailable }
        return try lock.withLock {
            guard !active, !invoked, invocation.incarnation == incarnation else { throw XPCPeerPolicyError.wrongConnection }
            active = true; defer { active = false }
            try validateLifetime()
            guard try verifyPeer(invocation) == peer else { throw XPCPeerPolicyError.wrongPeer }
            let value = try capture(invocation, candidate)
            guard value.incarnation == incarnation, value.peer == peer else { throw XPCPeerPolicyError.wrongPeer }
            try validateLifetime(); try reservation.bind(value, invocation: self); return value
        }
    }
    func maintenanceCapture(invocation: XPCInvocationGuard, candidate: SignedReleaseEvidence,
        purpose: RuntimeMaintenanceWindowRecord.Purpose) throws -> SetupAccountOwner.RetainedMaintenanceCapture {
        try RuntimeMaintenanceCommitments.requireProfile(purpose)
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        return try lock.withLock {
            guard !active, !invoked, invocation.incarnation == incarnation else { throw XPCPeerPolicyError.wrongConnection }
            active = true; defer { active = false }; try validateLifetime()
            guard try verifyPeer(invocation) == peer else { throw XPCPeerPolicyError.wrongPeer }
            let value = try captureMaintenance(invocation, candidate); try validateLifetime()
            try reservation.bind(value.binding, invocation: self)
            try reservation.maintenanceCaptured(invocation: self)
            return value
        }
    }
    func bindActivation(_ expected: SetupRetainedActivationDispatcher.Frame, owner: SetupAccountOwner,
        invocation: XPCInvocationGuard, candidate: SignedReleaseEvidence) throws {
        try lock.withLock {
            guard !active, !invoked, invocation.incarnation == incarnation else { throw XPCPeerPolicyError.wrongConnection }
            active = true
            defer { active = false }
            try validateLifetime()
            guard let frame = try owner.retainedActivationFrame(peer: peer, incarnation: incarnation, policy: acceptedPolicy,
                candidate: candidate, admission: reservation.admission, verify: {
                    guard try self.verifyPeer(invocation) == self.peer else { throw XPCPeerPolicyError.wrongPeer }
                    try self.validateLifetime()
                }) else { throw PreparationStoreError.staleRevision }
            try frame.requireSame(as: expected)
            try reservation.bind(frame.binding, invocation: self)
        }
    }

    func activationFrame(owner: SetupAccountOwner, candidate: SignedReleaseEvidence,
        scope: SetupRetainedInvocationContext.Scope) throws -> SetupRetainedActivationDispatcher.Frame {
        try scope.verify()
        guard let frame = try owner.retainedActivationFrame(peer: peer, incarnation: incarnation, policy: acceptedPolicy,
            candidate: candidate, admission: reservation.admission, verify: scope.verify) else {
            throw PreparationStoreError.staleRevision
        }
        return frame
    }

    /// Fresh rights authorize metadata for this invocation. The real writer still proves storage and native ownership.
    func authorizedMaintenanceWindow(invocation: XPCInvocationGuard, expected: SetupAccountOwner.RetainedMaintenanceCapture,
        purpose: RuntimeMaintenanceWindowRecord.Purpose, candidate: SignedReleaseEvidence,
        id: Data, revision: Data) throws -> RuntimeMaintenanceWindowRecord {
        try RuntimeMaintenanceCommitments.requireProfile(purpose)
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        return try lock.withLock {
            try validateLifetime()
            guard !active, !invoked, invocation.incarnation == incarnation, try verifyPeer(invocation) == peer,
                  expected.binding.peer == peer, expected.binding.incarnation == incarnation else {
                throw XPCPeerPolicyError.wrongPeer
            }
            let commitments = try RuntimeMaintenanceCommitments.capture(binding: expected.binding,
                inputs: expected.inputs, candidate: candidate, purpose: purpose)
            try validateLifetime()
            let window = try RuntimeMaintenanceWindowRecord(id: id, revision: revision, purpose: purpose, scope: commitments.scope)
            try reservation.bind(expected.binding, invocation: self)
            try reservation.bindWindow(window, invocation: self)
            return window
        }
    }
    func recaptureMaintenance(expected: SetupAccountOwner.RetainedMaintenanceCapture,
        transitions: [PreparationIntentStore.RuntimeMaintenanceTransition], capture: RuntimeMaintenanceStopCapture,
        pair: AuthorityJournalCutoverInspection, candidate: SignedReleaseEvidence) throws -> SetupAccountOwner.RetainedMaintenanceCapture {
        try withWorkerContext { scope in
            try scope.verify()
            guard expected.binding.peer == peer, expected.binding.incarnation == incarnation else { throw XPCPeerPolicyError.wrongPeer }
            try reservation.recapturingWindow(capture.window, transitions: transitions, invocation: self)
            let result = try recaptureMaintenance(expected, transitions, capture, pair, candidate, scope.verify)
            try scope.verify(); return result
        }
    }
    /// Recording a real cleanup receipt needs no new rights and grants no writer or native custody.
    func retainMaintenanceRecoveryTransition(_ receipt: PreparationIntentStore.RuntimeMaintenanceTransition) throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try lock.withLock {
            guard !closed, !closing else { throw JournalLeaseError.invalidated }
            try reservation.retainMaintenanceRecoveryTransition(receipt, invocation: self)
        }
    }
    func retainUnboundAuthorizedOriginTransition(_ receipt: PreparationIntentStore.RuntimeMaintenanceTransition) throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try lock.withLock {
            guard !closed, !closing else { throw JournalLeaseError.invalidated }
            try reservation.retainUnboundAuthorizedOriginTransition(receipt, invocation: self)
        }
    }
    private func installContext(_ make: () throws -> SetupRetainedInvocationContext) throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try lock.withLock {
            guard !active, !invoked, !closed, context == nil, !contextMintFailed else {
                contextMintFailed = true; context?.retire(); throw JournalLeaseError.invalidated
            }
            active = true; defer { active = false }
            do {
                try validateLifetime(); let value = try make()
                guard !contextMintFailed else { value.retire(); throw JournalLeaseError.invalidated }
                context = value; try validateLifetime()
            } catch { contextMintFailed = true; context?.retire(); throw error }
        }
    }
    func withWorkerContext<Value>(_ body: (SetupRetainedInvocationContext.Scope) throws -> Value) throws -> Value {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try requireContextThread()
        return try lock.withLock {
            guard let context else { throw JournalLeaseError.invalidated }
            return try reservation.withContextLoan(self) { try context.withWorker(body) }
        }
    }
    @discardableResult
    func installOwnedContext(connection: NSXPCConnection,
        readPeer: @escaping (NSXPCConnection) throws -> XPCPeerCredentials) throws -> SetupRetainedInvocationContext {
        try RuntimeMaintenanceOwnedControl.require()
        try installContext { try .openOwned(owner: self, connection: connection, readPeer: readPeer) }
        return try lock.withLock { guard let context else { throw JournalLeaseError.invalidated }; return context }
    }
    private func requireContextThread() throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try contextWorker.withLock {
            guard let contextThread, pthread_equal(contextThread, pthread_self()) != 0 else { throw JournalLeaseError.invalidated }
        }
    }
    func validateContextLifetime(_ value: SetupRetainedInvocationContext) throws {
        try requireContextThread()
        try lock.withLock {
            guard active, invoked, context === value else { throw JournalLeaseError.invalidated }
            try validateLifetime()
        }
    }
    /// A foreign connection cannot cancel this invocation. Cancellation does not release resources.
    func cancel(incarnation: UUID) {
        guard incarnation == self.incarnation else { return }; cancellation.cancel()
    }
    func validateLifetime() throws {
        guard getpid() == processID else { throw AdministrativeSetupError.unavailable }
        try lock.withLock {
            try validateOwner()
            try cancellation.check(); try verifyRights(); try verifyReservation(); try cancellation.check()
        }
    }
    private func validateOwner() throws {
        guard getpid() == processID, !closed, !closing, getuid() == processOwner, geteuid() == processOwner else {
            throw SetupAdministratorAuthorizationError.closed
        }
    }
    func activationRightsState() -> RightsState { lock.withLock { rightsState() } }

    private func rightsState() -> RightsState {
        var cancelled = false, expired = false
        do { try cancellation.check() } catch { cancelled = true }
        do { try verifyRights() } catch { expired = true }
        return .init(cancelled: cancelled, expired: expired)
    }
    /// A single synchronous worker owns all work and its reply. A failure never permits body replay.
    func run<Value>(work: () throws -> Value, reply: (Value, RightsState) throws -> Void) throws {
        guard getpid() == processID else { throw AdministrativeSetupError.unavailable }
        try lock.withLock {
            guard !active, !invoked, !closing, !closed else { throw AdministrativeSetupError.unavailable }
            try reservation.beginWorker(self)
            active = true; invoked = true; contextWorker.withLock { contextThread = pthread_self() }
            defer { active = false; contextWorker.withLock { contextThread = nil }; reservation.endWorker(self) }
            try validateLifetime(); let value = try work(); try validateOwner()
            let state = rightsState(); try validateOwner()
            try reply(value, state)
        }
    }
    /// Register the real cleanup owner before borrowing its resources. This does not grant native authority.
    func retainCleanup(_ close: @escaping () throws -> Void) throws {
        guard getpid() == processID else { throw AdministrativeSetupError.unavailable }
        try lock.withLock {
            guard !closing, !closed else { throw AdministrativeSetupError.unavailable }
            try reservation.retainCleanup(self, close)
        }
    }
    /// Register the actual worker task before its resources can escape this invocation.
    func retainWorker(_ task: Task<Void, Never>) throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        try lock.withLock {
            guard !closing, !closed else { throw AdministrativeSetupError.unavailable }
            try reservation.retainWorker(self, task: task)
        }
    }
    /// Cancel registered workers, then await their actual completion outside the invocation lock.
    /// A synchronous close still refuses unfinished joins.
    func joinRegisteredWorkers() async throws {
        guard getpid() == processID else { throw JournalLeaseError.invalidated }
        let ledger = try lock.withLock {
            guard !active, !closed else { throw AdministrativeSetupError.unavailable }
            return try reservation.ledgerForJoin(self)
        }
        try await ledger.joinWorkers()
    }
    /// Expired rights cannot prevent cleanup. A failed join leaves both admissions and shared activity held.
    func close() throws {
        guard getpid() == processID else { throw AdministrativeSetupError.unavailable }
        try lock.withLock {
            guard !active else { throw AdministrativeSetupError.unavailable }
            guard !closed else { return }
            closing = true
            try reservation.settle(self) {
                closed = true; context?.retire(); context = nil; closeRights()
            }
        }
    }
    deinit {
        if getpid() == processID {
            let tracked = reservation.invocationDidDeinit(ObjectIdentifier(self), incarnation: incarnation)
            defer { if tracked { reservation.invocationCleanupReturned(ObjectIdentifier(self), incarnation: incarnation) } }
            closeRightsIfNeeded()
        }
    }
    private func closeRightsIfNeeded() { if !closed { closed = true; context?.retire(); context = nil; closeRights() } }
}
