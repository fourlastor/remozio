import Darwin
import Foundation
import Security

public enum AdministrativeSetupInterface {
    public static let formatName = "setup.local-ipc"
    public static let storageVersion: UInt64 = 1
    public static let enrollmentVersion: UInt64 = 2
    public static let serviceAccountsVersion: UInt64 = 3
    public static let runtimeVersion: UInt64 = 4
    public static let activationVersion: UInt64 = 5
    public static let portableImportVersion: UInt64 = 9
    public static let portableImportRecoveryVersion: UInt64 = 10
    // Version 11 was the removed audit upgrade. Do not use it again.
    public static let retainedRuntimeVersion: UInt64 = 12
    public static let orphanRecoveryVersion: UInt64 = SetupOrphanRecoveryWire.ipcVersion
    public static let retainedActivationVersion: UInt64 = 14
    public static let supportedVersions: Set<UInt64> = [storageVersion, enrollmentVersion, serviceAccountsVersion, runtimeVersion, activationVersion, portableImportVersion, portableImportRecoveryVersion, orphanRecoveryVersion, retainedActivationVersion]
}

/// Versioned local setup interface. Authenticate the chosen hello before sending an external authorization form.
@objc public protocol PortableSetupImportXPCProtocol {
    func portableImportRecoveryHello(reply: @escaping @Sendable (UInt64) -> Void)
    func portableImportRecovery(reply: @escaping @Sendable (Data?) -> Void)
    func portableImportHello(reply: @escaping @Sendable (UInt64) -> Void)
    func portableImportProgress(reply: @escaping @Sendable (Data?) -> Void)
    func performPortableImport(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
}

@objc public protocol AdministrativeSetupXPCProtocol: PortableSetupImportXPCProtocol {
    func activationHello(reply: @escaping @Sendable (UInt64) -> Void)
    func activationProgress(reply: @escaping @Sendable (Data?) -> Void)
    func activateRuntime(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func runtimeHello(reply: @escaping @Sendable (UInt64) -> Void)
    func runtimeProgress(reply: @escaping @Sendable (Data?) -> Void)
    func prepareRuntime(_ expected: Data, fileCustodyAccepted: Bool, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func hello(reply: @escaping @Sendable (UInt64) -> Void)
    func serviceAccountsHello(reply: @escaping @Sendable (UInt64) -> Void)
    func serviceAccountsProgress(reply: @escaping @Sendable (Data?) -> Void)
    func prepareServiceAccounts(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func enrollmentHello(reply: @escaping @Sendable (UInt64) -> Void)
    func accountEnrollmentProgress(reply: @escaping @Sendable (Data?) -> Void)
    func beginAccountEnrollment(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func resumeAccountEnrollment(_ setupID: Data, expectedRevision: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func accountStorageProgress(_ accountID: Data, reply: @escaping @Sendable (Data?) -> Void)
    func resumeAccountStorage(_ accountID: Data, setupID: Data, expectedRevision: Data, authorization: Data,
                              reply: @escaping @Sendable (Data?) -> Void)
}

/// One authenticated local app connection. A shared owner serializes every machine-store operation.
/// The listener exports `AdministrativeSetupConnectionFacade`, which builds this endpoint through `openNormal` on the first
/// normal hello. The public initializer keeps the earlier direct export for fixtures and peers that build it themselves.
public final class AdministrativeSetupXPCEndpoint: NSObject, AdministrativeSetupXPCProtocol, RetainedActivationSetupXPCProtocol, SetupRunExecutionXPCProtocol, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let owner: SetupAccountOwner
    private let verify: () throws -> uid_t
    private let authorize: (Data) throws -> Void
    private let invalidate: () -> Void
    private let onHandshake: @Sendable () -> Void
    private let helloRefused: (any Error) -> Void
    private let retainedActivation: SetupRetainedActivationEndpointOperations?
    private let setupPhasePeer: () -> XPCPeerCredentials?
    private let setupRun: SetupRunEndpointOperations?
    private var setupRunReady = false
    private var setupRunOffered = false
    private var setupRunOffer: SetupRunEndpointOperations.Offer?
    private var retainedActivationReady = false
    private var retainedActivationOffer: (SetupRetainedActivationContract.Progress, SetupRetainedActivationDispatcher.Frame)?
    private var retainedRepairObservation: (SetupRetainedActivationDispatcher.Frame, SetupRetainedActivationContract.State)?
    private var retainedActivationTask: Task<Void, Never>?
    private var activeRetainedActivation: SetupRetainedActivationContract.Progress?
    private var cancelRetainedActivation: (@Sendable () -> Void)?
    private var ready = false
    private var enrollmentReady = false
    private var serviceAccountsReady = false
    private var activationReady = false
    private var runtimeReady = false
    private var portableImportReady = false
    private var portableImportRecoveryReady = false
    private var asynchronousID: UUID?
    private var asynchronousTask: Task<Void, Never>?
    private var closed = false
    private var busy = false

    public convenience init(connection: NSXPCConnection, peerPolicy: XPCPeerPolicy, owner: SetupAccountOwner,
                            onHandshake: @escaping @Sendable () -> Void = {}, onClose: @escaping @Sendable () -> Void = {}) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard peerPolicy.expectedUserID > 0, peerPolicy.expectedUserID < UInt32.max else {
            throw AdministrativeSetupError.invalidConfiguration
        }
        _ = try peerPolicy.verifyCredentials(connection)
        let invocation = XPCInvocationGuard(connection: connection, policy: peerPolicy)
        try owner.verifyCurrent()
        self.init(owner: owner, verify: { try invocation.verifyInvocation().userID },
            authorize: { try SetupAdministratorAuthorization.validate(externalForm: $0, invocation: invocation) },
            invalidate: { [weak connection] in invocation.retireConnection(); connection?.invalidate(); onClose() }, onHandshake: onHandshake)
        peerPolicy.configure(connection)
        connection.exportedInterface = NSXPCInterface(with: AdministrativeSetupXPCProtocol.self)
        connection.exportedObject = self
        // Handler execution retires the context before the prior handler and endpoint close.
        try invocation.observeConnectionLifetime(onClose: { [weak self] in self?.close() })
    }
    /// Facade-owned endpoint. The facade has already checked credentials, configured and exported the connection,
    /// and installed connection-lifetime handling. The normal lane keeps the existing construction checks.
    static func openNormal(invocation: XPCInvocationGuard, owner: SetupAccountOwner,
                           setupRunRelease: SignedReleaseEvidence? = nil, onHandshake: @escaping @Sendable () -> Void,
                           close: @escaping @Sendable () -> Void) throws -> AdministrativeSetupXPCEndpoint {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try owner.verifyCurrent()
        return .init(owner: owner, verify: { try invocation.verifyInvocation().userID },
            authorize: { try SetupAdministratorAuthorization.validate(externalForm: $0, invocation: invocation) },
            invalidate: close, onHandshake: onHandshake,
            retainedActivation: .native(owner: owner, connection: invocation),
            setupPhasePeer: { try? invocation.verifyInvocation() },
            setupRun: setupRunRelease.map { .native(owner: owner, invocation: invocation, release: $0) })
    }
    // Fixtures prove sequencing and scoped storage only. Product callers cannot inject authorization or invocation checks.
    init(owner: SetupAccountOwner, verify: @escaping () throws -> uid_t,
         authorize: @escaping (Data) throws -> Void, invalidate: @escaping () -> Void,
         onHandshake: @escaping @Sendable () -> Void = {},
         retainedActivation: SetupRetainedActivationEndpointOperations? = nil,
         setupPhasePeer: @escaping () -> XPCPeerCredentials? = { nil }, setupRun: SetupRunEndpointOperations? = nil,
         helloRefused: @escaping (any Error) -> Void = { SetupProgressDiagnostics.helloRefused(.endpointHello, $0) }) {
        self.helloRefused = helloRefused
        self.setupRun = setupRun
        self.retainedActivation = retainedActivation
        self.setupPhasePeer = setupPhasePeer
        self.owner = owner; self.verify = verify; self.authorize = authorize; self.invalidate = invalidate; self.onHandshake = onHandshake
    }
    public func close() {
        let changed = lock.withLock { () -> (Bool, [Task<Void, Never>], (@Sendable () -> Void)?) in
            if closed { return (false, [], nil) }
            closed = true; ready = false
            setupRunOffer = nil
            retainedActivationOffer = nil
            retainedRepairObservation = nil
            activeRetainedActivation = nil
            return (true, [asynchronousTask, retainedActivationTask].compactMap { $0 }, cancelRetainedActivation)
        }
        changed.2?()
        for task in changed.1 { task.cancel() }
        if changed.0 {
            setupRun?.revoke(.disconnected)
            invalidate()
        }
    }

    public func setupRunHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let result = try operation(handshake: true) { _ in
                guard setupRun != nil else { throw AdministrativeSetupError.unavailable }
                ready = true
                setupRunReady = true
            }
            defer { result.activity?.close() }
            onHandshake()
            send { reply(SetupRunWire.version) }
        } catch { close(); reply(0) }
    }

    public func offerSetupRun(_ request: Data, reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let result = try operation { _ in
                guard setupRunReady, !setupRunOffered, let setupRun else { throw AdministrativeSetupError.unavailable }
                setupRunOffered = true
                setupRunOffer = try setupRun.offer(SetupRunWire.Request.decode(request))
            }
            defer { result.activity?.close() }
            send { reply(true) }
        } catch { close(); reply(false) }
    }

    public func admitSetupRun(_ authorization: Data, reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let result = try operation { _ in
                guard setupRunReady, let offer = setupRunOffer, let setupRun else { throw AdministrativeSetupError.unavailable }
                setupRunOffer = nil
                try setupRun.admit(offer, authorization)
            }
            defer { result.activity?.close() }
            send { reply(true) }
        } catch { close(); reply(false) }
    }

    public func cancelSetupRun(reply: @escaping @Sendable (Bool) -> Void) {
        do {
            _ = try verify()
            try lock.withLock {
                guard !closed, setupRunReady, let setupRun else { throw AdministrativeSetupError.unavailable }
                setupRunOffer = nil
                setupRunOffered = true
                setupRun.revoke(.cancelled)
            }
            send { reply(true) }
        } catch { close(); reply(false) }
    }

    public func setupRunResult(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            _ = try verify()
            let result = lock.withLock { !closed && setupRunReady ? setupRun?.result() : nil }
            let bytes = try result?.bytes
            send { reply(bytes) }
        } catch { close(); reply(nil) }
    }

    public func retainedActivationHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                guard let retainedActivation else { throw AdministrativeSetupError.unavailable }
                try retainedActivation.requireRelease()
                try owner.verifyCurrent()
                ready = true
                retainedActivationReady = true
            }
            defer { completed.activity?.close() }
            onHandshake()
            send { reply(SetupRetainedActivationContract.version) }
        } catch { close(); reply(0) }
    }

    public func retainedActivationProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            _ = try verify()
            if let active = lock.withLock({ closed ? nil : activeRetainedActivation }) {
                let bytes = try active.bytes
                send { reply(bytes) }
                return
            }
            let completed = try operation { _ in
                guard retainedActivationReady, let retainedActivation else { throw AdministrativeSetupError.unavailable }
                retainedActivationOffer = nil
                let observation = retainedRepairObservation
                retainedRepairObservation = nil
                typealias Wire = SetupRetainedActivationContract
                let frame: SetupRetainedActivationDispatcher.Frame?
                let state: Wire.State
                do {
                    frame = try retainedActivation.capture()
                    if let frame, let (observed, availability) = observation,
                       (try? frame.requireSame(as: observed)) != nil {
                        state = availability
                    } else {
                        state = frame?.state ?? .ineligible
                    }
                } catch SetupRetainedCallerBinding.ActivationTargetError.ambiguous {
                    frame = nil
                    state = .ambiguousTarget
                }
                let progress = try Wire.Progress(requestID: Self.retainedActivationNonce(count: 16),
                    token: Self.retainedActivationNonce(count: 32), phase: frame?.phase ?? .plan, state: state)
                if let frame { retainedActivationOffer = (progress, frame) }
                return try progress.bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { reply(nil) }
    }

    public func performRetainedActivation(_ bytes: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        typealias Wire = SetupRetainedActivationContract
        do {
            _ = try verify()
            let request = try Wire.Request.decode(bytes)
            let refusal = try lock.withLock { () -> Wire.Refusal? in
                guard !closed, !busy, ready, retainedActivationReady, let retainedActivation,
                      authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.unavailable
                }
                guard let offer = retainedActivationOffer, offer.0 == request.expected else {
                    return .stale
                }
                retainedActivationOffer = nil
                let frame: SetupRetainedActivationDispatcher.Frame?
                do { frame = try retainedActivation.capture() }
                catch SetupRetainedCallerBinding.ActivationTargetError.ambiguous { return .stale }
                guard let current = frame, (try? current.requireSame(as: offer.1)) != nil else { return .stale }
                if let reason = SetupRetainedActivationDispatcher.refusal(for: request.action, phase: current.phase, state: offer.0.state) {
                    return reason
                }
                let active = try Wire.Progress(requestID: request.expected.requestID, token: request.expected.token,
                    phase: current.phase, state: .inProgress)
                let work: SetupRetainedActivationEndpointOperations.Work
                do { work = try retainedActivation.open(request, current, authorization) }
                catch PreparationStoreError.staleRevision { return .stale }
                catch { return .unavailable }
                activeRetainedActivation = active
                busy = true
                cancelRetainedActivation = work.cancel
                retainedActivationTask = Task.detached { [self, work, reply] in
                    let result = work.run()
                    lock.withLock {
                        activeRetainedActivation = nil
                        cancelRetainedActivation = nil
                        retainedActivationTask = nil
                        busy = false
                        guard !closed else { return }
                        if request.action != .repairOrdinary, current.phase == .ordinary,
                           let result, result.progress.state.offersRepair, !result.cancelled, !result.expired,
                           (try? result.requireReply(to: request)) != nil {
                            retainedRepairObservation = (current, result.progress.state)
                        }
                        reply(try? result?.bytes)
                    }
                }
                return nil
            }
            if let refusal {
                let result = try Wire.Result(progress: request.expected, refusal: refusal).bytes
                send { reply(result) }
            }
        } catch { reply(nil) }
    }

    private static func retainedActivationNonce(count: Int) throws -> Data {
        var bytes = Data(count: count)
        let result = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!) }
        guard result == errSecSuccess else { throw AdministrativeSetupError.unavailable }
        return bytes
    }

    public func portableImportRecoveryHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                try owner.verifyCurrent(); try owner.requirePortableImportSupport()
                ready = true; portableImportReady = true; portableImportRecoveryReady = true
            }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.portableImportRecoveryVersion) }
        } catch { close(); reply(0) }
    }
    public func portableImportRecovery(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard portableImportRecoveryReady else { throw AdministrativeSetupError.unavailable }
                return try owner.portableImportRecovery(callerUID: uid).map { try $0.bytes } ?? Data()
            }
            defer { completed.activity?.close() }; send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func portableImportHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                try owner.verifyCurrent(); try owner.requirePortableImportSupport()
                ready = true; portableImportReady = true
            }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.portableImportVersion) }
        } catch { close(); reply(0) }
    }
    public func portableImportProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard portableImportReady else { throw AdministrativeSetupError.unavailable }
                return try owner.portableImportProgress(callerUID: uid).map { try $0.bytes } ?? Data()
            }
            defer { completed.activity?.close() }; send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func performPortableImport(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            // Invocation and administrator rights are checked on the exported invocation before task dispatch.
            let uid = try verify()
            let reservation = try lock.withLock { () -> (uid: uid_t, request: SetupPortableImportOperation, id: UUID,
                                                         activity: ReleaseActivityToken?, admission: SetupOwnerAsyncWork.Token) in
                guard !closed, !busy, ready, portableImportReady, request.count <= SetupPortableImportOperation.maximumBytes,
                      authorization.count == MemoryLayout<AuthorizationExternalForm>.size else { throw AdministrativeSetupError.unavailable }
                busy = true
                let admission: SetupOwnerAsyncWork.Token
                do { admission = try owner.acquireSetupReplyAdmission() } catch { busy = false; throw error }
                let activity: ReleaseActivityToken?
                do { activity = try owner.acquireReleaseActivity() } catch { busy = false; admission.close(); throw error }
                do {
                    let operation = try SetupPortableImportOperation.decode(request)
                    guard !operation.requiresRecoveryHandshake || portableImportRecoveryReady else { throw AdministrativeSetupError.unavailable }
                    guard operation.expected.runtime.ownerUID == uid else { throw AdministrativeSetupError.wrongAccount }
                    try authorize(authorization); try activity?.validate()
                    let id = UUID(); asynchronousID = id
                    return (uid, operation, id, activity, admission)
                } catch { busy = false; activity?.close(); admission.close(); throw error }
            }
            lock.withLock {
                guard !closed, asynchronousID == reservation.id else {
                    reservation.activity?.close(); reservation.admission.close(); busy = false; asynchronousID = nil; return
                }
                asynchronousTask = Task { [self, reservation, reply] in
                    defer {
                        lock.withLock { if asynchronousID == reservation.id { asynchronousID = nil; asynchronousTask = nil; busy = false } }
                        reservation.activity?.close(); reservation.admission.close()
                    }
                    let bytes: Data?, failed: Bool
                    do {
                        try Task.checkCancellation()
                        let result = try await owner.performPortableImportOperation(callerUID: reservation.uid, request: reservation.request)
                        try Task.checkCancellation(); try reservation.activity?.validate()
                        bytes = try result.bytes; failed = false
                    } catch { bytes = nil; failed = true }
                    let terminate = lock.withLock { () -> Bool in
                        guard !closed, asynchronousID == reservation.id else { return false }
                        // The lock defers another invocation until admission is released after the actual reply callback.
                        reply(bytes)
                        reservation.activity?.close(); reservation.admission.close()
                        asynchronousID = nil; asynchronousTask = nil; busy = false
                        if failed { closed = true; ready = false }
                        return failed
                    }
                    if terminate { invalidate() }
                }
            }
        } catch { close(); reply(nil) }
    }

    public func hello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in try owner.verifyCurrent(); ready = true }
            defer { completed.activity?.close() }
            onHandshake()
            send { reply(AdministrativeSetupInterface.storageVersion) }
        } catch { close(); reply(0) }
    }
    public func serviceAccountsHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                try owner.verifyCurrent(); ready = true; enrollmentReady = true; serviceAccountsReady = true
            }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.serviceAccountsVersion) }
        } catch { close(); reply(0) }
    }
    public func serviceAccountsProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard serviceAccountsReady else { throw AdministrativeSetupError.unavailable }
                return try owner.serviceAccountsProgress(callerUID: uid).map { try $0.bytes } ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func prepareServiceAccounts(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard serviceAccountsReady, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                let progress = try SetupServiceAccountProgress.decode(expected)
                guard progress.ownerUID == uid else { throw AdministrativeSetupError.wrongAccount }
                try authorize(authorization)
                let result = try owner.observeSetupPhase(.prepareServiceAccounts, peer: setupPhasePeer(),
                    outcome: { $0.complete ? .completed : .incomplete }) {
                    try owner.resumeServiceAccounts(callerUID: uid, expected: progress)
                }
                return try result.bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func activationHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                try owner.verifyCurrent(); ready = true; enrollmentReady = true; serviceAccountsReady = true
                runtimeReady = true; activationReady = true
            }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.activationVersion) }
        } catch { close(); reply(0) }
    }
    public func activationProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard activationReady else { throw AdministrativeSetupError.unavailable }
                return try owner.activationProgress(callerUID: uid).map { try $0.bytes } ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func activateRuntime(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard activationReady, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                let progress = try SetupActivationProgress.decode(expected)
                guard progress.ownerUID == uid else { throw AdministrativeSetupError.wrongAccount }
                try authorize(authorization)
                let result = try owner.observeSetupPhase(.startServices, peer: setupPhasePeer(),
                    outcome: { $0.jobsRegistered ? .completed : .incomplete }) {
                    try owner.resumeActivation(callerUID: uid, expected: progress)
                }
                return try result.bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func runtimeHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in
                try owner.verifyCurrent(); ready = true; enrollmentReady = true; serviceAccountsReady = true; runtimeReady = true
            }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.runtimeVersion) }
        } catch { close(); reply(0) }
    }
    public func runtimeProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard runtimeReady else { throw AdministrativeSetupError.unavailable }
                return try owner.runtimeProgress(callerUID: uid).map { try $0.bytes } ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func prepareRuntime(_ expected: Data, fileCustodyAccepted: Bool, authorization: Data,
                               reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard runtimeReady, fileCustodyAccepted, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                let progress = try SetupRuntimeProgress.decode(expected)
                guard progress.ownerUID == uid else { throw AdministrativeSetupError.wrongAccount }
                try authorize(authorization)
                let result = try owner.observeSetupPhase(.prepareRuntimeFiles, peer: setupPhasePeer(),
                    outcome: { $0.configurationPublished ? .completed : .incomplete }) {
                    try owner.resumeRuntime(callerUID: uid, expected: progress, fileCustodyAccepted: fileCustodyAccepted)
                }
                return try result.bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func enrollmentHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try operation(handshake: true) { _ in try owner.verifyCurrent(); ready = true; enrollmentReady = true }
            defer { completed.activity?.close() }
            onHandshake(); send { reply(AdministrativeSetupInterface.enrollmentVersion) }
        } catch { close(); reply(0) }
    }
    public func accountEnrollmentProgress(reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard enrollmentReady else { throw AdministrativeSetupError.unavailable }
                return try owner.enrollment(callerUID: uid).map { try SetupAccountEnrollmentProgress($0).bytes } ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func beginAccountEnrollment(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard enrollmentReady, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                let choices = try AccountEnrollmentRequest.decode(request)
                try authorize(authorization)
                return try SetupAccountEnrollmentProgress(owner.beginEnrollment(callerUID: uid, allowedTargetUIDs: choices.allowedTargetUIDs,
                    disclosureAccepted: choices.independentPolicyDisclosureAccepted)).bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func resumeAccountEnrollment(_ setupID: Data, expectedRevision: Data, authorization: Data,
                                        reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard enrollmentReady, setupID.count == 16, expectedRevision.count == 16,
                      authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                try authorize(authorization)
                let result = try owner.observeSetupPhase(.prepareAccount, peer: setupPhasePeer(),
                    outcome: { $0.storagePrepared ? .completed : .incomplete }) {
                    try SetupAccountEnrollmentProgress(owner.resumeEnrollment(callerUID: uid, setupID: setupID,
                        expectedRevision: expectedRevision))
                }
                return try result.bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func accountStorageProgress(_ accountID: Data, reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard accountID.count == 16 else { throw AdministrativeSetupError.invalidConfiguration }
                return try owner.progress(accountID: accountID, callerUID: uid).map { try SetupAccountProgress($0).bytes } ?? Data()
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    public func resumeAccountStorage(_ accountID: Data, setupID: Data, expectedRevision: Data, authorization: Data,
                                     reply: @escaping @Sendable (Data?) -> Void) {
        do {
            let completed = try operation { uid in
                guard accountID.count == 16, setupID.count == 16, expectedRevision.count == 16,
                      authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AdministrativeSetupError.invalidConfiguration
                }
                // Import current native rights during this exported invocation. Never retain or forward the external form.
                try authorize(authorization)
                return try SetupAccountProgress(owner.resumeAccount(accountID: accountID, setupID: setupID,
                    expectedRevision: expectedRevision, callerUID: uid)).bytes
            }
            defer { completed.activity?.close() }
            send { reply(completed.value) }
        } catch { close(); reply(nil) }
    }
    /// Every hello runs here with `handshake`, and its caller closes the connection on any error.
    private func operation<T>(handshake: Bool = false, _ body: (uid_t) throws -> T) throws -> (value: T, activity: ReleaseActivityToken?) {
        do { return try admittedOperation(handshake: handshake, body) }
        catch {
            if handshake { helloRefused(error) }
            throw error
        }
    }
    private func admittedOperation<T>(handshake: Bool, _ body: (uid_t) throws -> T) throws -> (value: T, activity: ReleaseActivityToken?) {
        let uid = try verify()
        return try lock.withLock {
            guard !closed, !busy, ready != handshake else { throw AdministrativeSetupError.unavailable }
            busy = true; defer { busy = false }
            let activity = try owner.acquireReleaseActivity()
            var transferred = false
            defer { if !transferred { activity?.close() } }
            let value = try body(uid)
            try activity?.validate()
            transferred = true
            return (value, activity)
        }
    }
    private func send(_ reply: () -> Void) { lock.withLock { if !closed { reply() } } }
}
