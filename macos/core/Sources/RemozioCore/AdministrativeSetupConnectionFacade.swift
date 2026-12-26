import Darwin
import Foundation

/// The normal lane behind the facade: the unchanged endpoint, or a recording fixture.
protocol SetupNormalEndpoint: AnyObject, AdministrativeSetupMaintenanceXPCProtocol { func close() }
extension AdministrativeSetupXPCEndpoint: SetupNormalEndpoint {}

protocol SetupRecoveryEndpoint: AnyObject, Sendable {
    func start(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func progress(_ request: Data) -> Data?
    func close()
}
extension SetupOrphanRecoveryEndpoint: SetupRecoveryEndpoint {}

/// Exported object for one accepted Setup connection. It holds no mutation capability until a normal hello builds the
/// unchanged endpoint. The first hello selects one lane for the connection lifetime.
final class AdministrativeSetupConnectionFacade: NSObject, AdministrativeSetupServiceXPCProtocol, @unchecked Sendable {
    enum State: Equatable { case undecided, statusOnly, openingNormal, normal, openingRecovery, recoveryOnly, uninstallOnly, closed }
    private let lock = NSLock()
    private let verify: () throws -> XPCPeerCredentials
    private let select: (SetupConnectionSlots.Mode) -> Bool
    private let openNormal: (_ close: @escaping @Sendable () -> Void) throws -> any SetupNormalEndpoint
    private let normalAllowed: () -> Bool
    private let openRecovery: ((_ close: @escaping @Sendable () -> Void) throws -> any SetupRecoveryEndpoint)?
    private let checkRecoveryOpening: () throws -> Void
    private let recoveryAllowed: () -> Bool
    private let onRecoveryHandshake: () -> Void
    private let uninstall: (any SetupUninstallLane)?
    private var recoveryEndpoint: (any SetupRecoveryEndpoint)?
    private let status: (XPCPeerCredentials) -> SetupRetainedInvocationStatus
    private let statusV3: ((XPCPeerCredentials) -> SetupRetainedStatusProjection)?
    private let phaseStatus: ((XPCPeerCredentials) -> SetupPhaseStatus.Observation?)?
    private let serviceStatus: ((XPCPeerCredentials) -> [SetupServiceStatus.Observation]?)?
    private let check: () -> SetupAccountOwner.StatusLaneCheck
    private let touch: () -> Void
    private let helloRefused: (SetupProgressDiagnostics.HelloRefusal, (any Error)?) -> Void
    private let invalidate: () -> Void
    private var current = State.undecided
    private var endpoint: (any SetupNormalEndpoint)?
    private var statusInFlight = false
    private let now: () -> UInt64
    private var lastCheck: UInt64?
    /// Nanoseconds between store-backed installation checks on one status connection.
    static let checkInterval: UInt64 = 5_000_000_000

    /// Fixtures inject every capability. The native listener passes the accepted invocation guard, its slot and the shared owner.
    init(verify: @escaping () throws -> XPCPeerCredentials, select: @escaping (SetupConnectionSlots.Mode) -> Bool,
         openNormal: @escaping (_ close: @escaping @Sendable () -> Void) throws -> any SetupNormalEndpoint,
         status: @escaping (XPCPeerCredentials) -> SetupRetainedInvocationStatus,
         statusV3: ((XPCPeerCredentials) -> SetupRetainedStatusProjection)? = nil,
         phaseStatus: ((XPCPeerCredentials) -> SetupPhaseStatus.Observation?)? = nil,
         serviceStatus: ((XPCPeerCredentials) -> [SetupServiceStatus.Observation]?)? = nil,
         check: @escaping () -> SetupAccountOwner.StatusLaneCheck = { .verified }, touch: @escaping () -> Void = {},
         now: @escaping () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }, normalAllowed: @escaping () -> Bool = { true },
         openRecovery: ((_ close: @escaping @Sendable () -> Void) throws -> any SetupRecoveryEndpoint)? = nil,
         checkRecoveryOpening: @escaping () throws -> Void = {}, recoveryAllowed: @escaping () -> Bool = { false },
         onRecoveryHandshake: @escaping () -> Void = {},
         uninstall: (any SetupUninstallLane)? = nil,
         helloRefused: @escaping (SetupProgressDiagnostics.HelloRefusal, (any Error)?) -> Void = SetupProgressDiagnostics.helloRefused,
         invalidate: @escaping () -> Void) {
        self.helloRefused = helloRefused
        self.verify = verify; self.select = select; self.openNormal = openNormal; self.status = status; self.statusV3 = statusV3
        self.phaseStatus = phaseStatus; self.serviceStatus = serviceStatus
        self.openRecovery = openRecovery; self.checkRecoveryOpening = checkRecoveryOpening
        self.recoveryAllowed = recoveryAllowed; self.onRecoveryHandshake = onRecoveryHandshake
        self.uninstall = uninstall
        self.check = check; self.touch = touch; self.now = now; self.normalAllowed = normalAllowed; self.invalidate = invalidate
    }
    /// Runs the owner check when none ran on this connection or the last one is older than `checkInterval`.
    /// Only drift or closure refuses; a busy owner or a held admission reuses no store result and is retried next time.
    private func checkInstallation() -> Bool {
        let time = now()
        let due = lock.withLock { lastCheck.map { time &- $0 >= Self.checkInterval } ?? true }
        guard due else { return true }
        switch check() {
        case .refused: return false
        case .verified: lock.withLock { lastCheck = time }; return true
        case .pinned, .busy: return true
        }
    }
    var state: State { lock.withLock { current } }

    func close() {
        let closing = lock.withLock { () -> (Bool, (any SetupNormalEndpoint)?, (any SetupRecoveryEndpoint)?) in
            guard current != .closed else { return (false, nil, nil) }
            current = .closed
            defer { endpoint = nil; recoveryEndpoint = nil }
            return (true, endpoint, recoveryEndpoint)
        }
        guard closing.0 else { return }
        closing.1?.close(); closing.2?.close(); uninstall?.close()
        invalidate()
    }

    // MARK: Status lane

    /// Status calls never close a normal connection: the call alone is refused, and in-flight normal work continues.
    /// Every other refusal replies nil and closes the connection, like the rest of this interface.
    func retainedInvocationStatus(_ request: Data, reply: @escaping @Sendable (Data?) -> Void) {
        // The exported call stack proves the peer before any owner access.
        guard let peer = try? verify() else { close(); reply(nil); return }
        let state = lock.withLock { current }
        if state == .normal || state == .openingNormal || state == .recoveryOnly || state == .openingRecovery || state == .uninstallOnly { reply(nil); return }
        guard state == .undecided || state == .statusOnly, request.count <= SetupRetainedStatusWire.maximumRequestBytes else {
            close(); reply(nil); return
        }
        // Installation and configuration drift are checked when status is selected, then at most every
        // `checkInterval` on this connection, so repeated status calls cannot keep mutations waiting on the owner lock.
        let phase = try? SetupPhaseStatusWire.Request.decode(request)
        let service = phase == nil ? try? SetupServiceStatusWire.Request.decode(request) : nil
        let versioned = phase == nil && service == nil ? try? SetupRetainedStatusV3Wire.Request.decode(request) : nil
        guard checkInstallation(), phase == nil || phaseStatus != nil, service == nil || serviceStatus != nil,
              versioned == nil || statusV3 != nil else { close(); reply(nil); return }
        let admitted = lock.withLock { () -> Bool in
            guard !statusInFlight else { return false }
            switch current {
            case .undecided:
                guard select(.statusOnly) else { return false }
                current = .statusOnly
            case .statusOnly: break
            case .openingNormal, .normal, .openingRecovery, .recoveryOnly, .uninstallOnly, .closed: return false
            }
            statusInFlight = true
            return true
        }
        guard admitted else { close(); reply(nil); return }
        touch()
        defer { lock.withLock { statusInFlight = false }; touch() }
        do {
            let bytes: Data
            if let phase, let phaseStatus {
                bytes = try SetupPhaseStatusWire.reply(phase, phaseStatus(peer))
            } else if let service, let serviceStatus {
                bytes = try SetupServiceStatusWire.reply(service, serviceStatus(peer))
            } else if let versioned, let statusV3 {
                // Both versions share the installation check. The projection itself only reads published evidence.
                bytes = try SetupRetainedStatusV3Wire.reply(versioned, statusV3(peer))
            } else {
                bytes = try SetupRetainedStatusWire.reply(SetupRetainedStatusWire.Request.decode(request), status(peer))
            }
            // Recheck the same peer and connection lifetime before the reply leaves.
            guard (try? verify()) == peer, lock.withLock({ current == .statusOnly }) else { close(); reply(nil); return }
            reply(bytes)
        } catch { close(); reply(nil) }
    }

    // MARK: Recovery routing

    func recoveryHello(reply: @escaping @Sendable (UInt64) -> Void) {
        guard let peer = try? verify() else { close(); reply(0); return }
        let selected = lock.withLock { (current, recoveryEndpoint) }, state = selected.0
        if state == .recoveryOnly, selected.1 != nil { reply(AdministrativeSetupInterface.orphanRecoveryVersion); return }
        if state == .normal || state == .openingNormal || state == .openingRecovery || state == .uninstallOnly { reply(0); return }
        guard recoveryAllowed(), let openRecovery else { close(); reply(0); return }
        let decision = lock.withLock { () -> (Bool, (any SetupRecoveryEndpoint)?) in
            switch current {
            case .undecided:
                guard select(.recoveryOnly) else { return (false, nil) }
                current = .openingRecovery; return (true, nil)
            case .recoveryOnly: return (false, recoveryEndpoint)
            case .openingNormal, .normal, .openingRecovery, .statusOnly, .uninstallOnly, .closed: return (false, nil)
            }
        }
        if decision.1 != nil { reply(AdministrativeSetupInterface.orphanRecoveryVersion); return }
        guard decision.0 else { close(); reply(0); return }
        let opened: any SetupRecoveryEndpoint
        do { opened = try openRecovery({ [weak self] in self?.close() }) }
        catch { close(); reply(0); return }
        // The endpoint remains provisional until the full release check and live admission both succeed.
        do { try checkRecoveryOpening() }
        catch { opened.close(); close(); reply(0); return }
        guard recoveryAllowed(), (try? verify()) == peer else { opened.close(); close(); reply(0); return }
        let installed = lock.withLock {
            guard current == .openingRecovery else { return false }
            recoveryEndpoint = opened; current = .recoveryOnly; return true
        }
        guard installed else { opened.close(); close(); reply(0); return }
        onRecoveryHandshake()
        reply(AdministrativeSetupInterface.orphanRecoveryVersion)
    }
    private func recovery(_ forward: (any SetupRecoveryEndpoint) -> Void, refuse: () -> Void) {
        guard (try? verify()) != nil else { close(); refuse(); return }
        let selected = lock.withLock { (current, recoveryEndpoint) }
        if selected.0 == .normal || selected.0 == .openingNormal || selected.0 == .openingRecovery || selected.0 == .uninstallOnly {
            refuse(); return
        }
        guard selected.0 == .recoveryOnly, let endpoint = selected.1 else { close(); refuse(); return }
        forward(endpoint)
    }
    func startRecovery(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        recovery({ $0.start(request, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func recoveryProgress(_ request: Data, reply: @escaping @Sendable (Data?) -> Void) {
        recovery({ reply($0.progress(request)) }, refuse: { reply(nil) })
    }

    private func routeUninstall<Value>(_ action: (any SetupUninstallLane) throws -> Value, selectLane: Bool,
                                       failure: (SetupUninstallReplyError) -> Value, discard: (Value) -> Void = { _ in },
                                       operation: SetupUninstallDiagnostics.Operation? = nil,
                                       reply: (Value) -> Void) {
        var diagnostic = operation.map { SetupUninstallDiagnostics($0, stage: .routePeer) }
        let peer: XPCPeerCredentials
        do {
            peer = try verify()
        } catch {
            diagnostic?.failed(error, reply: .wrongPeer)
            defer { close() }
            reply(failure(.wrongPeer))
            return
        }
        diagnostic?.begin(.routeOwner)
        guard let uninstall else {
            diagnostic?.refused(.unavailable)
            reply(failure(.unavailable))
            return
        }
        diagnostic?.begin(.routeLane)
        let admitted = lock.withLock {
            if current == .uninstallOnly { return true }
            guard current == .undecided, selectLane, select(.uninstallOnly) else { return false }
            current = .uninstallOnly
            return true
        }
        guard admitted else {
            diagnostic?.refused(.unavailable)
            reply(failure(.unavailable))
            return
        }
        touch()
        defer { touch() }
        diagnostic?.begin(.routeDispatch)
        let result: Value
        do { result = try action(uninstall) }
        catch { result = failure(SetupUninstallReplyError(error)) }
        diagnostic?.begin(.routeReply)
        do {
            guard try verify() == peer else { throw XPCPeerPolicyError.wrongPeer }
        } catch {
            diagnostic?.failed(error, reply: .wrongPeer)
            defer { close() }
            discard(result)
            reply(failure(.wrongPeer))
            return
        }
        guard lock.withLock({ current == .uninstallOnly }) else {
            diagnostic?.refused(.unavailable)
            discard(result)
            reply(failure(.unavailable))
            return
        }
        diagnostic?.finishedStage()
        reply(result)
    }

    private func withUninstall(_ action: (any SetupUninstallLane) throws -> Data, selectLane: Bool,
                               operation: SetupUninstallDiagnostics.Operation? = nil,
                               reply: (Data) -> Void) {
        routeUninstall(action, selectLane: selectLane, failure: SetupUninstallWire.failure, operation: operation, reply: reply)
    }

    func uninstallBegin(_ authorization: Data, reply: @escaping @Sendable (Data) -> Void) {
        withUninstall({ try $0.begin(authorization: authorization) }, selectLane: false, operation: .begin, reply: reply)
    }

    func uninstallStatus(reply: @escaping @Sendable (Data) -> Void) {
        withUninstall({ try $0.status() }, selectLane: true, operation: .status, reply: reply)
    }

    func uninstallAdvance(reply: @escaping @Sendable (Data, FileHandle?) -> Void) {
        routeUninstall({ lane -> (Data, UninstallFinalizerHandoff.Armed?) in
            let armed = try lane.advance()
            let diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .response)
            do {
                let bytes = try SetupUninstallWire.finalizerProgress(armed.map { .ready($0.attempt) } ?? .pending)
                diagnostic.finishedStage()
                return (bytes, armed)
            } catch {
                armed?.discard()
                diagnostic.failed(error, reply: SetupUninstallReplyError(error))
                throw error
            }
        }, selectLane: false, failure: { (SetupUninstallWire.failure($0), nil) },
            discard: { $0.1?.discard() }, operation: .prepareFinalizer, reply: { result in
            guard let armed = result.1 else { reply(result.0, nil); return }
            let diagnostic = SetupUninstallDiagnostics(.prepareFinalizer, stage: .finalizerEndpoint)
            do {
                // Only duplicate after the caller and lane have been checked again by routeUninstall.
                let outgoing = try armed.takeReplyEndpoint()
                diagnostic.finishedStage()
                reply(result.0, outgoing)
            } catch {
                diagnostic.failed(error, reply: SetupUninstallReplyError(error))
                reply(SetupUninstallWire.failure(SetupUninstallReplyError(error)), nil)
            }
        })
    }

    // MARK: Normal routing

    /// A supported hello on an undecided connection is the only path that builds the mutation endpoint.
    /// Each refusal that closes the connection reports the check that failed.
    private func hello(_ forward: (any SetupNormalEndpoint) -> Void, refuse: () -> Void) {
        func refuseAndClose(_ refusal: SetupProgressDiagnostics.HelloRefusal, _ error: (any Error)? = nil) {
            helloRefused(refusal, error)
            close(); refuse()
        }
        // Prove the peer on the exported call stack before the owner is touched. The endpoint checks again per call.
        do { _ = try verify() } catch { refuseAndClose(.peerVerification, error); return }
        let state = lock.withLock { current }
        if state == .recoveryOnly || state == .openingRecovery || state == .uninstallOnly { refuse(); return }
        guard normalAllowed() else { refuseAndClose(.normalNotAllowed); return }
        let decision = lock.withLock { () -> (refusal: SetupProgressDiagnostics.HelloRefusal?, existing: (any SetupNormalEndpoint)?) in
            switch current {
            case .undecided:
                guard select(.normal) else { return (.slotNotAvailable, nil) }
                current = .openingNormal
                return (nil, nil)
            case .normal: return (endpoint == nil ? .connectionClosed : nil, endpoint)
            case .closed: return (.connectionClosed, nil)
            case .statusOnly, .openingNormal, .openingRecovery, .recoveryOnly, .uninstallOnly: return (.laneAlreadySelected, nil)
            }
        }
        if let existing = decision.existing { forward(existing); return }
        if let refusal = decision.refusal { refuseAndClose(refusal); return }
        let opened: any SetupNormalEndpoint
        do { opened = try openNormal({ [weak self] in self?.close() }) } catch { refuseAndClose(.endpointNotOpened, error); return }
        let refusal = lock.withLock { () -> SetupProgressDiagnostics.HelloRefusal? in
            guard current == .openingNormal else { return .closedDuringOpening }
            guard normalAllowed() else { return .normalStoppedDuringOpening }
            current = .normal; endpoint = opened
            return nil
        }
        if let refusal { opened.close(); refuseAndClose(refusal); return }
        forward(opened)
    }
    /// Every other normal selector requires the endpoint that only a successful normal hello can create.
    private func normal(_ forward: (any SetupNormalEndpoint) -> Void, refuse: () -> Void) {
        guard (try? verify()) != nil else { close(); refuse(); return }
        let state = lock.withLock { current }
        if state == .recoveryOnly || state == .openingRecovery || state == .uninstallOnly { refuse(); return }
        guard normalAllowed() else { close(); refuse(); return }
        let value = lock.withLock { current == .normal ? endpoint : nil }
        guard let value else { close(); refuse(); return }
        forward(value)
    }

    func setupRunHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ endpoint in
            guard let target = endpoint as? any SetupRunAdmissionXPCProtocol else { reply(0); return }
            target.setupRunHello(reply: reply)
        }, refuse: { reply(0) })
    }
    func offerSetupRun(_ request: Data, reply: @escaping @Sendable (Bool) -> Void) {
        normal({ endpoint in
            guard let target = endpoint as? any SetupRunAdmissionXPCProtocol else { reply(false); return }
            target.offerSetupRun(request, reply: reply)
        }, refuse: { reply(false) })
    }
    func admitSetupRun(_ authorization: Data, reply: @escaping @Sendable (Bool) -> Void) {
        normal({ endpoint in
            guard let target = endpoint as? any SetupRunAdmissionXPCProtocol else { reply(false); return }
            target.admitSetupRun(authorization, reply: reply)
        }, refuse: { reply(false) })
    }
    func setupRunResult(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ endpoint in
            guard let target = endpoint as? any SetupRunExecutionXPCProtocol else { reply(nil); return }
            target.setupRunResult(reply: reply)
        }, refuse: { reply(nil) })
    }
    func cancelSetupRun(reply: @escaping @Sendable (Bool) -> Void) {
        normal({ endpoint in
            guard let target = endpoint as? any SetupRunAdmissionXPCProtocol else { reply(false); return }
            target.cancelSetupRun(reply: reply)
        }, refuse: { reply(false) })
    }

    func retainedActivationHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ endpoint in
            guard let activation = endpoint as? any RetainedActivationSetupXPCProtocol else { reply(0); return }
            activation.retainedActivationHello(reply: reply)
        }, refuse: { reply(0) })
    }
    func retainedActivationProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ endpoint in
            guard let activation = endpoint as? any RetainedActivationSetupXPCProtocol else { reply(nil); return }
            activation.retainedActivationProgress(reply: reply)
        }, refuse: { reply(nil) })
    }
    func performRetainedActivation(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ endpoint in
            guard let activation = endpoint as? any RetainedActivationSetupXPCProtocol else { reply(nil); return }
            activation.performRetainedActivation(request, authorization: authorization, reply: reply)
        }, refuse: { reply(nil) })
    }

    func auditUpgradeHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.auditUpgradeHello(reply: reply) }, refuse: { reply(0) })
    }
    func auditUpgradeProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.auditUpgradeProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func performAuditUpgrade(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.performAuditUpgrade(expected, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func portableImportRecoveryHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.portableImportRecoveryHello(reply: reply) }, refuse: { reply(0) })
    }
    func portableImportRecovery(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.portableImportRecovery(reply: reply) }, refuse: { reply(nil) })
    }
    func portableImportHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.portableImportHello(reply: reply) }, refuse: { reply(0) })
    }
    func portableImportProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.portableImportProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func performPortableImport(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.performPortableImport(request, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func gatewaySettingsHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.gatewaySettingsHello(reply: reply) }, refuse: { reply(0) })
    }
    func gatewaySettingsProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.gatewaySettingsProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func retainGatewaySettings(_ expected: Data, selection: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.retainGatewaySettings(expected, selection: selection, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func resumeGatewaySettings(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.resumeGatewaySettings(expected, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func gatewayActivationHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.gatewayActivationHello(reply: reply) }, refuse: { reply(0) })
    }
    func gatewayActivationProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.gatewayActivationProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func activateGateway(_ expected: Data, settings: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.activateGateway(expected, settings: settings, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func gatewayHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.gatewayHello(reply: reply) }, refuse: { reply(0) })
    }
    func gatewayProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.gatewayProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func prepareGateway(_ expected: Data, choices: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.prepareGateway(expected, choices: choices, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func resumeGatewayJournal(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.resumeGatewayJournal(expected, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func activationHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.activationHello(reply: reply) }, refuse: { reply(0) })
    }
    func activationProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.activationProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func activateRuntime(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.activateRuntime(expected, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func runtimeHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.runtimeHello(reply: reply) }, refuse: { reply(0) })
    }
    func runtimeProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.runtimeProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func prepareRuntime(_ expected: Data, fileCustodyAccepted: Bool, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.prepareRuntime(expected, fileCustodyAccepted: fileCustodyAccepted, authorization: authorization, reply: reply) },
            refuse: { reply(nil) })
    }
    func hello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.hello(reply: reply) }, refuse: { reply(0) })
    }
    func serviceAccountsHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.serviceAccountsHello(reply: reply) }, refuse: { reply(0) })
    }
    func serviceAccountsProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.serviceAccountsProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func prepareServiceAccounts(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.prepareServiceAccounts(expected, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func enrollmentHello(reply: @escaping @Sendable (UInt64) -> Void) {
        hello({ $0.enrollmentHello(reply: reply) }, refuse: { reply(0) })
    }
    func accountEnrollmentProgress(reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.accountEnrollmentProgress(reply: reply) }, refuse: { reply(nil) })
    }
    func beginAccountEnrollment(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.beginAccountEnrollment(request, authorization: authorization, reply: reply) }, refuse: { reply(nil) })
    }
    func resumeAccountEnrollment(_ setupID: Data, expectedRevision: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.resumeAccountEnrollment(setupID, expectedRevision: expectedRevision, authorization: authorization, reply: reply) },
            refuse: { reply(nil) })
    }
    func accountStorageProgress(_ accountID: Data, reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.accountStorageProgress(accountID, reply: reply) }, refuse: { reply(nil) })
    }
    func resumeAccountStorage(_ accountID: Data, setupID: Data, expectedRevision: Data, authorization: Data,
                              reply: @escaping @Sendable (Data?) -> Void) {
        normal({ $0.resumeAccountStorage(accountID, setupID: setupID, expectedRevision: expectedRevision, authorization: authorization, reply: reply) },
            refuse: { reply(nil) })
    }
}
