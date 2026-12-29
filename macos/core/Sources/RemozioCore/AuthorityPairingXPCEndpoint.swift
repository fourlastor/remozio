import Darwin
import Foundation
import OSLog
import RemozioProtocol
import Security
import Synchronization

/// Local pairing setup only. This protocol carries no command decision or credential release.
@objc public protocol AuthorityPairingXPCProtocol {
    func pairingHello(reply: @escaping @Sendable (UInt64) -> Void)
    func pairingContext(reply: @escaping @Sendable (Data?) -> Void)
    func stagePairing(_ proposal: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func commitPairing(_ setupID: Data, confirmedDigest: Data, biometricProof: Data, authorization: Data,
                       reply: @escaping @Sendable (Data?) -> Void)
    func cancelPairing(reply: @escaping @Sendable (Bool) -> Void)
}

@objc public protocol AuthorityInstalledPairingXPCProtocol {
    @objc(pairingSetupHelloWithMaximumVersion:reply:)
    func pairingSetupHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64, Data?) -> Void)
    @objc(commitPairingWithDecisionProof:confirmedDigest:biometricProof:decisionProof:authorization:reply:)
    func commitPairingWithDecisionProof(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                       decisionProof: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    @objc(commitPairingWithResult:confirmedDigest:biometricProof:decisionProof:authorization:reply:)
    func commitPairingWithResult(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                 decisionProof: Data?, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    @objc(openPairingV2:rendezvousID:predecessor:reply:)
    func openInstalledPairingV2(_ label: String, rendezvousID: Data, predecessor: Data?, reply: @escaping @Sendable (Data?) -> Void)
    @objc(stagePairingV2:connectionID:authorization:reply:)
    func stageInstalledPairingV2(_ proposal: Data, connectionID: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
}

/// Optional management on the same authenticated app channel.
@objc public protocol AuthorityPairedPhoneXPCProtocol {
    func pairedPhoneHello(reply: @escaping @Sendable (UInt64) -> Void)
    func managePairedPhone(_ operation: UInt64, selection: Data, authorization: Data,
                           reply: @escaping @Sendable (Data?) -> Void)
}

@objc public protocol AuthorityVersionedPairedPhoneXPCProtocol: AuthorityPairedPhoneXPCProtocol {
    @objc(pairedPhoneHelloWithMaximumVersion:reply:)
    func pairedPhoneHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64) -> Void)
}

/// One signed app connection retains at most one uncommitted attempt. Disconnect discards only that attempt.
final class AuthorityPairingXPCEndpoint: NSObject, AuthorityPairingXPCProtocol, AuthorityVersionedPairedPhoneXPCProtocol, @unchecked Sendable {
    private let lock = NSRecursiveLock()
    private let access: AuthorityPairingSetupAccess
    private let budget: AuthorityXPCWorkBudget
    private let verify: () throws -> Void
    private let authorize: (Data) throws -> Void
    private let invalidate: () -> Void
    private let onHandshake: @Sendable () -> Void
    private struct WorkState {
        var ready = false, closed = false, busy = false
        var phoneManagementVersion: UInt64 = 0
        var commitResultNegotiated = false
        var attempt: PairingEnrollmentAttempt?
        var activity: ReleaseActivityToken?
        var stage: AuthorityMaintenancePairingAdmission.Stage?
        var currentOperation: UUID?, retiringStages: [UUID: [AuthorityMaintenancePairingAdmission.Stage]] = [:]
        var operations: [UUID: Bool] = [:]
        var replyingVersions: [UUID: AuthorityPairingSetupAccess.VersionAdmission] = [:]
    }
    private let state = Mutex(WorkState())
    private var ready: Bool { get { state.withLock { $0.ready } } set { state.withLock { $0.ready = newValue } } }
    private var closed: Bool { get { state.withLock { $0.closed } } set { state.withLock { $0.closed = newValue } } }
    private var busy: Bool { get { state.withLock { $0.busy } } set { state.withLock { $0.busy = newValue } } }
    private var attempt: PairingEnrollmentAttempt? { state.withLock { $0.attempt } }
    private var attemptActivity: ReleaseActivityToken? { state.withLock { $0.activity } }
    private final class Completion {
        let activity: ReleaseActivityToken?
        let finish: () -> Void
        let closed = Mutex(false)
        init(activity: ReleaseActivityToken?, finish: @escaping () -> Void) { self.activity = activity; self.finish = finish }
        func close() {
            guard closed.withLock({ if $0 { return false }; $0 = true; return true }) else { return }
            activity?.close(); finish()
        }
        deinit { close() }
    }
    private static let logger = Logger(subsystem: "dev.sebastiano.remozio.macos.authority", category: "pairing")

    /// The error's type and case only. Associated values can hold data that must not reach the log.
    static func reason(_ error: any Error) -> String {
        let mirror = Mirror(reflecting: error)
        let type = String(describing: Swift.type(of: error))
        guard mirror.displayStyle == .enum else { return type }
        return type + "." + (mirror.children.first?.label ?? String(describing: error))
    }

    private var expiryTimer: DispatchSourceTimer?
    private weak var owners: AuthorityMaintenancePairingOwners?
    private var rendezvous: AuthorityPairingRendezvous?
    private var v2Window: AuthorityPairingV2Window?
    private var v2Admission: AuthorityPairingSetupAccess.VersionAdmission?
    private var attemptAdmission: AuthorityPairingSetupAccess.VersionAdmission?

    convenience init(connection: NSXPCConnection, policy: XPCPeerPolicy, access: AuthorityPairingSetupAccess,
                     budget: AuthorityXPCWorkBudget, onHandshake: @escaping @Sendable () -> Void,
                     onClose: @escaping @Sendable () -> Void) throws {
        guard getuid() == 0, geteuid() == 0, policy.expectedUserID > 0 else { throw JournalLeaseError.rootRequired }
        _ = try policy.verifyCredentials(connection)
        let invocation = XPCInvocationGuard(connection: connection, policy: policy)
        try access.verifyCurrent()
        self.init(access: access, budget: budget, verify: { _ = try invocation.verifyInvocation() },
            authorize: { try SetupAdministratorAuthorization.validate(externalForm: $0, invocation: invocation) },
            invalidate: { [weak connection] in connection?.invalidate(); onClose() }, onHandshake: onHandshake)
    }
    // Logical endpoint controls cannot establish native administrator consent or Root identity.
    init(access: AuthorityPairingSetupAccess, budget: AuthorityXPCWorkBudget, verify: @escaping () throws -> Void,
         authorize: @escaping (Data) throws -> Void, invalidate: @escaping () -> Void,
         onHandshake: @escaping @Sendable () -> Void = {}) {
        self.access = access; self.budget = budget; self.verify = verify; self.authorize = authorize
        self.invalidate = invalidate; self.onHandshake = onHandshake
    }
    deinit { expiryTimer?.cancel(); v2Window?.close(); attemptActivity?.close() }
    /// Samples actual ownership without waiting for the operation lock or mutating the pairing lifetime.
    func maintenancePairingWork() throws -> AuthorityMaintenancePairingWork {
        try state.withLock {
            guard !$0.closed else { throw AuthorityPairingSetupError.unavailable }
            return .init(ready: $0.ready, stagedAttempts: $0.attempt == nil ? 0 : 1,
                activityOwners: ($0.activity == nil ? 0 : 1) + $0.operations.values.filter { $0 }.count,
                operationActive: $0.busy || !$0.operations.isEmpty)
        }
    }
    func attachInstalledPairing(to owners: AuthorityMaintenancePairingOwners) { self.owners = owners }

    func requireMaintenanceAdmission(_ admission: AuthorityMaintenancePairingAdmission) throws {
        guard access.maintenanceAdmission === admission else { throw RuntimePreparationError.changedScope }
    }
    /// A closed endpoint remains work until its real reply and activity owners settle.
    func retainedMaintenancePairingWork() -> AuthorityMaintenancePairingWork? {
        state.withLock {
            if $0.closed && $0.operations.isEmpty && $0.stage == nil && $0.activity == nil { return nil }
            return .init(ready: $0.ready && !$0.closed, stagedAttempts: $0.attempt == nil ? 0 : 1,
                activityOwners: ($0.activity == nil ? 0 : 1) + $0.operations.values.filter { $0 }.count,
                operationActive: $0.busy || !$0.operations.isEmpty)
        }
    }
    func close() {
        let notify = lock.withLock {
            guard !closed else { return false }
            closed = true; ready = false; closeV2Window(); clearAttempt(); return true
        }
        if notify { invalidate() }
    }
    func pairingHello(reply: @escaping @Sendable (UInt64) -> Void) {
        do {
            let completed = try work(handshake: true) { try access.requirePairingOpen(); ready = true }
            defer { completed.completion.close() }
            onHandshake(); send { reply(1) }
        } catch { close(); reply(0) }
    }
    func pairingContext(reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) { try access.context() }
    }
    func pairedPhoneHello(reply: @escaping @Sendable (UInt64) -> Void) {
        replyWithPhoneManagementVersion(1, reply: reply)
    }
    func pairedPhoneHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64) -> Void) {
        // Versions above 2 require the installed pairing owners.
        let version = min(maximumVersion, owners == nil ? 2 : AuthorityPairingCommitReply.capabilityVersion)
        replyWithPhoneManagementVersion(version, reply: reply)
    }
    private func replyWithPhoneManagementVersion(_ version: UInt64, reply: (UInt64) -> Void) {
        do {
            let completed = try work {
                if version > 0 {
                    state.withLock {
                        $0.phoneManagementVersion = version
                        $0.commitResultNegotiated = false
                    }
                }
            }
            defer { completed.completion.close() }
            send { reply(version) }
        } catch { close(); reply(0) }
    }
    func managePairedPhone(_ operation: UInt64, selection: Data, authorization: Data,
                           reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) {
            guard state.withLock({ $0.phoneManagementVersion > 0 }), let operation = PairedPhoneOperation(rawValue: operation) else {
                throw AuthorityPairingSetupError.unavailable
            }
            switch operation {
            case .list:
                guard selection.isEmpty, authorization.isEmpty else { throw AuthorityPairingSetupError.unavailable }
                return try access.pairedPhones().encode()
            case .listForRePair:
                guard selection.isEmpty, authorization.isEmpty else { throw AuthorityPairingSetupError.unavailable }
                return try access.pairedPhones(includeRePair: true).encode(includeRePair: true)
            case .listWithRepairNotices:
                guard state.withLock({ $0.phoneManagementVersion >= 4 }), selection.isEmpty, authorization.isEmpty else {
                    throw AuthorityPairingSetupError.unavailable
                }
                return try access.pairedPhones(includeRePair: true, includeRepairNotices: true)
                    .encode(includeRePair: true, includeRepairNotices: true)
            case .listWithRePairRestrictions:
                guard state.withLock({ $0.phoneManagementVersion >= 5 }), selection.isEmpty, authorization.isEmpty else {
                    throw AuthorityPairingSetupError.unavailable
                }
                return try access.pairedPhones(includeRePair: true, includeRepairNotices: true, includeRePairRestrictions: true)
                    .encode(includeRePair: true, includeRepairNotices: true, includeRePairRestrictions: true)
            case .validateRePair:
                guard authorization.isEmpty else { throw AuthorityPairingSetupError.unavailable }
                return try Data([access.canRePair(.decode(selection)) ? 1 : 0])
            case .status:
                guard authorization.isEmpty else { throw AuthorityPairingSetupError.unavailable }
                return try Data([UInt8(access.revocationStatus(.decode(selection)).rawValue)])
            case .revoke:
                guard attempt == nil, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AuthorityPairingSetupError.unavailable
                }
                let selection = try PairedPhoneSelection.decode(selection)
                try authorize(authorization)
                return try withPhoneMutationAdmission {
                    let status = try access.revokePhone(selection, authorize: { [authorize] in try authorize(authorization) })
                    return Data([UInt8(status.rawValue)])
                }
            case .listExpiredRePairs:
                guard selection.isEmpty, authorization.isEmpty else { throw AuthorityPairingSetupError.unavailable }
                return try access.expiredRePairs().encode()
            case .discardExpiredRePair:
                guard attempt == nil, selection.count == 48,
                      authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                    throw AuthorityPairingSetupError.invalidConfirmation
                }
                try authorize(authorization)
                return try withPhoneMutationAdmission {
                    try access.discardExpiredRePair(setupID: Data(selection.prefix(16)), digest: Data(selection.suffix(32)),
                                                   authorize: { [authorize] in try authorize(authorization) })
                    return Data([1])
                }
            }
        }
    }
    private func withPhoneMutationAdmission(_ body: () throws -> Data) throws -> Data {
        let stage = try access.maintenanceAdmission.reserveStage()
        defer { stage.close() }
        let replyStage = try stage.retained()
        state.withLock { state in
            if let id = state.currentOperation { state.retiringStages[id, default: []].append(replyStage) }
        }
        return try body()
    }

    // Exercise v2 through the logical owner. The installed XPC protocol still negotiates v1.
    func pairingSetupHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        do {
            let completed = try work { () -> (UInt64, Data?) in
                try access.requirePairingOpen()
                guard maximumVersion >= 1, let owners else { return (0, nil) }
                guard access.requiresInstalledV2 else {
                    guard !access.requiresDecisionProof else { return (0, nil) }
                    negotiateCommitResult()
                    return (1, nil)
                }
                let version: UInt64 = if access.requiresDecisionProof { access.usesLAN ? 5 : 4 }
                    else { access.usesLAN ? 3 : 2 }
                guard maximumVersion >= version, rendezvous == nil, v2Window == nil, attempt == nil else { return (0, nil) }
                let scope = access.usesLAN ? access.chooseLANScope() : nil
                guard !access.usesLAN || scope != nil else { return (AuthorityPairingSetupHelloReply.unavailableInterface, nil) }
                let pending = AuthorityPairingRendezvous(revision: access.activationRevision, lanScope: scope)
                owners.register(pending)
                rendezvous = pending
                negotiateCommitResult()
                return (version, pending.id)
            }
            defer { completed.completion.close() }
            send { reply(completed.value.0, completed.value.1) }
        } catch { close(); reply(0, nil) }
    }

    private func negotiateCommitResult() {
        state.withLock { $0.commitResultNegotiated = $0.phoneManagementVersion == AuthorityPairingCommitReply.capabilityVersion }
    }

    func openInstalledPairingV2(_ label: String, rendezvousID: Data, predecessor: Data?,
                                reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) {
            guard let rendezvous, rendezvous.id == rendezvousID, v2Window == nil, attempt == nil else { return nil }
            var opened = false
            defer { if !opened { retireRendezvous() } }
            let selection = try predecessor.map(PairedPhoneSelection.decode)
            guard try rendezvous.admitOpening(revision: access.activationRevision, {
                try access.requestV2Activation(revision: access.activationRevision, compositionReady: true) == .active
            }) else { return nil }
            let invitation = try openV2Window(label: label, predecessor: selection, publish: rendezvous.publishWindow)
            opened = true
            return invitation
        }
    }

    func stageInstalledPairingV2(_ proposal: Data, connectionID: Data, authorization: Data,
                                 reply: @escaping @Sendable (Data?) -> Void) {
        guard let connection = try? AuthorityPairingProofWire.identifier(connectionID) else {
            close(); reply(nil); return
        }
        stagePairingV2(proposal, connection: connection, authorization: authorization, reply: reply)
    }

    func openPairingV2(label: String, predecessor: PairedPhoneSelection?, reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) {
            guard owners == nil else { throw AuthorityPairingSetupError.unavailable }
            return try openV2Window(label: label, predecessor: predecessor)
        }
    }

    private func openV2Window(label: String, predecessor: PairedPhoneSelection?, publish: () -> Bool = { true }) throws -> Data {
        guard attempt == nil, v2Window == nil else { throw AuthorityPairingSetupError.unavailable }
        let admission = try access.admitPairingVersion(.v2)
        retainVersionForReply(admission)
        let window = try access.openV2Window(label: label, predecessor: predecessor)
        let bytes = try access.exportV2Window(window)
        guard publish() else { window.close(); throw AuthorityPairingSetupError.unavailable }
        v2Window = window
        v2Admission = admission
        startExpiryTimer()
        return bytes
    }

    func ownsProofWindow(_ id: Data) -> Bool {
        lock.withLock { !closed && ready && v2Window?.id == id && v2Admission != nil }
    }

    /// Bind an authenticated proof link to this app endpoint's live v2 window.
    func proofReservations(windowID: Data, link: AuthorityPairingProofLink) throws -> AuthorityPairingProofReservations {
        let window = try lock.withLock {
            guard !closed, ready, let v2Window, v2Window.id == windowID, v2Admission != nil,
                  rendezvous?.permitsBinding(link: link) != false else {
                throw AuthorityPairingSetupError.unavailable
            }
            return v2Window
        }
        let reservations = try access.proofReservations(for: window, link: link)
        let current = lock.withLock { !closed && ready && v2Window === window && v2Admission != nil }
        guard current else {
            reservations.retire()
            throw AuthorityPairingSetupError.unavailable
        }
        return reservations
    }

    func reservePairingV2(_ proof: PairingSetupV2Proof) throws {
        let completed = try work {
            guard let v2Window, let v2Admission else { throw AuthorityPairingSetupError.unavailable }
            retainVersionForReply(v2Admission)
            try access.reserveV2(v2Window, proof: proof)
        }
        completed.completion.close()
    }

    func disconnectPairingV2(_ connection: UUID) {
        lock.withLock {
            if v2Window?.disconnected(connection) == true { clearV2Admission() }
        }
    }

    func stagePairingV2(_ proposal: Data, connection: UUID, authorization: Data,
                        reply: @escaping @Sendable (Data?) -> Void) {
        stagePairing(proposal, connection: connection, authorization: authorization, reply: reply)
    }

    func stagePairing(_ proposal: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        stagePairing(proposal, connection: nil, authorization: authorization, reply: reply)
    }

    private func stagePairing(_ proposal: Data, connection: UUID?, authorization: Data,
                              reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) {
            guard proposal.count <= 132_000,
                  authorization.count == MemoryLayout<AuthorizationExternalForm>.size else { throw AuthorityPairingSetupError.unavailable }
            let admission: AuthorityPairingSetupAccess.VersionAdmission
            if connection == nil {
                do { admission = try access.admitPairingVersion(.legacy) }
                catch AuthorityPairingSetupAccess.LegacyAdmissionError.disabled {
                    _ = try AuthorityPairingSetupAccess.decodeLegacyProposal(proposal)
                    return nil
                }
                guard v2Window == nil, attempt == nil else { throw AuthorityPairingSetupError.unavailable }
            } else {
                guard attempt == nil, v2Window != nil, let v2Admission else { throw AuthorityPairingSetupError.unavailable }
                admission = v2Admission
            }
            retainVersionForReply(admission)
            try authorize(authorization)
            let stage = try access.maintenanceAdmission.reserveStage()
            let activity: ReleaseActivityToken?
            do { activity = try access.acquireReleaseActivity() } catch { stage.close(); throw error }
            var transferred = false
            defer { if !transferred { activity?.close(); stage.close() } }
            let replyStage = try stage.retained()
            state.withLock { s in if let id = s.currentOperation { s.retiringStages[id, default: []].append(replyStage) } }
            let recheck = { [authorize] in try authorize(authorization) }
            let staged: PairingEnrollmentAttempt
            if let v2Window, let connection {
                staged = try access.stageV2(v2Window, connection: connection, proposalBytes: proposal, authorize: recheck)
            } else {
                staged = try access.stage(proposal, authorize: recheck)
            }
            let bytes = try staged.transcript.encode()
            try state.withLock {
                guard !$0.closed else { throw AuthorityPairingSetupError.unavailable }
                $0.attempt = staged; $0.activity = activity; $0.stage = stage
            }; transferred = true
            attemptAdmission = admission
            startExpiryTimer()
            return bytes
        }
    }
    func commitPairing(_ setupID: Data, confirmedDigest: Data, biometricProof: Data, authorization: Data,
                       reply: @escaping @Sendable (Data?) -> Void) {
        commitPairing(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof, decisionProof: nil,
                      authorization: authorization, reply: reply)
    }
    func commitPairingWithDecisionProof(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                       decisionProof: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        commitPairing(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof, decisionProof: decisionProof,
                      authorization: authorization, reply: reply)
    }
    func commitPairingWithResult(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                 decisionProof: Data?, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        commitPairing(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof, decisionProof: decisionProof,
                      authorization: authorization, usesResult: true, reply: reply)
    }
    private func commitPairing(_ setupID: Data, confirmedDigest: Data, biometricProof: Data, decisionProof: Data?,
                               authorization: Data, usesResult: Bool = false, reply: @escaping @Sendable (Data?) -> Void) {
        respond(reply) {
            guard (!usesResult || state.withLock { $0.commitResultNegotiated }),
                  let pending = attempt, authorization.count == MemoryLayout<AuthorizationExternalForm>.size else {
                throw AuthorityPairingSetupError.unavailable
            }
            // Consume the one attempt while the operation lock excludes another commit.
            clearAttempt()
            defer { closeV2Window() }
            if usesResult, try access.isFirstCommitExpiredBeforeWrite(pending, setupID: setupID,
                confirmedDigest: confirmedDigest, biometricProof: biometricProof, decisionProof: decisionProof, window: v2Window) {
                try authorize(authorization)
                return AuthorityPairingCommitReply.expired(setupID: setupID, digest: confirmedDigest).encode()
            }
            let receipt = try access.commit(pending, setupID: setupID, confirmedDigest: confirmedDigest, proof: biometricProof,
                decisionProof: decisionProof, window: v2Window, authorize: { [authorize] in try authorize(authorization) })
            return usesResult ? AuthorityPairingCommitReply.receipt(receipt).encode() : receipt
        }
    }
    func cancelPairing(reply: @escaping @Sendable (Bool) -> Void) {
        do {
            let completed = try work { closeV2Window(); clearAttempt() }
            defer { completed.completion.close() }
            send { reply(true) }
        }
        catch { close(); reply(false) }
    }
    private func respond(_ reply: @escaping @Sendable (Data?) -> Void, operation: StaticString = #function,
                         _ body: () throws -> Data?) {
        do {
            let completed = try work(body)
            defer { completed.completion.close() }
            send { reply(completed.value) }
        }
        catch {
            // The reply carries no reason, so this line is the only record of why Root refused.
            Self.logger.error("pairing_refused operation=\(String(describing: operation), privacy: .public) reason=\(Self.reason(error), privacy: .public)")
            close(); reply(nil)
        }
    }
    private func work<T>(handshake: Bool = false, _ body: () throws -> T) throws -> (value: T, completion: Completion) {
        // Native checks stay on the original exported invocation stack.
        try verify()
        return try lock.withLock {
            guard !closed, !busy, ready != handshake, budget.acquire() else { throw AuthorityPairingSetupError.unavailable }
            let id = UUID()
            state.withLock { $0.busy = true; $0.currentOperation = id; $0.operations[id] = false }
            var completion: Completion?, transferred = false
            defer {
                state.withLock { $0.busy = false; $0.currentOperation = nil }; budget.release()
                if !transferred {
                    if let completion { completion.close() }
                    else { _ = state.withLock { $0.operations.removeValue(forKey: id) } }
                }
            }
            let activity = try access.acquireReleaseActivity()
            state.withLock { $0.operations[id] = activity != nil }
            let owned = Completion(activity: activity) { [self] in
                let stages = state.withLock { $0.retiringStages.removeValue(forKey: id) }; stages?.forEach { $0.close() }
                let admission = state.withLock { state in
                    state.operations.removeValue(forKey: id)
                    return state.replyingVersions.removeValue(forKey: id)
                }
                withExtendedLifetime(admission) {}
            }
            completion = owned
            try access.verifyCurrent()
            let value = try body()
            try activity?.validate()
            transferred = true
            return (value, owned)
        }
    }
    private func retainVersionForReply(_ admission: AuthorityPairingSetupAccess.VersionAdmission) {
        state.withLock {
            if let operation = $0.currentOperation { $0.replyingVersions[operation] = admission }
        }
    }
    private func retireRendezvous() {
        guard let rendezvous else { return }
        if let owners { owners.retire(rendezvous) }
        else { rendezvous.retire() }
        self.rendezvous = nil
    }

    private func closeV2Window() {
        retireRendezvous()
        v2Window?.close()
        clearV2Admission()
    }
    private func clearV2Admission() {
        if let v2Admission { retainVersionForReply(v2Admission) }
        v2Admission = nil
    }
    private func clearAttempt() {
        if let attemptAdmission { retainVersionForReply(attemptAdmission) }
        expiryTimer?.cancel(); expiryTimer = nil
        let stage = state.withLock { s -> AuthorityMaintenancePairingAdmission.Stage? in
            s.attempt = nil; guard let stage = s.stage else { return nil }; s.stage = nil
            if let id = s.currentOperation { s.retiringStages[id, default: []].append(stage); return nil }; return stage
        }
        attemptActivity?.close()
        state.withLock { $0.activity = nil }; stage?.close()
        attemptAdmission = nil
    }
    private func startExpiryTimer() {
        guard expiryTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        // Recheck the continuous authority clock after wake instead of extending setup by sleep duration.
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(100))
        timer.setEventHandler { [weak self] in self?.expireStagedIfNeeded() }
        expiryTimer = timer; timer.resume()
    }
    func expireStagedIfNeeded() {
        lock.withLock {
            guard !closed, !busy else { return }
            do {
                // The attempt goes first: a replacement must record its expiry, and its window ends with it.
                if let attempt, try access.isExpired(attempt) { closeV2Window(); clearAttempt(); return }
                if let v2Window { try access.expireV2WindowIfDue(v2Window) }
            } catch {
                Self.logger.notice("pairing_attempt_dropped reason=\(Self.reason(error), privacy: .public)")
                closeV2Window()
                clearAttempt()
            }
        }
    }

    private func send(_ reply: () -> Void) { lock.withLock { if !closed { reply() } } }
}

/// Existing presence selectors keep version 1. Pairing has an independent version handshake on the signed app channel.
@objc public protocol AuthorityAppXPCProtocol: AuthorityPresenceXPCProtocol, AuthorityPairingXPCProtocol, AuthorityVersionedPairedPhoneXPCProtocol, AuthorityInstalledPairingXPCProtocol, AuthorityPushRelayXPCProtocol {}

final class AuthorityAppXPCEndpoint: NSObject, AuthorityAppXPCProtocol, @unchecked Sendable {
    let presence: AuthorityPresenceXPCEndpoint
    let pairing: AuthorityPairingXPCEndpoint
    let pushRelay: PushRelayControlEndpoint?
    init(presence: AuthorityPresenceXPCEndpoint, pairing: AuthorityPairingXPCEndpoint, pushRelay: PushRelayControlEndpoint? = nil) {
        self.presence = presence; self.pairing = pairing; self.pushRelay = pushRelay
    }
    func pushRelayControl(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) {
        guard let pushRelay else {
            PushRelaySettingsDiagnostic.authorityEndpointUnavailable.record()
            reply(nil)
            return
        }
        pushRelay.pushRelayControl(payload, reply: reply)
    }
    func hello(reply: @escaping @Sendable (UInt64) -> Void) { presence.hello(reply: reply) }
    func current(reply: @escaping @Sendable (Data?) -> Void) { presence.current(reply: reply) }
    func publish(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) { presence.publish(payload, reply: reply) }
    func setMode(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) { presence.setMode(payload, reply: reply) }
    func cancelRequest(_ payload: Data, reply: @escaping @Sendable (Data?) -> Void) { presence.cancelRequest(payload, reply: reply) }
    func pairingHello(reply: @escaping @Sendable (UInt64) -> Void) { pairing.pairingHello(reply: reply) }
    func pairingContext(reply: @escaping @Sendable (Data?) -> Void) { pairing.pairingContext(reply: reply) }
    func pairedPhoneHello(reply: @escaping @Sendable (UInt64) -> Void) { pairing.pairedPhoneHello(reply: reply) }
    func pairedPhoneHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64) -> Void) {
        pairing.pairedPhoneHello(maximumVersion: maximumVersion, reply: reply)
    }
    func managePairedPhone(_ operation: UInt64, selection: Data, authorization: Data,
                           reply: @escaping @Sendable (Data?) -> Void) {
        pairing.managePairedPhone(operation, selection: selection, authorization: authorization, reply: reply)
    }
    func stagePairing(_ proposal: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        pairing.stagePairing(proposal, authorization: authorization, reply: reply)
    }
    func commitPairing(_ setupID: Data, confirmedDigest: Data, biometricProof: Data, authorization: Data,
                       reply: @escaping @Sendable (Data?) -> Void) {
        pairing.commitPairing(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof, authorization: authorization, reply: reply)
    }
    func commitPairingWithDecisionProof(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                       decisionProof: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        pairing.commitPairingWithDecisionProof(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof,
                                               decisionProof: decisionProof, authorization: authorization, reply: reply)
    }
    func commitPairingWithResult(_ setupID: Data, confirmedDigest: Data, biometricProof: Data,
                                 decisionProof: Data?, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
        pairing.commitPairingWithResult(setupID, confirmedDigest: confirmedDigest, biometricProof: biometricProof,
                                        decisionProof: decisionProof, authorization: authorization, reply: reply)
    }
    func pairingSetupHello(maximumVersion: UInt64, reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        pairing.pairingSetupHello(maximumVersion: maximumVersion, reply: reply)
    }
    func openInstalledPairingV2(_ label: String, rendezvousID: Data, predecessor: Data?,
                                reply: @escaping @Sendable (Data?) -> Void) {
        pairing.openInstalledPairingV2(label, rendezvousID: rendezvousID, predecessor: predecessor, reply: reply)
    }
    func stageInstalledPairingV2(_ proposal: Data, connectionID: Data, authorization: Data,
                                 reply: @escaping @Sendable (Data?) -> Void) {
        pairing.stageInstalledPairingV2(proposal, connectionID: connectionID, authorization: authorization, reply: reply)
    }
    func cancelPairing(reply: @escaping @Sendable (Bool) -> Void) { pairing.cancelPairing(reply: reply) }
}
