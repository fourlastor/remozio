import Foundation
import OSLog
import RemozioProtocol

/// The local app selects this lane through a peer-checked Setup connection.
@objc public protocol SetupUninstallXPCProtocol {
    func uninstallBegin(_ authorization: Data, reply: @escaping @Sendable (Data) -> Void)
    func uninstallStatus(reply: @escaping @Sendable (Data) -> Void)
    func uninstallAdvance(reply: @escaping @Sendable (Data, FileHandle?) -> Void)
}

public enum SetupUninstallReplyError: UInt64, Error {
    case activityTimedOut = 0
    case previewChanged = 1
    case wrongPeer = 2
    case authorizationDenied = 3
    case invalidRequest = 5
    case alreadyStarted = 6
    case unavailable = 7
    case fullDiskAccessDenied = 8
    case fullDiskAccessIndeterminate = 9
    case fullDiskAccessProbeUnavailable = 10
    case shortcutConflict = 11
    case removalCommitted = 12
    case uninstallRecoveryRequired = 13

    /// Decode the bounded failure payload from an authenticated Setup reply.
    public static func decode(_ bytes: Data) throws -> Self {
        try SetupUninstallWire.decodeFailure(bytes)
    }

    init(_ error: any Error) {
        switch error {
        case UninstallDrainError.activityTimedOut: self = .activityTimedOut
        case UninstallDrainError.stalePreview: self = .previewChanged
        case UninstallDrainError.wrongPeer, XPCPeerPolicyError.wrongPeer, XPCPeerPolicyError.wrongConnection:
            self = .wrongPeer
        case SetupAdministratorAuthorizationError.invalidExternalForm:
            self = .invalidRequest
        case UninstallDrainError.authorizationRequired, is SetupAdministratorAuthorizationError:
            self = .authorizationDenied
        case AdministrativeSetupChannelError.invalidMessage, is CBORError: self = .invalidRequest
        case UninstallDrainError.alreadyStarted: self = .alreadyStarted
        case UninstallDrainError.removalCommitted: self = .removalCommitted
        case UninstallRemovalPermission.fullDiskAccessDenied: self = .fullDiskAccessDenied
        case UninstallRemovalPermission.fullDiskAccessIndeterminate: self = .fullDiskAccessIndeterminate
        case UninstallRemovalPermission.fullDiskAccessProbeUnavailable: self = .fullDiskAccessProbeUnavailable
        case PackageBootstrapError.shortcutConflict: self = .shortcutConflict
        case PackageBootstrapError.uninstallRecoveryRequired: self = .uninstallRecoveryRequired
        default: self = .unavailable
        }
    }
}

struct SetupUninstallDiagnostics {
    enum Operation: String {
        case begin, status, drain
        case prepareFinalizer = "prepare_finalizer"
    }

    enum Stage: String {
        case connection, console, preview, response, client
        case connectionLock = "connection_lock"
        case ownerLock = "owner_lock"
        case sessionPoll = "session_poll"
        case routePeer = "route_peer"
        case routeOwner = "route_owner"
        case routeLane = "route_lane"
        case routeDispatch = "route_dispatch"
        case routeReply = "route_reply"
        case verifyHost = "verify_host"
        case hostConfiguration = "host_configuration"
        case hostTreeWalk = "host_tree_walk"
        case hostSignedRelease = "host_signed_release"
        case hostExecutable = "host_executable"
        case openCoordinator = "open_coordinator"
        case readDrain = "read_drain"
        case operatorIdentity = "operator_identity"
        case authorization
        case fullDiskAccess = "full_disk_access"
        case operatorRecheck = "operator_recheck"
        case acquireAdmission = "acquire_admission"
        case validateDrain = "validate_drain"
        case publishDrain = "publish_drain"
        case fallbackHost = "fallback_host"
        case fallbackOperator = "fallback_operator"
        case fallbackFence = "fallback_fence"
        case finalizerQuiescence = "finalizer_quiescence"
        case commitRemoval = "commit_removal"
        case effectPlan = "effect_plan"
        case effectIntent = "effect_intent"
        case effectInspect = "effect_inspect"
        case effectPerform = "effect_perform"
        case effectVerify = "effect_verify"
        case effectCompletion = "effect_completion"
        case finalizerArm = "finalizer_arm"
        case finalizerEndpoint = "finalizer_endpoint"
        case clientAuthorization = "client_authorization"
        case clientRequest = "client_request"
        case clientReply = "client_reply"
        case clientHandoff = "client_handoff"
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "uninstall-lane")
    private let operation: Operation
    private let started = DispatchTime.now()
    private var stageStarted = DispatchTime.now()
    private var stage: Stage

    init(_ operation: Operation, stage: Stage) {
        self.operation = operation
        self.stage = stage
    }

    mutating func begin(_ next: Stage) {
        finishedStage()
        stage = next
        stageStarted = .now()
    }

    func finishedStage() {
        let duration = elapsed(since: stageStarted)
        Self.logger.notice("uninstall_lane_phase operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) elapsed_ms=\(duration, privacy: .public)")
    }

    static func recordStatus(_ status: UninstallDrainStatus, operation: Operation) {
        logger.notice("uninstall_lane_status operation=\(operation.rawValue, privacy: .public) status_code=\(status.rawValue, privacy: .public)")
    }

    static func recordPreviewPhase(_ stage: PackageBootstrap.FailureStage, started: DispatchTime) {
        let elapsed = (DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds) / 1_000_000
        logger.notice("uninstall_preview_phase stage=\(stage.rawValue, privacy: .public) elapsed_ms=\(elapsed, privacy: .public)")
    }

    static func recordReleaseReuseScope(_ caller: String, opened: Bool, fresh: Bool, openScopes: Int) {
        logger.notice("uninstall_release_reuse event=\(opened ? "scope_open" : "scope_close", privacy: .public) caller=\(caller, privacy: .public) fresh=\(fresh, privacy: .public) open_scopes=\(openScopes, privacy: .public)")
    }

    static func recordReleaseReuseLookup(miss: String?, openScopes: Int) {
        logger.notice("uninstall_release_reuse event=lookup result=\(miss == nil ? "hit" : "miss", privacy: .public) reason=\(miss ?? "none", privacy: .public) open_scopes=\(openScopes, privacy: .public)")
    }

    static func recordReleaseReuseStore(stored: Bool) {
        logger.notice("uninstall_release_reuse event=store stored=\(stored, privacy: .public)")
    }

    static func recordClientBeginSend() {
        logger.notice("uninstall_ui event=begin_send")
    }

    static func recordEffect(_ effect: UninstallRemovalPlan.Effect, index: Int) {
        logger.notice("uninstall_lane_effect effect=\(effectName(effect), privacy: .public) effect_index=\(index, privacy: .public)")
    }

    static func effectName(_ effect: UninstallRemovalPlan.Effect) -> String {
        switch effect {
        case .stopJob: "stop_job"
        case .retireDomain: "retire_domain"
        case .verifyServiceProcesses: "verify_service_processes"
        case .deleteUser: "delete_user"
        case .deleteGroup: "delete_group"
        case .removePlist: "remove_plist"
        case .forgetReceipt: "forget_receipt"
        case .unregisterSetup: "unregister_setup"
        case .removeProtectedFiles: "remove_protected_files"
        }
    }

    func failed(_ error: any Error, reply: SetupUninstallReplyError?, fallback: Bool = false) {
        let event = fallback ? "uninstall_lane_fallback" : "uninstall_lane_failed"
        let fields = Self.errorFields(error)
        let code = reply.map { String($0.rawValue) } ?? "none"
        let duration = elapsed(since: stageStarted)
        let total = elapsed(since: started)
        Self.logger.error("\(event, privacy: .public) operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) \(fields, privacy: .public) reply=\(code, privacy: .public) elapsed_ms=\(duration, privacy: .public) total_ms=\(total, privacy: .public)")
    }

    func refused(_ reply: SetupUninstallReplyError) {
        let total = elapsed(since: started)
        Self.logger.error("uninstall_lane_refused operation=\(operation.rawValue, privacy: .public) stage=\(stage.rawValue, privacy: .public) reply=\(reply.rawValue, privacy: .public) total_ms=\(total, privacy: .public)")
    }

    static func finalizerFailure(_ step: UninstallFinalizerEntry.Step, _ error: any Error) -> String {
        "uninstall_finalizer_failed step=\(step.rawValue) \(errorFields(error))"
    }

    static func recordFinalizerFailure(_ message: String) {
        logger.error("\(message, privacy: .public)")
    }

    static func errorFields(_ error: any Error) -> String {
        let type = String(describing: Swift.type(of: error))
        let safeType = !type.isEmpty && type.utf8.count <= 80 && type.utf8.allSatisfy {
            (65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 95
        }
        let fields = "error_type=\(safeType ? type : "unknown")"
        // These errors have no associated values, so a case name cannot carry private data.
        if error is UninstallDrainError || error is UninstallPreviewError || error is RuntimeActivationError
            || error is UninstallFinalizerExecution.Failure {
            let name = String(describing: error).map { $0.isUppercase ? "_" + $0.lowercased() : String($0) }.joined()
            return fields + " error_case=" + name
        }
        if case AdministrativeSetupChannelError.timedOut = error { return fields + " error_case=timed_out" }
        if case AdministrativeSetupChannelError.closed = error { return fields + " error_case=closed" }
        if case AdministrativeSetupChannelError.invalidMessage = error { return fields + " error_case=invalid_message" }
        if let conflict = error as? UninstallDirectoryConflict {
            switch conflict {
            case .check(let check): return fields + " error_case=" + check.rawValue
            case .indexes(let name, let number, let guid):
                return fields + " error_case=directory_indexes name=\(name.rawValue) number=\(number.rawValue) guid=\(guid.rawValue)"
            }
        }
        if let provisioning = error as? ServiceAccountProvisioningError {
            let reason = switch provisioning {
            case .invalidPlan: "invalid_plan"
            case .conflictingRecord: "conflicting_record"
            case .missingRecord: "missing_record"
            case .changedScope: "changed_scope"
            case .unavailable: "unavailable"
            case .exhausted: "exhausted"
            case .incomplete: "incomplete"
            }
            return fields + " error_case=" + reason
        }
        if let lease = error as? JournalLeaseError {
            let reason = switch lease {
            case .rootRequired: "root_required"
            case .serviceIdentityRequired: "service_identity_required"
            case .invalidPath: "invalid_path"
            case .busy: "busy"
            case .unsafeMetadata: "unsafe_metadata"
            case .identityChanged: "identity_changed"
            case .invalidated: "invalidated"
            case .closed: "closed"
            case .system(let code): "system errno=\(code)"
            }
            return fields + " error_case=" + reason
        }
        if case .invalidResult(let code, let hasError)? = error as? UninstallNativeReceipts.QueryFailure {
            return fields + " exit_code=\(code) stderr_present=\(hasError)"
        }
        return fields
    }

    private func elapsed(since time: DispatchTime) -> UInt64 {
        (DispatchTime.now().uptimeNanoseconds - time.uptimeNanoseconds) / 1_000_000
    }
}

enum SetupUninstallWire {
    enum FinalizerProgress: Equatable { case pending, ready(UUID) }

    static let version: UInt64 = 2
    private static let small = try! CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9)

    static func finalizerProgress(_ progress: FinalizerProgress) throws -> Data {
        let attempt: CBORValue
        switch progress {
        case .pending: attempt = .null
        case .ready(let id): attempt = .bytes(ServiceAccountPlan.bytes(id))
        }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.finalizer"),
            2: attempt]), limits: small)
    }

    static func decodeFinalizerProgress(_ data: Data) throws -> FinalizerProgress {
        guard case .map(let fields) = try DeterministicCBOR.decode(data, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.finalizer") else { throw AdministrativeSetupChannelError.invalidMessage }
        switch fields[2] {
        case .some(.null): return .pending
        case .bytes(let bytes) where bytes.count == 16:
            return .ready(bytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) })
        default: throw AdministrativeSetupChannelError.invalidMessage
        }
    }

    static func failure(_ error: SetupUninstallReplyError) -> Data {
        // The fixed tag and raw code always fit the bounded encoder.
        try! DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.error"),
            2: .unsigned(error.rawValue)]), limits: small)
    }

    static func decodeFailure(_ bytes: Data) throws -> SetupUninstallReplyError {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.error"), case .unsigned(let code) = fields[2],
              let error = SetupUninstallReplyError(rawValue: code) else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return error
    }

    static func status(_ status: UninstallDrainStatus) throws -> Data {
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.status"),
            2: .unsigned(status.rawValue)]), limits: small)
    }

    static func decodeStatus(_ bytes: Data) throws -> UninstallDrainStatus {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2], fields[0] == .unsigned(version),
              fields[1] == .text("setup.uninstall.status"), case .unsigned(let raw) = fields[2],
              let status = UninstallDrainStatus(rawValue: raw) else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return status
    }

}
