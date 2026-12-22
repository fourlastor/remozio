import Foundation
import OSLog

struct SetupProgressDiagnostics {
    enum Operation: String {
        case ordinaryRefresh = "ordinary_refresh"
        case accountRefresh = "account_refresh"
        case enrollment, runtime, activation, status, listener
        case serviceAccounts = "service_accounts"
    }

    enum Phase: String {
        case capability, open, handshake, reply, enrollment, runtime, activation
        case phaseStatus = "phase_status"
        case waitForRun = "wait_for_run"
        case serviceAccounts = "service_accounts"
        case serviceScope = "service_scope"
        case runtimeScope = "runtime_scope"
        case activationScope = "activation_scope"
        case reserveSlot = "reserve_slot"
        case verifyPeer = "verify_peer"
        case installConnection = "install_connection"
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "setup-progress")
    private let operation: Operation
    private let started = DispatchTime.now()
    private var phaseStarted = DispatchTime.now()
    private var phase: Phase

    init(_ operation: Operation, phase: Phase) {
        self.operation = operation
        self.phase = phase
    }

    mutating func begin(_ phase: Phase) {
        self.phase = phase
        phaseStarted = .now()
    }

    func failed(_ error: any Error) {
        let now = DispatchTime.now().uptimeNanoseconds
        let elapsed = (now - phaseStarted.uptimeNanoseconds) / 1_000_000
        let total = (now - started.uptimeNanoseconds) / 1_000_000
        Self.logger.error("setup_progress_failed operation=\(operation.rawValue, privacy: .public) phase=\(phase.rawValue, privacy: .public) error_case=\(Self.errorCase(error), privacy: .public) cancelled=\(Task.isCancelled, privacy: .public) elapsed_ms=\(elapsed, privacy: .public) total_ms=\(total, privacy: .public)")
    }

    func succeededIfSlow() {
        let elapsed = (DispatchTime.now().uptimeNanoseconds - phaseStarted.uptimeNanoseconds) / 1_000_000
        // A successful reply above the former deadline provides evidence during a cold run.
        guard elapsed >= 5_000 else { return }
        Self.logger.notice("setup_progress_slow_reply operation=\(operation.rawValue, privacy: .public) phase=\(phase.rawValue, privacy: .public) elapsed_ms=\(elapsed, privacy: .public)")
    }

    static func slotExpired(_ mode: SetupConnectionSlots.Mode, timeoutMilliseconds: UInt64) {
        let phase = switch mode {
        case .undecided: "select_lane"
        case .normal: "handshake"
        case .statusOnly: "status_slot"
        case .recoveryOnly: "recovery_handshake"
        case .uninstallOnly: "uninstall_slot"
        }
        logger.error("setup_progress_failed operation=listener phase=\(phase, privacy: .public) error_case=slot_expired timeout_ms=\(timeoutMilliseconds, privacy: .public)")
    }

    static func errorCase(_ error: any Error) -> String {
        switch error {
        case is CancellationError: "cancelled"
        case AdministrativeSetupChannelError.invalidConfiguration: "invalid_configuration"
        case AdministrativeSetupChannelError.wrongAccount, AdministrativeSetupError.wrongAccount: "wrong_account"
        case AdministrativeSetupChannelError.closed: "closed"
        case AdministrativeSetupChannelError.busy: "busy"
        case AdministrativeSetupChannelError.unsupportedVersion: "unsupported_version"
        case AdministrativeSetupChannelError.invalidMessage: "invalid_message"
        case AdministrativeSetupChannelError.timedOut: "timed_out"
        case AdministrativeSetupError.unavailable, SetupRegistrationError.unavailable: "unavailable"
        case AdministrativeSetupError.changedInstallation: "changed_installation"
        case AdministrativeSetupError.staleProgress: "stale_progress"
        case SetupRegistrationError.wrongProcess: "wrong_process"
        case SetupRegistrationError.wrongRelease: "wrong_release"
        case XPCPeerPolicyError.wrongPeer: "wrong_peer"
        case XPCPeerPolicyError.wrongConnection: "wrong_connection"
        case XPCPeerPolicyError.invalidRequirement: "invalid_requirement"
        case XPCPeerPolicyError.invalidConfiguration, AdministrativeSetupError.invalidConfiguration: "invalid_configuration"
        default: "unexpected"
        }
    }
}

/// One runtime preparation operation. The owner calls it synchronously under its lock.
final class SetupRuntimePreparationTimings {
    enum Stage: String, CaseIterable {
        case run = "run_validation"
        case enrollment = "enrollment_validation"
        case currentHost = "current_host"
        case boundaryHost = "boundary_host"
        case serviceAccounts = "service_account_validation"
        case material = "runtime_material"
        case publication = "file_publication"
    }

    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "setup-run")
    private var stages: [Stage: (count: Int, nanoseconds: UInt64)] = [:]

    func measure<T>(_ stage: Stage, _ work: () throws -> T) rethrows -> T {
        let started = DispatchTime.now()
        defer {
            let elapsed = DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds
            stages[stage, default: (0, 0)].count += 1
            stages[stage, default: (0, 0)].nanoseconds += elapsed
        }
        return try work()
    }

    func report() {
        for stage in Stage.allCases {
            guard let timing = stages[stage] else { continue }
            Self.logger.notice("setup_runtime_cost stage=\(stage.rawValue, privacy: .public) calls=\(timing.count, privacy: .public) elapsed_ms=\(timing.nanoseconds / 1_000_000, privacy: .public)")
        }
    }
}
