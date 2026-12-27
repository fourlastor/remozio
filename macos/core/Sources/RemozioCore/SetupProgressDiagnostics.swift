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
        case serviceStatus = "service_status"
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

    /// Why the service refused a normal hello and closed its connection.
    enum HelloRefusal: String {
        case peerVerification = "peer_verification"
        case normalNotAllowed = "normal_not_allowed"
        case slotNotAvailable = "slot_not_available"
        case laneAlreadySelected = "lane_already_selected"
        case connectionClosed = "connection_closed"
        case endpointNotOpened = "endpoint_not_opened"
        case closedDuringOpening = "closed_during_opening"
        case normalStoppedDuringOpening = "normal_stopped_during_opening"
        case endpointHello = "endpoint_hello"
    }

    static func helloRefused(_ refusal: HelloRefusal, _ error: (any Error)?) {
        let code = error.map(errorCase) ?? "none"
        logger.error("setup_hello_refused reason=\(refusal.rawValue, privacy: .public) error_case=\(code, privacy: .public)")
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

private struct SetupCost {
    var count = 0
    var nanoseconds: UInt64 = 0
    var milliseconds: UInt64 { nanoseconds / 1_000_000 }

    mutating func record(_ elapsed: UInt64) {
        count += 1
        nanoseconds += elapsed
    }
}

/// One setup worker or one independent monitor check.
final class SetupRunTimings: @unchecked Sendable {
    enum Span {
        case phase(SetupPhaseStatus.Phase)
        case afterPhase(SetupPhaseStatus.Phase?)
        case monitor

        var label: String {
            switch self {
            case .phase(let phase): "phase_\(phase.rawValue)"
            case .afterPhase(let phase): "after_phase_\(phase?.rawValue ?? 0)"
            case .monitor: "monitor"
            }
        }
    }

    enum Operation { case fullHost, lightHost, releaseInspection, launchdWait }

    struct Sample {
        let span: Span
        let nanoseconds: UInt64
        fileprivate let costs: [Operation: SetupCost]

        func count(_ operation: Operation) -> Int { costs[operation]?.count ?? 0 }
        func milliseconds(_ operation: Operation) -> UInt64 { costs[operation]?.milliseconds ?? 0 }
    }

    @TaskLocal static var current: SetupRunTimings?
    private static let logger = Logger(subsystem: "dev.sebastiano.remozio", category: "setup-run")
    private let lock = NSLock()
    private var span: Span
    private var started: DispatchTime
    private var costs: [Operation: SetupCost] = [:]
    private var completed: [Sample] = []

    init(span: Span, started: DispatchTime = .now()) {
        self.span = span
        self.started = started
    }

    func advance(to next: Span) {
        lock.withLock {
            let now = DispatchTime.now()
            completed.append(sample(endingAt: now))
            span = next
            started = now
            costs.removeAll()
        }
    }

    func samples() -> [Sample] {
        lock.withLock { completed + [sample(endingAt: .now())] }
    }

    private func sample(endingAt end: DispatchTime) -> Sample {
        Sample(span: span, nanoseconds: end.uptimeNanoseconds - started.uptimeNanoseconds, costs: costs)
    }

    static func measure<T>(_ operation: Operation, since start: DispatchTime? = nil, _ work: () throws -> T) rethrows -> T {
        guard let current else { return try work() }
        let started = start ?? .now()
        defer {
            let elapsed = DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds
            current.lock.withLock { current.costs[operation, default: SetupCost()].record(elapsed) }
        }
        return try work()
    }

    func report() {
        for sample in samples() {
            Self.logger.notice("setup_runtime_cost span=\(sample.span.label, privacy: .public) elapsed_ms=\(sample.nanoseconds / 1_000_000, privacy: .public) full_calls=\(sample.count(.fullHost), privacy: .public) full_ms=\(sample.milliseconds(.fullHost), privacy: .public) light_calls=\(sample.count(.lightHost), privacy: .public) light_ms=\(sample.milliseconds(.lightHost), privacy: .public) release_calls=\(sample.count(.releaseInspection), privacy: .public) release_ms=\(sample.milliseconds(.releaseInspection), privacy: .public) launchd_calls=\(sample.count(.launchdWait), privacy: .public) launchd_ms=\(sample.milliseconds(.launchdWait), privacy: .public)")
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
    private var stages: [Stage: SetupCost] = [:]

    func measure<T>(_ stage: Stage, _ work: () throws -> T) rethrows -> T {
        let started = DispatchTime.now()
        defer {
            let elapsed = DispatchTime.now().uptimeNanoseconds - started.uptimeNanoseconds
            stages[stage, default: SetupCost()].record(elapsed)
        }
        return try work()
    }

    func report() {
        for stage in Stage.allCases {
            guard let timing = stages[stage] else { continue }
            Self.logger.notice("setup_runtime_cost stage=\(stage.rawValue, privacy: .public) calls=\(timing.count, privacy: .public) elapsed_ms=\(timing.milliseconds, privacy: .public)")
        }
    }
}
