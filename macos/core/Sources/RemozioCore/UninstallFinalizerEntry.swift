import Foundation

/// The fixed detached mode is entered only with an authenticated, plan-bound native handoff.
public enum UninstallFinalizerEntry {
    public static let mode = UninstallFinalizerProcess.mode

    /// What the finalizer is doing. The names appear in the system log.
    enum Step: String {
        case acceptHandoff = "accept_handoff"
        case checkFiles = "check_files"
        case awaitUnregistration = "await_unregistration"
        case checkSetupExit = "check_setup_exit"
        case checkJobs = "check_jobs"
        case checkShortcut = "check_shortcut"
        case recordProgress = "record_progress"
        case moveFiles = "move_files"
        case deleteFiles = "delete_files"
    }

    public static func run() throws {
        try reportingFailure(to: SetupUninstallDiagnostics.recordFinalizerFailure) { enter in
            try UninstallFinalizerHandoff.Child.accept().finishNatively(enter: enter)
        }
    }

    /// The finalizer has no output and the app may be gone, so the system log is the only place that can say why it stopped.
    static func reportingFailure(to log: (String) -> Void, _ body: (@escaping (Step) -> Void) throws -> Void) throws {
        var step = Step.acceptHandoff
        do { try body { step = $0 } } catch {
            log(SetupUninstallDiagnostics.finalizerFailure(step, error))
            throw error
        }
    }
}
