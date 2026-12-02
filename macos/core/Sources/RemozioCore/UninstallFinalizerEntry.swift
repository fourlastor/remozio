import Foundation

/// The fixed detached mode is entered only with an authenticated, plan-bound native handoff.
public enum UninstallFinalizerEntry {
    public static let mode = UninstallFinalizerProcess.mode

    public static func run() throws {
        try UninstallFinalizerHandoff.Child.accept().finishNatively()
    }
}
