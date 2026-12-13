import RemozioCore
import SwiftUI

struct UninstallSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    @Environment(\.scenePhase) private var scenePhase
    let controls: MacUninstallControls

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Uninstall Remozio").font(.title2).accessibilityAddTraits(.isHeader)
            if controls.removing {
                ProgressView(controls.status == .removalCommitted ? "Removing files…" : "Stopping Remozio…")
            } else if controls.busy {
                ProgressView("Checking if Remozio can be removed…")
            } else if let failure = controls.failure {
                Label(failureText(failure), systemImage: "exclamationmark.triangle")
            } else if controls.status == .retry {
                Text("Remozio is busy. Try again.")
            } else if controls.status == .recoveryRequired || controls.status == .cancelOnly || controls.removalResult == .unconfirmed {
                Text("Use the matching Remozio Uninstall Recovery package to finish removing Remozio.")
            } else {
                Text("Remozio will stop, end pending requests, and remove the app, its data, and its service accounts from this Mac.")
            }
            HStack {
                if controls.failure == .fullDiskAccessDenied {
                    Button("Open Privacy Settings") {
                        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                            openURL(url)
                        }
                    }
                } else if controls.failure != nil || controls.status == .retry {
                    Button("Try Again") { Task { await controls.refresh() } }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Uninstall", role: .destructive) {
                    Task { await controls.uninstall() }
                }
                .disabled(!controls.canStart)
            }
            .disabled(controls.busy)
        }
        .padding(24)
        .frame(minWidth: 420, idealWidth: 480)
        .interactiveDismissDisabled(controls.removing)
        .task { await controls.refresh() }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { Task { await controls.refresh() } }
        }
        .onDisappear { controls.close() }
    }

    private func failureText(_ error: SetupUninstallReplyError) -> LocalizedStringKey {
        switch error {
        case .fullDiskAccessDenied: "Grant Full Disk Access to Remozio, then reopen the app and choose Uninstall again."
        case .authorizationDenied: "macOS did not grant administrator approval."
        case .activityTimedOut: "Remozio is still finishing work. Try uninstalling again in a moment."
        case .uninstallRecoveryRequired, .removalCommitted: "Use the matching Remozio Uninstall Recovery package to finish removing Remozio."
        case .shortcutConflict: "The Remozio shortcut changed. Use the matching recovery package."
        case .fullDiskAccessIndeterminate, .fullDiskAccessProbeUnavailable: "Remozio could not check Full Disk Access. Try again."
        default: "Remozio could not confirm the uninstall status. Try again."
        }
    }
}
