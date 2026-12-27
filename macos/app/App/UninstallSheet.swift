import AppKit
import OSLog
import RemozioCore
import SwiftUI

private enum UninstallUI {
    static let log = Logger(subsystem: "dev.sebastiano.remozio", category: "uninstall-lane")
    static let settingsButton = "uninstall.settings.open"
    static let confirmButton = "uninstall.sheet.confirm"
}

struct UninstallSettingsSection: View {
    private let makeControls: @MainActor () -> MacUninstallControls
    private let terminate: @MainActor (String?) -> Void
    @State private var showingUninstall = false
    @State private var uninstallControls: MacUninstallControls
    @State private var settingsWindowNumber: Int?
    @State private var completionMessage = String(localized: "Remozio was removed")
    @State private var fullDiskAccessWarning = String(localized: "If Remozio is still listed under Full Disk Access in System Settings, remove it.")
    @State private var preferencesDomain = Bundle.main.bundleIdentifier

    init(makeControls: @escaping @MainActor () -> MacUninstallControls = { MacUninstallControls() },
         terminate: @escaping @MainActor (String?) -> Void) {
        self.makeControls = makeControls
        self.terminate = terminate
        _uninstallControls = State(initialValue: makeControls())
    }

    private var removalCompleted: Bool {
        if case .completed? = uninstallControls.removalResult { true } else { false }
    }

    var body: some View {
        Section {
            LabeledContent("Remove Remozio from this Mac") {
                Button("Uninstall…") {
                    UninstallUI.log.notice("uninstall_ui event=settings_open")
                    settingsWindowNumber = NSApp.keyWindow?.windowNumber
                    uninstallControls = makeControls()
                    showingUninstall = true
                }
                .accessibilityIdentifier(UninstallUI.settingsButton)
                .disabled(removalCompleted)
            }
        }
        .sheet(isPresented: $showingUninstall, onDismiss: presentUninstallCompletion) {
            UninstallSheet(controls: uninstallControls)
        }
        .onChange(of: removalCompleted) { _, completed in
            guard completed else { return }
            showingUninstall = false
            presentUninstallCompletion()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didEndSheetNotification)) { event in
            guard let window = event.object as? NSWindow, window.windowNumber == settingsWindowNumber else { return }
            presentUninstallCompletion()
        }
    }

    private func presentUninstallCompletion() {
        Task { @MainActor in
            let settingsWindow = settingsWindowNumber.flatMap { NSApp.window(withWindowNumber: $0) }
            guard !showingUninstall, settingsWindow?.attachedSheet == nil else { return }
            uninstallControls.close()
            uninstallControls.reportCompletionAfterDismissal { fullDiskAccessReset in
                let alert = NSAlert()
                alert.messageText = completionMessage
                if !fullDiskAccessReset { alert.informativeText = fullDiskAccessWarning }
                NSApp.activate()
                alert.runModal()
                terminate(preferencesDomain)
            }
        }
    }
}

extension View {
    /// Runs when the user comes back to the app, for example from System Settings. On macOS `scenePhase` stays
    /// `.active` while a window is visible, so it does not report this (#1299).
    func onAppActivation(perform action: @escaping () -> Void) -> some View {
        onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in action() }
    }
}

struct UninstallSheet: View {
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    let controls: MacUninstallControls

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Uninstall Remozio").sheetTitle()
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
                            PermissionGuide.shared.show(.fullDiskAccess) { controls.canStart }
                        }
                    }
                } else if controls.failure != nil || controls.status == .retry {
                    Button("Try Again") { Task { await controls.refresh() } }
                }
                Spacer()
                Button("Cancel", role: .cancel) { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Uninstall", role: .destructive) {
                    UninstallUI.log.notice("uninstall_ui event=sheet_confirm")
                    Task { await controls.uninstall() }
                }
                .accessibilityIdentifier(UninstallUI.confirmButton)
                .disabled(!controls.canStart)
            }
            .disabled(controls.busy)
        }
        .padding(24)
        .frame(minWidth: 420, idealWidth: 480)
        .interactiveDismissDisabled(controls.removing)
        .task { await controls.refresh() }
        .onAppActivation {
            // Only Full Disk Access changes outside the app. Another failure stays until the user tries again.
            guard controls.failure == nil || controls.failure == .fullDiskAccessDenied else { return }
            Task { await controls.refresh() }
        }
        .onDisappear {
            controls.close()
            PermissionGuide.shared.close(.fullDiskAccess)
        }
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
