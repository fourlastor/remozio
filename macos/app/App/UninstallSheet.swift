import AppKit
import RemozioCore
import SwiftUI

struct UninstallSheet: View {
    @Environment(\.dismiss) private var dismiss
    @State private var controls = MacUninstallControls()
    @State private var confirming = false
    @State private var confirmedSelection: MacUninstallControls.Selection?
    @State private var confirmingRemoval = false
    @State private var confirmedRemoval: MacUninstallControls.RemovalSelection?

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Uninstall Remozio").font(.title2).accessibilityAddTraits(.isHeader)
            if controls.removing {
                ProgressView("Uninstall in progress")
            } else if controls.busy {
                ProgressView("Checking or updating uninstall preparation…")
            } else {
                Text(statusText)
            }
            if let failure = controls.failure {
                Label(failureText(failure), systemImage: "exclamationmark.triangle")
            }
            if let selection = controls.removalSelection {
                UninstallScopePreview(preview: selection.preview)
            } else if let selection = controls.selection {
                UninstallScopePreview(preview: selection.preview)
            }
            if controls.canCancel {
                Text("Closing this window keeps the preparation active.")
                    .foregroundStyle(.secondary)
            }
            HStack {
                if controls.status != .recoveryRequired && controls.status != .cancelOnly {
                    if controls.status == .retry {
                        Button("Retry status") { Task { await controls.refresh() } }
                    } else {
                        Button("Refresh status") { Task { await controls.refresh() } }
                    }
                }
                Spacer()
                Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                if controls.canCancel {
                    if controls.cancellationNeedsAuthorization {
                        Button("Authorize and cancel preparation…") { Task { await controls.cancel() } }
                    } else {
                        Button("Cancel preparation") { Task { await controls.cancel() } }
                    }
                }
                if let selection = controls.removalSelection {
                    Button(LocalizedStringKey(controls.status == .removalCommitted ? "Continue uninstall…" : "Uninstall Remozio…")) {
                        confirmedRemoval = selection
                        confirmingRemoval = true
                    }
                } else if let selection = controls.selection {
                    Button("Continue…") {
                        confirmedSelection = selection
                        confirming = true
                    }
                } else if controls.status == .inactive {
                    Button("Review uninstall scope…") { Task { await controls.readPreview() } }
                }
            }
            .disabled(controls.busy)
        }
        .padding(24)
        .frame(minWidth: 480, idealWidth: 560)
        .interactiveDismissDisabled(controls.busy)
        .task { await controls.refresh() }
        .task(id: controls.status) {
            while controls.status == .admissionClosed, !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(1)) }
                catch { return }
                await controls.refresh()
            }
        }
        .onDisappear { controls.close() }
        .alert("Prepare to uninstall?", isPresented: $confirming, presenting: confirmedSelection) { selection in
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Pause new requests", role: .destructive) { Task { await controls.begin(selection) } }
        } message: { _ in
            Text("Remozio will pause new requests on this Mac while existing work finishes. macOS will ask for administrator approval.")
        }
        .alert("Uninstall Remozio?", isPresented: $confirmingRemoval, presenting: confirmedRemoval) { selection in
            Button("Cancel", role: .cancel) {}.keyboardShortcut(.defaultAction)
            Button("Uninstall Remozio", role: .destructive) {
                Task {
                    // Resolve the message before removing the installed app's resources.
                    let completion = String(localized: "Remozio was removed")
                    await controls.remove(selection)
                    if controls.removalResult == .completed {
                        let alert = NSAlert()
                        alert.messageText = completion
                        alert.runModal()
                        NSApp.terminate(nil)
                    }
                }
            }
        } message: { _ in
            Text("This removes the reviewed installation and its data. You cannot cancel after removal starts. macOS will ask for administrator approval.")
        }
    }

    private var statusText: LocalizedStringKey {
        switch controls.removalResult {
        case .unconfirmed:
            return "The result could not be confirmed. If the installer reports pending uninstall recovery, use the matching signed recovery package."
        case .completed: return "Remozio was removed"
        case nil: break
        }
        return switch controls.status {
        case nil: "The current uninstall status is unavailable."
        case .inactive: "Uninstall preparation is inactive. Review the installation before pausing requests."
        case .admissionClosed: "New requests are paused while existing work finishes."
        case .activityQuiesced: "Existing work has finished. Review the removal or cancel preparation to resume requests."
        case .retry: "Remozio could not read the current status. Retry to check again."
        case .cancelOnly: "The installation changed during preparation. Cancel with administrator approval to resume requests."
        case .recoveryRequired: "Uninstall preparation needs assisted recovery."
        case .removalCommitted:
            if controls.removalSelection != nil { "Uninstall in progress" }
            else { "Uninstall started. Check the current status before continuing. Assisted recovery may be required." }
        }
    }

    private func failureText(_ error: SetupUninstallReplyError) -> LocalizedStringKey {
        switch error {
        case .offerExpired: "The preview expired. Review the installation again."
        case .previewChanged: "The installation changed. Review the new scope before continuing."
        case .wrongPeer: "Remozio could not verify the connection. Check the current status."
        case .authorizationDenied: "macOS did not grant administrator approval."
        case .invalidOffer, .invalidRequest: "Setup refused the request. Review the installation again."
        case .alreadyStarted: "Uninstall preparation is already active."
        case .unavailable: "Remozio could not confirm the result. Check the current status."
        case .fullDiskAccessDenied: "Allow Full Disk Access for Remozio in System Settings, then try again."
        case .fullDiskAccessIndeterminate: "Remozio could not check Full Disk Access. Try again."
        case .fullDiskAccessProbeUnavailable: "The system file used to check Full Disk Access is missing. Uninstall cannot continue."
        case .shortcutConflict: "The Applications shortcut changed. Uninstall needs assisted recovery."
        case .removalCommitted: "Removal has started and can no longer be canceled."
        case .uninstallRecoveryRequired: "Complete pending uninstall recovery with the matching signed recovery package."
        }
    }
}

private struct UninstallScopePreview: View {
    let preview: MacUninstallPreview

    var body: some View {
        GroupBox("Installation scope") {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    VStack(alignment: .leading) {
                        Text("App and protected files").font(.headline).accessibilityAddTraits(.isHeader)
                        Text(verbatim: preview.bundlePath)
                        Text(verbatim: preview.protectedRootPath)
                        if let path = preview.installedShortcutPath { Text(verbatim: path) }
                    }
                    if !preview.accounts.isEmpty {
                        VStack(alignment: .leading) {
                            Text("Mac accounts with Remozio setup").font(.headline).accessibilityAddTraits(.isHeader)
                            ForEach(preview.accounts, id: \.ownerUID) { account in
                                Text(account.enrolled ? "UID \(account.ownerUID) · Enrolled" : "UID \(account.ownerUID) · Setup incomplete")
                            }
                        }
                    }
                    if !preview.dedicatedAccounts.isEmpty {
                        VStack(alignment: .leading) {
                            Text("Dedicated service accounts").font(.headline).accessibilityAddTraits(.isHeader)
                            ForEach(preview.dedicatedAccounts, id: \.number) { account in
                                Text("\(account.name) (\(account.number))")
                                Text(account.userPresent ? "User present" : "User absent").foregroundStyle(.secondary)
                                Text(account.groupPresent ? "Group present" : "Group absent").foregroundStyle(.secondary)
                            }
                        }
                    }
                    if !preview.recordedJobs.isEmpty {
                        VStack(alignment: .leading) {
                            Text("Recorded launch jobs").font(.headline).accessibilityAddTraits(.isHeader)
                            ForEach(Array(preview.recordedJobs.enumerated()), id: \.offset) { _, job in
                                Text(verbatim: job.label)
                                if let path = job.plistPath { Text(verbatim: path).foregroundStyle(.secondary) }
                            }
                        }
                    }
                    VStack(alignment: .leading) {
                        Text("Package receipt IDs to check").font(.headline).accessibilityAddTraits(.isHeader)
                        ForEach(preview.receiptIdentifiers, id: \.self) { Text(verbatim: $0) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .textSelection(.enabled)
            }
            .frame(idealHeight: 260, maxHeight: 320)
        }
    }
}
