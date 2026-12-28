import Darwin
import Foundation
import RemozioCore
import SwiftUI

enum SetupTargetUIDs {
    static func parse(_ text: String) -> Set<UInt32>? {
        let parts = text.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard !parts.isEmpty, parts.count <= 64,
              parts.allSatisfy({ !$0.isEmpty && $0.utf8.allSatisfy { (48...57).contains($0) } }) else { return nil }
        let values = parts.compactMap(UInt32.init)
        guard values.count == parts.count, Set(values).count == values.count else { return nil }
        return Set(values)
    }
}

struct OrdinarySetupSheet<Legacy: View>: View {
    let legacy: () -> Legacy
    @Environment(\.dismiss) private var dismiss
    @State private var controls = MacOrdinarySetupControls()
    @State private var targets = "0"
    @State private var policyAccepted = false
    @State private var custodyAccepted = false
    @State private var work: Task<Void, Never>?

    init(@ViewBuilder legacy: @escaping () -> Legacy) { self.legacy = legacy }

    private var request: AccountEnrollmentRequest? {
        guard let selected = controls.progress.progress?.allowedTargetUIDs ?? SetupTargetUIDs.parse(targets) else { return nil }
        return try? .init(allowedTargetUIDs: selected, independentPolicyDisclosureAccepted: policyAccepted)
    }

    private var startBlockedReason: LocalizedStringKey? {
        switch controls.missingStartRequirement(policyAccepted: policyAccepted, custodyAccepted: custodyAccepted,
                                                requestIsValid: request != nil) {
        case .serviceReady:
            return "Setup progress is not available yet. Remozio is trying again."
        case .availableProgress:
            return "Setup progress is unavailable. Refresh to try again."
        case .commandPolicyAndFileCustody:
            return "Accept the command policy and allow private-file storage for the transport TLS key to start setup."
        case .commandPolicy:
            return "Accept the command policy to continue."
        case .fileCustody:
            return "Allow private-file storage for the transport TLS key to continue."
        case .validTargetUIDs:
            return "Enter valid target UIDs to continue."
        case .setupFile:
            return OrdinarySetupContent.importedSetup
        case nil:
            return nil
        }
    }

    var body: some View {
        Group {
            switch controls.mode {
            case .legacy: legacy()
            case .compound:
                OrdinarySetupContent(ownerName: NSFullUserName(), ownerUID: getuid(),
                    savedTargets: controls.progress.progress?.allowedTargetUIDs, rows: controls.rows,
                    notice: controls.notice, working: controls.working && !controls.retrying,
                    retrying: controls.retrying, completed: controls.completed,
                    continuing: controls.isContinuing, canStart: controls.canStart && request != nil && custodyAccepted,
                    startBlockedReason: startBlockedReason, canCancel: controls.canCancel, canClose: controls.canClose,
                    targets: $targets, policyAccepted: $policyAccepted,
                    custodyAccepted: $custodyAccepted, onRefresh: { run { await controls.refresh() } },
                    onStart: {
                        if let request { run { await controls.start(request, custodyAccepted: custodyAccepted) } }
                    }, onCancel: { controls.cancel() }, onClose: { if controls.canClose { dismiss() } })
            case .checking, .unavailable:
                VStack(alignment: .leading, spacing: 18) {
                    Text("Set up command approvals").font(.title2.weight(.semibold))
                    if controls.mode == .checking && controls.notice == nil {
                        ProgressView("Checking the setup service…")
                    } else {
                        Text("Setup is unavailable. Refresh to check the installed service.")
                            .foregroundStyle(.secondary)
                    }
                    HStack {
                        Button("Refresh") { run { await controls.refresh() } }.disabled(controls.working)
                        Spacer()
                        Button("Close") { dismiss() }.keyboardShortcut(.cancelAction)
                    }
                }
                .padding(24).frame(width: 540)
            }
        }
        .interactiveDismissDisabled(controls.mode == .compound && !controls.canClose)
        .task { await controls.load() }
        .onDisappear { work?.cancel() }
    }

    private func run(_ action: @escaping @MainActor () async -> Void) {
        guard work == nil else { return }
        work = Task { await action(); work = nil }
    }
}

struct OrdinarySetupContent: View {
    /// The setup service refuses to continue only an account that has a saved import.
    static let importedSetup: LocalizedStringKey = "This setup started with a setup file. To continue, open the same file with Import setup file… in the Setup menu."

    let ownerName: String
    let ownerUID: UInt32
    let savedTargets: Set<UInt32>?
    let rows: [MacOrdinarySetupControls.Row]
    let notice: MacOrdinarySetupControls.Notice?
    let working: Bool
    let retrying: Bool
    let completed: Bool
    let continuing: Bool
    let canStart: Bool
    let startBlockedReason: LocalizedStringKey?
    let canCancel: Bool
    let canClose: Bool
    @Binding var targets: String
    @Binding var policyAccepted: Bool
    @Binding var custodyAccepted: Bool
    let onRefresh: () -> Void
    let onStart: () -> Void
    let onCancel: () -> Void
    let onClose: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Set up command approvals")
                            .sheetTitle()
                        if !working {
                            Text(completed ? "Pair a phone to use command approvals." : "Review the choices below. macOS asks for administrator approval once for each setup run.")
                                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    if !completed && !working { choices }
                    VStack(alignment: .leading, spacing: 8) {
                        Text("Setup progress").font(.headline).accessibilityAddTraits(.isHeader)
                        VStack(spacing: 0) {
                            ForEach(rows) { row in
                                if row.phase != .account { Divider().padding(.leading, 38) }
                                phaseRow(row)
                            }
                        }
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                    }
                    if let noticeText {
                        Label(noticeText, systemImage: notice == .interrupted ? "exclamationmark.circle" : "info.circle")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            .accessibilityAddTraits(.updatesFrequently)
                    }
                }
                .padding(24)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 620)
            Divider()
            VStack(alignment: .trailing, spacing: 8) {
                if let startBlockedReason {
                    Text(startBlockedReason)
                        .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.updatesFrequently)
                }
                HStack(spacing: 10) {
                    Button("Refresh", action: onRefresh).disabled(working || retrying)
                    Spacer()
                    if canClose && !completed { Button("Close", action: onClose).keyboardShortcut(.cancelAction) }
                    if canCancel {
                        Button("Cancel setup", action: onCancel)
                    } else if !completed && !working {
                        Button(continuing ? "Continue…" : "Start setup…", action: onStart)
                            .mainAction().keyboardShortcut(.defaultAction).disabled(!canStart)
                    } else if completed && canClose {
                        Button("Done", action: onClose).mainAction().keyboardShortcut(.defaultAction)
                    }
                }
            }
            .padding(.horizontal, 24).padding(.vertical, 16)
        }
        .frame(width: 560)
        .fixedSize(horizontal: false, vertical: true)
    }

    private var choices: some View {
        VStack(alignment: .leading, spacing: 12) {
            LabeledContent("Account owner") { Text(verbatim: ownerName) }
            LabeledContent("Setup target") { Text("This account (UID \(ownerUID))") }
            if let savedTargets {
                LabeledContent("Allowed target UIDs") {
                    Text(verbatim: savedTargets.sorted().map(String.init).joined(separator: ", "))
                }
            } else {
                LabeledContent("Allowed target UIDs") {
                    TextField("Allowed target UIDs", text: $targets).labelsHidden()
                }
                Text("0 is root. Separate multiple UIDs with commas.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Toggle("Use Remozio’s separate command policy for these target users", isOn: $policyAccepted)
            Text("This policy does not inherit sudoers restrictions.")
                .font(.caption).foregroundStyle(.secondary)
            Toggle("Store the transport TLS key in a private file", isOn: $custodyAccepted)
            Text("File access can expose the transport key. The authority key stays in hardware.")
                .font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .controlSize(.regular)
    }

    private func phaseRow(_ row: MacOrdinarySetupControls.Row) -> some View {
        HStack(spacing: 12) {
            if row.state == .running {
                ProgressView().controlSize(.small).frame(width: 16).accessibilityHidden(true)
            } else {
                Image(systemName: icon(row.state)).foregroundStyle(row.state == .done ? Look.accent : Color.secondary)
                    .frame(width: 16).accessibilityHidden(true)
            }
            Text(title(row.phase)).font(.body.weight(.medium))
            Spacer(minLength: 8)
            Text(detail(row)).foregroundStyle(.secondary)
        }
        .padding(.horizontal, 12).padding(.vertical, 11)
        .accessibilityElement(children: .combine)
    }

    private func title(_ phase: MacOrdinarySetupControls.Phase) -> LocalizedStringKey {
        switch phase {
        case .account: "Prepare account"
        case .serviceAccounts: "Prepare service accounts"
        case .runtimeFiles: "Prepare runtime files"
        case .startServices: "Start services"
        }
    }
    private func detail(_ row: MacOrdinarySetupControls.Row) -> LocalizedStringKey {
        switch row.state {
        case .unknown: return "Not checked"
        case .pending: return "Pending"
        case .running:
            if let elapsed = row.elapsedMilliseconds {
                let seconds = elapsed / 1000
                return seconds < 60 ? "Running · \(seconds) s" : "Running · \(seconds / 60) min"
            }
            return "Running"
        case .done: return row.phase == .startServices ? "Services started" : "Done"
        case .failed: return "Failed"
        case .incomplete: return "Incomplete"
        case .interrupted: return "Interrupted"
        }
    }
    private func icon(_ state: MacOrdinarySetupControls.State) -> String {
        switch state {
        case .unknown: "questionmark.circle"
        case .pending, .running: "circle"
        case .done: "checkmark.circle.fill"
        case .failed, .interrupted: "exclamationmark.circle"
        case .incomplete: "circle.lefthalf.filled"
        }
    }
    private var noticeText: LocalizedStringKey? {
        switch notice {
        case .authorizing: "Waiting for administrator approval."
        case .running: nil
        case .stopping: "Stopping after the current operation settles."
        case .cancelled: "Administrator approval was cancelled."
        case .authorizationFailed: "macOS did not grant administrator approval."
        case .interrupted: "Setup was interrupted. Continue resumes from saved progress."
        case .incomplete: "This step needs more work. Continue resumes from saved progress."
        // Until setup completes, the footer shows these next to the disabled button.
        case .retained: nil
        case .unavailable: completed ? "Setup progress is unavailable. Refresh to try again." : nil
        case nil: nil
        }
    }
}
