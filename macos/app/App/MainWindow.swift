import Observation
import RemozioCore
import SwiftUI

extension MainWindowState {
    var text: String {
        switch self {
        case .checking: String(localized: "Checking this Mac…")
        case .needsInstallation: String(localized: "Install Remozio with its package, then open the installed app.")
        case .needsReinstallation: String(localized: "Part of Remozio is missing. Install it again with its package.")
        case .needsSetup: String(localized: "Set up Remozio to start.")
        case .settingUp: String(localized: "Starting the setup…")
        case .setupFailed: String(localized: "The setup could not start. Try again.")
        case .needsSystemApproval: String(localized: "Allow Remozio in System Settings to continue.")
        case .setupUnavailable: String(localized: "Remozio could not check this Mac.")
        case .notRunning: String(localized: "Remozio is not running. Check the setup.")
        case .checkingPhones: String(localized: "Checking your phones…")
        case .phonesUnavailable: String(localized: "Remozio is running, but it could not check your phones.")
        case .noPhone: String(localized: "No phone paired yet.")
        case .needsNewPairing: String(localized: "Pair your phone again to approve commands.")
        case .ready(phones: 1, name: let name?): String(localized: "Ready. Approvals go to \(name).")
        case .ready(phones: 1, name: nil): String(localized: "Ready. Approvals go to your phone.")
        case .ready(let phones, _): String(localized: "Ready. Approvals go to your \(phones) phones.")
        case .readyOnThisMac: String(localized: "Ready. New requests stay on this Mac.")
        }
    }
}

extension MainWindowState.Action {
    var title: LocalizedStringKey {
        switch self {
        case .setUp: "Set up…"
        case .openSystemSettings: "Open System Settings…"
        case .tryAgain: "Try again"
        case .checkSetup: "Check the setup…"
        case .pairPhone: "Pair a phone…"
        case .showPhones: "Paired phones…"
        }
    }
}

struct MainWindowContent: View {
    let state: MainWindowState
    var notificationsMayBeLate = false
    let onAction: (MainWindowState.Action) -> Void

    var body: some View {
        VStack(spacing: 20) {
            Image(systemName: "hand.raised")
                .font(.system(size: 44)).foregroundStyle(.tint).accessibilityHidden(true)
            VStack(spacing: 8) {
                Text(state.text).font(.title3).accessibilityAddTraits(.isHeader)
                if notificationsMayBeLate {
                    Text("Notifications may be late.").foregroundStyle(.secondary)
                }
            }
            .multilineTextAlignment(.center)
            .fixedSize(horizontal: false, vertical: true)
            if let action = state.action {
                Button(action.title) { onAction(action) }
                    .buttonStyle(.borderedProminent).controlSize(.large).keyboardShortcut(.defaultAction)
            } else if state.working {
                ProgressView().controlSize(.small).accessibilityHidden(true)
            }
        }
        .padding(32)
        .frame(width: 420)
        .frame(minHeight: 230)
    }
}

/// The sheet that the main window shows. The menu bar and the window share it.
@MainActor @Observable
final class MainWindowSheets {
    enum Sheet: String, Identifiable {
        case pairing, pairedPhones, setup, auditHistory, recovery, importSetup
        var id: Self { self }
    }

    var current: Sheet?

    init(_ current: Sheet? = nil) { self.current = current }

    /// An open sheet can be in the middle of a setup or a pairing, so another one never replaces it.
    func open(_ sheet: Sheet) {
        guard current == nil else { return }
        current = sheet
    }
}

/// Every action that is not the main one.
struct MainWindowMenuItems: View {
    enum Group: CaseIterable { case phones, setup }

    let sheets: MainWindowSheets
    let connected: Bool
    let setupEnabled: Bool
    var groups = Group.allCases
    var beforeOpening: () -> Void = {}

    var body: some View {
        if groups.contains(.phones) {
            item("Pair a phone…", .pairing, enabled: connected)
            item("Paired phones…", .pairedPhones, enabled: connected)
        }
        if groups.count > 1 { Divider() }
        if groups.contains(.setup) {
            item("Set up command approvals…", .setup, enabled: setupEnabled)
            item("Import setup file…", .importSetup, enabled: true)
            item("Audit history setup…", .auditHistory, enabled: setupEnabled)
            item("Setup recovery…", .recovery, enabled: setupEnabled)
        }
    }

    private func item(_ title: LocalizedStringKey, _ sheet: MainWindowSheets.Sheet, enabled: Bool) -> some View {
        Button(title) { beforeOpening(); sheets.open(sheet) }
            .disabled(!enabled || sheets.current != nil)
    }
}
