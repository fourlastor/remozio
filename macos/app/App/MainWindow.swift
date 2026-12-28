import Observation
import RemozioCore
import SwiftUI

extension MainWindowState {
    var title: String {
        switch self {
        case .checking: String(localized: "Checking this Mac…")
        case .needsInstallation: String(localized: "Remozio is not installed")
        case .needsReinstallation: String(localized: "Part of Remozio is missing")
        case .needsSetup: String(localized: "Not set up yet")
        case .settingUp: String(localized: "Starting the setup…")
        case .setupFailed: String(localized: "The setup could not start")
        case .setupUnfinished: String(localized: "Setup did not finish")
        case .needsSystemApproval: String(localized: "Allow Remozio in System Settings")
        case .setupUnavailable: String(localized: "Could not check this Mac")
        case .notRunning, .services(.notLoaded(startFailed: false)): String(localized: "Remozio is not running")
        case .services(.notLoaded(startFailed: true)): String(localized: "Remozio did not start")
        case .services(.starting): String(localized: "Waiting for Remozio…")
        case .services(.turnedOff): String(localized: "Remozio is turned off")
        case .services(.keepsStopping): String(localized: "Remozio keeps stopping")
        case .services(.notAnswering): String(localized: "Remozio does not answer")
        case .services(.conflicting): String(localized: "Another program blocks Remozio")
        case .checkingPhones: String(localized: "Checking your phones…")
        case .phonesUnavailable: String(localized: "Could not check your phones")
        case .noPhone: String(localized: "No phone paired yet")
        case .needsNewPairing: String(localized: "Pair your phone again")
        case .ready, .readyOnThisMac: String(localized: "Ready")
        }
    }

    /// What it means for the user, or what to do now.
    var detail: String? {
        switch self {
        case .needsInstallation: String(localized: "Install it with its package, then open the installed app.")
        case .needsReinstallation: String(localized: "Install it again with its package.")
        case .needsSetup: String(localized: "Set up Remozio to start.")
        case .setupFailed: String(localized: "Try again.")
        case .setupUnfinished: String(localized: "Finish it to start Remozio.")
        case .needsSystemApproval: String(localized: "macOS needs your permission before the setup can continue.")
        case .setupUnavailable: String(localized: "Try again.")
        case .notRunning: String(localized: "You cannot approve commands now. Check the setup.")
        case .services(.notLoaded(startFailed: false)): String(localized: "An administrator can start it again.")
        case .services(.notLoaded(startFailed: true)): String(localized: "Try again.")
        case .services(.turnedOff): String(localized: "Allow it in System Settings, in Login Items & Extensions.")
        case .services(.keepsStopping(.code(let code)?)):
            String(localized: "macOS starts it again, but it stops each time. Exit code: \(String(code)).")
        case .services(.keepsStopping(.signal(let signal)?)):
            String(localized: "macOS starts it again, but it stops each time. Signal: \(String(signal)).")
        case .services(.keepsStopping(nil)): String(localized: "macOS starts it again, but it stops each time.")
        case .services(.notAnswering): String(localized: "It is running, but this app cannot connect to it.")
        case .services(.conflicting): String(localized: "It uses the name of a Remozio service. Install Remozio again with its package.")
        case .phonesUnavailable: String(localized: "Remozio is running.")
        case .noPhone: String(localized: "Pair a phone to approve commands on it.")
        case .needsNewPairing: String(localized: "Until then, it cannot approve commands.")
        case .ready(phones: 1, name: let name?): String(localized: "Commands that you start with remozio sudo ask on \(name).")
        case .ready(phones: 1, name: nil): String(localized: "Commands that you start with remozio sudo ask on your phone.")
        case .ready(let phones, _): String(localized: "Commands that you start with remozio sudo ask on your \(phones) phones.")
        case .readyOnThisMac: String(localized: "New requests stay on this Mac.")
        case .checking, .settingUp, .checkingPhones, .services(.starting): nil
        }
    }
}

extension MainWindowState.Action {
    var title: LocalizedStringKey {
        switch self {
        case .setUp: "Set up…"
        case .finishSetup: "Finish setup…"
        case .openSystemSettings: "Open System Settings…"
        case .tryAgain: "Try again"
        case .checkSetup: "Check the setup…"
        case .startServices: "Start again…"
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
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: 12) {
                RemozioTile()
                VStack(alignment: .leading, spacing: 3) {
                    Text(state.title).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
                    if let detail = state.detail { Text(detail) }
                    if notificationsMayBeLate {
                        Text("Notifications may be late.").foregroundStyle(.secondary)
                    }
                }
                .frame(minHeight: 36, alignment: .center)
                .fixedSize(horizontal: false, vertical: true)
                Spacer(minLength: 0)
                if state.working { ProgressView().controlSize(.small).accessibilityHidden(true) }
            }
            .padding(20)
            if let action = state.action {
                Divider()
                HStack {
                    Spacer()
                    Button(action.title) { onAction(action) }.mainAction().keyboardShortcut(.defaultAction)
                }
                .padding(.horizontal, 20).padding(.vertical, 12)
            }
        }
        .frame(width: 420)
    }
}

/// The sheet that the main window shows. The menu bar and the window share it.
@MainActor @Observable
final class MainWindowSheets {
    enum Sheet: String, Identifiable {
        case pairing, pairedPhones, setup, importSetup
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
        }
    }

    private func item(_ title: LocalizedStringKey, _ sheet: MainWindowSheets.Sheet, enabled: Bool) -> some View {
        Button(title) { beforeOpening(); sheets.open(sheet) }
            .disabled(!enabled || sheets.current != nil)
    }
}
