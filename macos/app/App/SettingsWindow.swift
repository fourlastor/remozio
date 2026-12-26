import AppKit
import RemozioCore
import SwiftUI

extension View {
    /// The window is as high as its content, so nothing scrolls and Uninstall is always visible.
    func settingsWindow() -> some View {
        formStyle(.grouped).scrollDisabled(true).frame(width: 480).fixedSize(horizontal: false, vertical: true)
    }
}

struct LoginItemDisplay {
    var state: MacLoginItemState
    var changing = false
    var failed = false

    /// The switch says whether the login item is on. This text appears only when that is not the whole answer.
    var problem: LocalizedStringKey? {
        if state == .requiresApproval { return "macOS needs your approval in System Settings first." }
        if failed { return "macOS did not change this setting. Try again." }
        switch state {
        case .notFound: return "macOS cannot find Remozio’s login item. Open Remozio from the Applications folder."
        case .notRegistered, .enabled, .requiresApproval, .unknown: return nil
        }
    }
}

extension MacLoginItemControls {
    var display: LoginItemDisplay { .init(state: state, changing: changing, failed: notice != nil) }
}

struct GeneralSettingsSection: View {
    @Binding var showsMenuBarItem: Bool
    let login: LoginItemDisplay
    let setLogin: @MainActor (Bool) async -> Void
    let openLoginItems: @MainActor () -> Void

    var body: some View {
        Section {
            Toggle("Show in menu bar", isOn: $showsMenuBarItem)
            Toggle(isOn: Binding(get: { login.state.registered }, set: { enabled in Task { await setLogin(enabled) } })) {
                Text("Open at login")
                if let problem = login.problem { Text(problem) }
            }
            .disabled(login.changing)
            if login.state == .requiresApproval {
                HStack { Spacer(); Button("Open System Settings", action: openLoginItems) }
            }
        }
    }
}
