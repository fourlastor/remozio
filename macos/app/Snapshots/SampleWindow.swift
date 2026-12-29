#if DEBUG
import AppKit
@testable import RemozioCore
import SwiftUI

struct SampleApp: App {
    @NSApplicationDelegateAdaptor(SampleDelegate.self) private var delegate
    @State private var model = SampleModel(SampleSituation.selected(in: CommandLine.arguments))
    @State private var sheets = MainWindowSheets()

    init() { Look.registerFont() }

    var body: some Scene {
        Window("Remozio Sample", id: "main") {
            SampleMainWindow(model: model, sheets: sheets).windowFullScreenBehavior(.disabled)
        }
        .windowResizability(.contentSize)
        .commands {
            CommandMenu("Phones") { SampleMenuItems(model: model, sheets: sheets, groups: [.phones]) }
            CommandMenu("Setup") { SampleMenuItems(model: model, sheets: sheets, groups: [.setup]) }
        }

        MenuBarExtra {
            RemozioMenu(display: model.presence, setMode: model.setMode, cancel: model.cancelRequest)
        } label: {
            Image(nsImage: Look.menuBarImage(available: model.presence.available))
        }

        Settings {
            SampleSettings(model: model)
        }
        .windowResizability(.contentSize)
    }
}

@MainActor
final class SampleDelegate: NSObject, NSApplicationDelegate {
    func applicationWillFinishLaunching(_: Notification) {
        // Each launch starts clean, even if macOS saved a window position.
        if let domain = Bundle.main.bundleIdentifier { UserDefaults.standard.removePersistentDomain(forName: domain) }
        NSApp.isAutomaticCustomizeTouchBarMenuItemEnabled = false
        let arguments = CommandLine.arguments
        if let index = arguments.firstIndex(of: "--appearance"), arguments.indices.contains(index + 1) {
            NSApp.appearance = NSAppearance(named: arguments[index + 1] == "dark" ? .darkAqua : .aqua)
        }
    }
    func applicationShouldTerminateAfterLastWindowClosed(_: NSApplication) -> Bool { false }
}

private struct SampleSettings: View {
    @Bindable var model: SampleModel
    @State private var showingRelay = false
    var body: some View {
        Form {
            GeneralSettingsSection(showsMenuBarItem: $model.menuBar, login: model.login, setLogin: model.setLogin,
                openLoginItems: model.allowLogin)
            PresenceSettingsSection(display: model.presence, setMode: model.setMode)
            PushRelaySettingsRow(display: model.relay) { showingRelay = true }
            Section { LabeledContent("Remove Remozio from this Mac") { Button("Uninstall…") {}.disabled(true) } }
        }
        .settingsWindow()
        .sheet(isPresented: $showingRelay) {
            PushRelaySheet(display: model.relay, url: $model.relayAddress, send: model.sendRelay) { showingRelay = false }
        }
    }
}

private struct SampleMenuItems: View {
    let model: SampleModel
    let sheets: MainWindowSheets
    var groups = MainWindowMenuItems.Group.allCases

    var body: some View {
        MainWindowMenuItems(sheets: sheets, connected: model.connected, setupEnabled: model.setupEnabled, groups: groups)
    }
}

struct SampleMainWindow: View {
    @Bindable var model: SampleModel
    @Bindable var sheets: MainWindowSheets

    var body: some View {
        VStack(spacing: 0) {
            MainWindowContent(state: model.main, onAction: perform)
            SampleStrip {
                Picker("Situation", selection: Binding(get: { model.situation }, set: { model.reset(to: $0) })) {
                    ForEach(SampleSituation.allCases) { Text($0.title).tag($0) }
                }
                if model.connected { terminal }
            }
        }
        .frame(width: 420)
        .toolbar {
            Menu("More", systemImage: "ellipsis") {
                SampleMenuItems(model: model, sheets: sheets)
                Divider()
                SettingsLink()
            }
            .menuIndicator(.hidden)
        }
        .sheet(isPresented: Binding(get: { sheets.current == nil && model.prompt == .systemSettings }, set: { _ in })) {
            SampleSystemSettings(answer: model.answerSystemSettings)
        }
        .sheet(item: $sheets.current, onDismiss: model.refreshMain) { sheet($0) }
    }

    @ViewBuilder private var terminal: some View {
        HStack(alignment: .firstTextBaseline) {
            Text(verbatim: "$ remozio sudo /usr/bin/true").font(.callout.monospaced())
            Spacer()
            if model.command != .waiting { Button("Run in Terminal") { model.runCommand() } }
        }
        switch model.command {
        case .none: EmptyView()
        case .waiting:
            Text("Waiting for approval…").font(.callout.monospaced())
            HStack {
                Text("Your phone:")
                Button("Approve") { model.finishCommand(.approved) }
                Button("Deny") { model.finishCommand(.denied) }
            }
        case .approved: Text("The command ran. Exit code 0.").font(.callout.monospaced())
        case .denied, .expired: Text("The command did not run. Exit code 1.").font(.callout.monospaced())
        }
    }

    @ViewBuilder private func sheet(_ sheet: MainWindowSheets.Sheet) -> some View {
        switch sheet {
        case .setup:
            OrdinarySetupContent(ownerName: "Taylor Rossi", ownerUID: 501,
                savedTargets: model.setupStarted ? SetupTargetUIDs.parse(model.targets) : nil, rows: model.rows,
                notice: model.setupNotice, working: model.setupWorking, retrying: false, completed: model.setupCompleted,
                continuing: model.setupStarted, canStart: model.startBlockedReason == nil,
                startBlockedReason: model.startBlockedReason, canCancel: model.setupWorking && model.setupNotice == .running,
                canClose: !model.setupWorking, targets: $model.targets, policyAccepted: $model.policyAccepted,
                custodyAccepted: $model.custodyAccepted, onRefresh: model.refreshSetup, onStart: model.startSetup,
                onCancel: model.cancelSetup, onClose: { sheets.current = nil })
                .samplePrompts(model)
        case .pairing:
            pairing(title: nil) { sheets.current = nil }
        case .pairedPhones:
            PairedPhonesSheet(openChannel: { model.phones }, expiredRePairs: .init(load: { [] }, discard: { _ in }),
                rePairSheet: { _, _, title in AnyView(SampleRePair(content: { close in AnyView(pairing(title: title, close: close)) })) })
        case .importSetup:
            VStack(alignment: .leading, spacing: 16) {
                Text("Not in the sample").font(.title2)
                Text("The installed app has a screen here. The sample leaves it out.")
                Button("Close") { sheets.current = nil }.keyboardShortcut(.cancelAction)
            }
            .padding(24)
        }
    }

    private func pairing(title: String?, close: @escaping () -> Void) -> some View {
        VStack(spacing: 0) {
            PairingSheetContent(state: model.pairing, working: model.pairingWorking, onSelect: model.selectPhone,
                onConfirm: model.confirmPairing, onClose: { model.stopPairing(); close() }, rePairTitle: title)
            if model.phoneShowsCode {
                SampleStrip {
                    Text("Your phone shows:")
                    Text(verbatim: SampleModel.codePrefix + " " + SampleModel.codeSuffix).font(.title3.monospaced())
                }
            }
        }
        .task { model.startPairing() }
        .samplePrompts(model)
    }

    private func perform(_ action: MainWindowState.Action) {
        switch action {
        case .setUp: Task { if await model.enableSetupService() { sheets.open(.setup) } }
        case .openSystemSettings: model.openSystemSettings()
        case .tryAgain: model.refreshMain()
        case .finishSetup, .checkSetup: sheets.open(.setup)
        case .startServices: model.startServices()
        case .pairPhone: sheets.open(.pairing)
        case .showPhones: sheets.open(.pairedPhones)
        }
    }
}

private struct SampleRePair: View {
    @Environment(\.dismiss) private var dismiss
    let content: (@escaping () -> Void) -> AnyView
    var body: some View { content { dismiss() } }
}

/// Marks what the sample adds around the real view, so that nobody takes it for a part of Remozio.
struct SampleStrip<Content: View>: View {
    @ViewBuilder let content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("SAMPLE CONTROLS · NOT PART OF REMOZIO").font(.caption2.weight(.semibold)).foregroundStyle(.secondary)
            content
        }
        .font(.callout)
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .overlay(Rectangle().strokeBorder(.secondary, style: StrokeStyle(lineWidth: 1, dash: [4, 3])))
        .padding(12)
    }
}

private extension View {
    func samplePrompts(_ model: SampleModel) -> some View {
        sheet(isPresented: Binding(get: { model.prompt == .administrator }, set: { _ in })) {
            SampleAdministratorPrompt(answer: model.answerAdministrator)
        }
    }
}

/// Stands in for the macOS administrator prompt. It never asks for a real password.
private struct SampleAdministratorPrompt: View {
    let answer: (Bool) -> Void
    @State private var text = ""
    var body: some View {
        SampleStrip {
            Text("Here macOS asks for the administrator password.").font(.headline)
            Text("Do not type a real password. Type sample.").foregroundStyle(.secondary)
            TextField("Type sample", text: $text).onSubmit(submit)
            HStack {
                Spacer()
                Button("Cancel") { answer(false) }.keyboardShortcut(.cancelAction)
                Button("OK", action: submit).keyboardShortcut(.defaultAction).disabled(text != "sample")
            }
        }
        .frame(width: 340)
        .interactiveDismissDisabled()
    }
    private func submit() { if text == "sample" { answer(true) } }
}

private struct SampleSystemSettings: View {
    let answer: (Bool) -> Void
    @State private var allowed = false
    var body: some View {
        SampleStrip {
            Text("Here System Settings opens at Login Items & Extensions.").font(.headline)
            Text("Allow in the Background").foregroundStyle(.secondary)
            Toggle("Remozio", isOn: $allowed).toggleStyle(.switch)
            HStack { Spacer(); Button("Go back to Remozio") { answer(allowed) }.keyboardShortcut(.defaultAction) }
        }
        .frame(width: 400)
        .interactiveDismissDisabled()
    }
}
#endif
