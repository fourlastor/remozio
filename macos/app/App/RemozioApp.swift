import AppKit
import RemozioCore
import SwiftUI

@main
struct RemozioApp: App {
    @NSApplicationDelegateAdaptor(RemozioApplicationDelegate.self) private var applicationDelegate
    @State private var presence = PresenceControls()
    @State private var login = MacLoginItemControls()
    @State private var setup = MacSetupServiceControls()
    @State private var sheets = MainWindowSheets(Self.previewsAccountSetup ? .setup : nil)
    @AppStorage(PortableAppPreferences.menuBarKey) private var showMenuBarExtra = true

    init() { Look.registerFont() }

    private static var previewsAccountSetup: Bool {
        #if DEBUG
        CommandLine.arguments.contains("--preview-account-setup")
        #else
        false
        #endif
    }

    private var menuBarVisibility: Binding<Bool> {
        Binding(get: { applicationDelegate.allowsPreferenceWrites && showMenuBarExtra }, set: { visible in
            // SwiftUI can update the binding while removing the menu bar scene.
            guard applicationDelegate.allowsPreferenceWrites else { return }
            showMenuBarExtra = visible
        })
    }

    var body: some Scene {
        Window("Remozio", id: "main") {
            MainWindow(presence: presence, setup: setup, recovery: applicationDelegate.recovery, sheets: sheets)
                .task { presence.start() }
                .windowFullScreenBehavior(.disabled)
        }
        .windowResizability(.contentSize)
        .commands { MainWindowCommands(presence: presence, setup: setup, sheets: sheets) }

        MenuBarExtra(isInserted: menuBarVisibility) {
            RemozioMenu(display: presence.display, setMode: presence.setMode)
                .task { presence.start() }
        } label: {
            Image(nsImage: Look.menuBarImage(available: presence.display.available))
        }

        Settings {
            Form {
                Section {
                    Toggle("Show Remozio in the menu bar", isOn: menuBarVisibility)
                    Text("You can always open Remozio from the Dock or Applications.")
                        .foregroundStyle(.secondary)
                }
                LoginItemSettingsSection(controls: login)
                PresenceSettingsSection(controls: presence)
                CommandCallerSettingsForm()
                AuditUpgradeSettingsSection()
                PushRelaySettingsSection()
                UninstallSettingsSection(terminate: applicationDelegate.terminateAfterUninstall)
            }
            .formStyle(.grouped)
            .frame(minWidth: 440, idealWidth: 500, minHeight: 240)
        }
    }
}

@MainActor
final class RemozioApplicationDelegate: NSObject, NSApplicationDelegate {
    private enum Termination { case idle, closingRecovery, uninstallCompleted }

    let recovery = MacSetupRecoveryControls()
    private var termination = Termination.idle

    var allowsPreferenceWrites: Bool { termination != .uninstallCompleted }

    func terminateAfterUninstall(preferencesDomain: String?) {
        let replyPending = termination == .closingRecovery
        termination = .uninstallCompleted
        if let preferencesDomain {
            UserDefaults.standard.removePersistentDomain(forName: preferencesDomain)
        }
        if replyPending {
            NSApp.reply(toApplicationShouldTerminate: true)
        } else {
            NSApp.terminate(nil)
        }
    }

    /// By default, an app with one main window quits when that window closes. The menu bar entry must stay.
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if termination == .uninstallCompleted { return .terminateNow }
        guard termination == .idle else { return .terminateLater }
        termination = .closingRecovery
        Task {
            await recovery.close()
            guard termination == .closingRecovery else { return }
            sender.reply(toApplicationShouldTerminate: true)
        }
        return .terminateLater
    }
}

private struct CommandCallerSettingsForm: View {
    private typealias Field = CommandFrontendCallerSettings.Field

    @State private var installationDefaults: CommandFrontendCallerSettings?
    @State private var saved: [String: Any] = [:]
    @State private var edits: [Field: String] = [:]
    @State private var problem: CommandFrontendCallerSettingsError?
    @FocusState private var focused: Field?

    var body: some View {
        Section("Command caller") {
            Group {
                let mode = binding(.ioMode)
                Picker(LocalizedStringKey(Field.ioMode.title), selection: mode) {
                    if !["pty", "pipes"].contains(mode.wrappedValue) {
                        Text("Choose a value").tag(mode.wrappedValue)
                    }
                    Text("Terminal (PTY)").tag("pty")
                    Text("Pipes").tag("pipes")
                }
                .focused($focused, equals: .ioMode)
                let disconnect = binding(.disconnectBehavior)
                Picker(LocalizedStringKey(Field.disconnectBehavior.title), selection: disconnect) {
                    if !["terminate", "continue"].contains(disconnect.wrappedValue) {
                        Text("Choose a value").tag(disconnect.wrappedValue)
                    }
                    Text("Terminate the command").tag("terminate")
                    Text("Let the command continue").tag("continue")
                }
                .focused($focused, equals: .disconnectBehavior)
                ForEach(Array(Field.allCases.dropFirst(2)), id: \.self) { field in
                    TextField(LocalizedStringKey(field.title), text: binding(field))
                        .focused($focused, equals: field)
                }
            }
            .disabled(installationDefaults == nil)
            Text("These settings apply to new CLI invocations. They do not limit command runtime or change approval expiry.")
                .foregroundStyle(.secondary)
            if installationDefaults == nil {
                Text("Command caller defaults are unavailable. Set up Remozio to apply changes.")
                    .foregroundStyle(.secondary)
            } else if let problem {
                Label(problem.message, systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
            HStack {
                Button("Apply", action: apply)
                    .disabled(installationDefaults == nil || edits.isEmpty)
                Button("Cancel", action: reload)
                    .disabled(edits.isEmpty)
                Spacer()
                Button("Reset Command Caller Settings", action: reset)
                    .disabled(!Field.allCases.contains { saved[$0.rawValue] != nil })
            }
        }
        .onAppear(perform: reload)
        .onDisappear { edits.removeAll() }
    }

    private func binding(_ field: Field) -> Binding<String> {
        Binding {
            if let edit = edits[field] { return edit }
            if let raw = saved[field.rawValue] { return raw as? String ?? "" }
            return installationDefaults?.text(for: field) ?? ""
        } set: { value in
            edits[field] = value
            problem = nil
        }
    }

    private func reload() {
        edits.removeAll()
        focused = nil
        problem = nil
        if let domain = Bundle.main.bundleIdentifier {
            saved = UserDefaults.standard.persistentDomain(forName: domain) ?? [:]
        }
        installationDefaults = try? CommandFrontendCallerSettings.loadInstallationDefaults()
        guard let installationDefaults else { return }
        do {
            _ = try installationDefaults.applying([:], to: saved)
        } catch {
            problem = error as? CommandFrontendCallerSettingsError ?? .invalidPreferences
        }
    }

    private func apply() {
        guard let domain = Bundle.main.bundleIdentifier else { return }
        let defaults = UserDefaults.standard
        installationDefaults = try? CommandFrontendCallerSettings.loadInstallationDefaults()
        guard let installationDefaults else { return }
        do {
            let current = defaults.persistentDomain(forName: domain) ?? [:]
            let validated = try installationDefaults.applying(edits, to: current)
            defaults.setPersistentDomain(validated, forName: domain)
            reload()
        } catch {
            let failure = error as? CommandFrontendCallerSettingsError ?? .invalidPreferences
            problem = failure
            focused = failure.field
        }
    }

    private func reset() {
        guard let domain = Bundle.main.bundleIdentifier else { return }
        let defaults = UserDefaults.standard
        let current = defaults.persistentDomain(forName: domain) ?? [:]
        defaults.setPersistentDomain(CommandFrontendCallerSettings.resettingOverrides(in: current), forName: domain)
        reload()
    }
}

private struct MainWindowCommands: Commands {
    @Environment(\.openWindow) private var openWindow
    let presence: PresenceControls
    let setup: MacSetupServiceControls
    let sheets: MainWindowSheets

    var body: some Commands {
        CommandMenu("Phones") { items(.phones) }
        CommandMenu("Setup") { items(.setup) }
    }

    private func items(_ group: MainWindowMenuItems.Group) -> some View {
        MainWindowMenuItems(sheets: sheets, connected: presence.status != nil, setupEnabled: setup.state == .enabled,
            groups: [group], beforeOpening: { openWindow(id: "main") })
    }
}

private struct MainWindow: View {
    @Environment(\.scenePhase) private var scenePhase
    let presence: PresenceControls
    let setup: MacSetupServiceControls
    let recovery: MacSetupRecoveryControls
    @Bindable var sheets: MainWindowSheets
    @State private var rePairControls = MacPairingControls()
    @State private var setupChecked = false
    @State private var services = MacServiceControls()
    @State private var phones: PairedPhoneSnapshot?
    @State private var phonesUnavailable = false

    var body: some View {
        MainWindowContent(state: state, notificationsMayBeLate: presence.status != nil && lateNotifications, onAction: perform)
            .toolbar {
                Menu("More", systemImage: "ellipsis") {
                    MainWindowMenuItems(sheets: sheets, connected: presence.status != nil, setupEnabled: setup.state == .enabled)
                    Divider()
                    SettingsLink()
                }
                .menuIndicator(.hidden)
            }
            .task { await refreshSetup() }
            .onAppActivation { Task { await refreshSetup() } }
            .task(id: setup.state) {
                // System Settings can stay next to this window, so the app may not become active after the approval.
                while setup.state == .requiresApproval {
                    do { try await Task.sleep(for: .seconds(1)) } catch { return }
                    await setup.refreshAfterApproval()
                }
            }
            .onChange(of: presence.status?.binding) {
                phones = nil
                phonesUnavailable = false
            }
            .task(id: phonesBinding) {
                guard let binding = phonesBinding else { return }
                while !Task.isCancelled {
                    do {
                        let current = try await readPhones(binding)
                        guard !Task.isCancelled, phonesBinding == binding else { return }
                        phones = current
                        phonesUnavailable = false
                    } catch {
                        guard !Task.isCancelled, phonesBinding == binding else { return }
                        phones = nil
                        phonesUnavailable = true
                    }
                    do { try await Task.sleep(for: .seconds(10)) } catch { return }
                }
            }
            .task(id: servicesReading) {
                guard let reading = servicesReading else { return }
                while !Task.isCancelled {
                    await services.refresh(authorityAnswers: reading.authorityAnswers)
                    let settled = reading.authorityAnswers && services.problem == nil
                    do { try await Task.sleep(for: .seconds(settled ? 30 : 5)) } catch { return }
                }
            }
            .sheet(item: $sheets.current) { sheet in
                switch sheet {
                case .pairing: PairingSheet()
                case .pairedPhones: PairedPhonesSheet(rePairControls: rePairControls)
                case .setup: OrdinarySetupSheet { AccountSetupSheet() }
                case .auditHistory: AuditUpgradeSheet()
                case .recovery: SetupRecoverySheet(controls: recovery)
                case .importSetup:
                    SetupFilePreview(setup: setup, accountPreparation: { AnyView(AccountSetupSheet(importingSetupFile: true)) })
                }
            }
    }

    private var state: MainWindowState {
        .init(service: setupChecked ? setup.state : nil, operation: setup.operation, notice: setup.notice,
            configured: presence.checked ? presence.configured : nil, problem: services.problem,
            destination: presence.status?.routing.destination,
            phones: phones.map { .init($0) }, phonesUnavailable: phonesUnavailable)
    }

    private var lateNotifications: Bool {
        guard let phones else { return false }
        return !phones.phones.isEmpty && phones.gatewayRevocationStatus.health != .clear
    }

    private func perform(_ action: MainWindowState.Action) {
        switch action {
        case .setUp:
            Task {
                if setup.state != .enabled { await setup.enable() }
                if setup.state == .enabled { sheets.open(.setup) }
            }
        case .openSystemSettings: setup.openSettings()
        case .tryAgain: Task { await refreshSetup() }
        case .checkSetup: sheets.open(.setup)
        case .startServices: Task { await services.start() }
        case .pairPhone: sheets.open(.pairing)
        case .showPhones: sheets.open(.pairedPhones)
        }
    }

    private func refreshSetup() async {
        await setup.refresh()
        setupChecked = true
    }

    /// A sheet can use the same connection, so the window does not read while one is open.
    private var phonesBinding: AuthorityPresenceBinding? {
        guard scenePhase == .active, sheets.current == nil else { return nil }
        return presence.status?.binding
    }

    private struct ServicesReading: Equatable { let authorityAnswers: Bool }

    /// Only a completed setup has services to report, and only the setup service can report them.
    private var servicesReading: ServicesReading? {
        guard scenePhase == .active, sheets.current == nil, setup.state == .enabled, presence.checked, presence.configured else { return nil }
        return .init(authorityAnswers: presence.status != nil)
    }

    private func readPhones(_ binding: AuthorityPresenceBinding) async throws -> PairedPhoneSnapshot {
        let channel = try AuthorityPairingChannel.forCurrentAccount()
        defer { channel.abort() }
        let context = try await channel.start()
        guard context.macID == binding.macID, context.accountID == binding.accountID else {
            throw AuthorityPairingChannelError.wrongAccount
        }
        return try await channel.pairedPhonesForManagement()
    }
}

private struct LoginItemSettingsSection: View {
    let controls: MacLoginItemControls
    var body: some View {
        Section("Start at login") {
            Toggle("Open Remozio at login", isOn: Binding(
                get: { controls.state.registered },
                set: { enabled in Task { await controls.setEnabled(enabled) } }))
                .disabled(controls.changing)
            statusText.foregroundStyle(.secondary)
            if controls.changing { ProgressView("Updating login setting…") }
            if controls.state == .requiresApproval {
                Button("Open Login Items settings") { controls.openSettings() }
                    .disabled(controls.changing)
            }
            if controls.notice != nil {
                Label("Could not change the login setting. Review its current status and try again.", systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.red)
            }
            Button("Refresh login status") { controls.refresh() }
                .disabled(controls.changing)
        }
        .task { controls.refresh() }
        .onAppActivation { controls.refresh() }
    }
    private var statusText: Text {
        switch controls.state {
        case .notRegistered: Text("Remozio will not open automatically at login.")
        case .enabled: Text("macOS allows Remozio to open at login.")
        case .requiresApproval: Text("Waiting for your approval in Login Items settings.")
        case .notFound: Text("macOS could not find the login item.")
        case .unknown: Text("Login status is unavailable. Refresh to try again.")
        }
    }
}

private struct AccountSetupSheet: View {
    private let importingSetupFile: Bool
    init(importingSetupFile: Bool = false) { self.importingSetupFile = importingSetupFile }
    @Environment(\.dismiss) private var dismiss
    @State private var controls = MacAccountSetupControls()
    @State private var fileCustodyAccepted = false
    @State private var targets = "0"
    @State private var accepted = false
    @State private var work: Task<Void, Never>?
    private var request: AccountEnrollmentRequest? {
        if let progress = controls.progress {
            return try? .init(allowedTargetUIDs: progress.allowedTargetUIDs, independentPolicyDisclosureAccepted: true)
        }
        guard let values = SetupTargetUIDs.parse(targets) else { return nil }
        return try? .init(allowedTargetUIDs: values, independentPolicyDisclosureAccepted: accepted)
    }
    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    Text("Set up command approvals").sheetTitle()
                    Text("Remozio uses its own command policy. It does not inherit sudoers restrictions.")
                    Text("A paired phone can approve commands for this Mac account as the target users selected below.")
                        .foregroundStyle(.secondary)
                    if let progress = controls.progress {
                        VStack(alignment: .leading, spacing: 12) {
                            Text("Saved target UIDs").font(.headline)
                            Text(verbatim: progress.allowedTargetUIDs.sorted().map(String.init).joined(separator: ", "))
                                .textSelection(.enabled)
                            Label("Command permissions saved", systemImage: "checkmark.circle")
                            Label(progress.keyPrepared ? "Authority key prepared" : "Authority key pending",
                                  systemImage: progress.keyPrepared ? "checkmark.circle" : "circle")
                            Label(progress.storagePrepared ? "Account storage prepared" : "Account storage pending",
                                  systemImage: progress.storagePrepared ? "checkmark.circle" : "circle")
                        }
                        if progress.storagePrepared {
                            Label(controls.services?.complete == true ? "Service accounts prepared" : "Service accounts pending",
                                  systemImage: controls.services?.complete == true ? "checkmark.circle" : "circle")
                            Text("Remozio creates two hidden service accounts with disabled login, one for transport and one for push delivery.")
                                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            if controls.services?.complete == true && !importingSetupFile {
                                Label(controls.runtime?.configurationPublished == true ? "Runtime files prepared" : "Runtime files pending",
                                      systemImage: controls.runtime?.configurationPublished == true ? "checkmark.circle" : "circle")
                                if controls.runtime?.configurationPublished != true {
                                    Text("The transport TLS key will use a private file. Remozio keeps the authority key in hardware. File access can expose the transport key.")
                                        .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                    Toggle("I accept private file storage for the transport TLS key", isOn: $fileCustodyAccepted)
                                        .fixedSize(horizontal: false, vertical: true).disabled(controls.working || !controls.loaded)
                                }
                            }
                            if importingSetupFile {
                                Text("Return to the setup file after the service accounts are prepared. Import will prepare the runtime with the reviewed settings.")
                                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            } else if controls.runtime?.configurationPublished == true {
                                Label(controls.activation?.jobsRegistered == true ? "Service registration saved" : "Services not registered",
                                      systemImage: controls.activation?.jobsRegistered == true ? "checkmark.circle" : "circle")
                                Text("Start the authority and transport services for this account. Restore keeps the saved identity and registers any missing matching jobs.")
                                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                                Text("The main window checks the live authority connection separately. Pair a phone after the services connect. Configure push notifications separately in Settings.")
                                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            } else {
                                Text("Preparation does not start services, pair a phone or enable command execution. Configure push notifications separately in Settings.")
                                    .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    } else {
                        TextField("Allowed target UIDs", text: $targets).disabled(controls.working || !controls.loaded)
                        Text("0 is root. Separate multiple UIDs with commas.")
                            .font(.callout).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                        Toggle("I accept the separate Remozio command policy for these target users", isOn: $accepted)
                            .fixedSize(horizontal: false, vertical: true).disabled(controls.working || !controls.loaded)
                    }
                    if controls.working { ProgressView("Preparing account setup…").controlSize(.small) }
                    if controls.failed {
                        Label("Could not confirm setup. Refresh to read retained progress before trying again.", systemImage: "exclamationmark.triangle")
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(maxHeight: 620)
            HStack {
                Button("Refresh") { run { await controls.refresh() } }.disabled(controls.working)
                Spacer()
                Button("Close") { work?.cancel(); dismiss() }.keyboardShortcut(.cancelAction)
                if controls.progress?.storagePrepared == true {
                    if controls.services?.complete != true {
                        Button("Prepare service accounts…") { run { await controls.prepareServiceAccounts() } }
                            .keyboardShortcut(.defaultAction)
                            .disabled(!controls.loaded || controls.working || controls.services == nil)
                    } else if importingSetupFile {
                        Button("Return to import") { work?.cancel(); dismiss() }.keyboardShortcut(.defaultAction)
                            .disabled(!controls.loaded || controls.working)
                    } else if controls.runtime?.configurationPublished != true {
                        Button("Prepare runtime files…") { run { await controls.prepareRuntime(fileCustodyAccepted: fileCustodyAccepted) } }
                            .keyboardShortcut(.defaultAction)
                            .disabled(!controls.loaded || controls.working || controls.runtime == nil || !fileCustodyAccepted)
                    } else {
                        Button(controls.activation?.jobsRegistered == true ? "Restore services…" : "Start services…") {
                            run { await controls.activateRuntime() }
                        }
                        .keyboardShortcut(.defaultAction)
                        .disabled(!controls.loaded || controls.working || controls.activation == nil)
                    }
                } else {
                    Button(controls.progress == nil ? "Prepare account…" : "Continue setup…") {
                        if let request { run { await controls.prepare(request) } }
                    }
                    .keyboardShortcut(.defaultAction).disabled(!controls.loaded || controls.working || request == nil)
                }
            }
        }
        .padding(24).frame(width: 540)
        .fixedSize(horizontal: false, vertical: true)
        .task { await controls.refresh() }
        .onDisappear { work?.cancel() }
    }
    private func run(_ operation: @escaping @MainActor () async -> Void) {
        work?.cancel()
        work = Task { await operation(); work = nil }
    }
}
