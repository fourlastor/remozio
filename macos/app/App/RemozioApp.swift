import AppKit
import RemozioCore
import SwiftUI

@main
struct RemozioApp: App {
    @NSApplicationDelegateAdaptor(RemozioApplicationDelegate.self) private var applicationDelegate
    @State private var presence = PresenceControls()
    @State private var login = MacLoginItemControls()
    @State private var setup = MacSetupServiceControls()
    @AppStorage(PortableAppPreferences.menuBarKey) private var showMenuBarExtra = true

    private var menuBarVisibility: Binding<Bool> {
        Binding(get: { applicationDelegate.allowsPreferenceWrites && showMenuBarExtra }, set: { visible in
            // SwiftUI can update the binding while removing the menu bar scene.
            guard applicationDelegate.allowsPreferenceWrites else { return }
            showMenuBarExtra = visible
        })
    }

    var body: some Scene {
        Window("Remozio", id: "main") {
            SetupOverview(presence: presence, setup: setup, recovery: applicationDelegate.recovery)
                .task { presence.start() }
        }
        .defaultSize(width: 600, height: 440)
        .windowResizability(.contentMinSize)

        MenuBarExtra("Remozio", systemImage: "hand.raised", isInserted: menuBarVisibility) {
            RemozioMenu(presence: presence)
                .task { presence.start() }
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
                UninstallSettingsSection(applicationDelegate: applicationDelegate)
            }
            .formStyle(.grouped)
            .frame(minWidth: 440, idealWidth: 500, minHeight: 240)
        }
    }
}

private struct UninstallSettingsSection: View {
    let applicationDelegate: RemozioApplicationDelegate
    @State private var showingUninstall = false
    @State private var uninstallControls = MacUninstallControls()
    @State private var settingsWindowNumber: Int?
    @State private var completionMessage = String(localized: "Remozio was removed")
    @State private var fullDiskAccessWarning = String(localized: "If Remozio is still listed under Full Disk Access in System Settings, remove it.")
    @State private var preferencesDomain = Bundle.main.bundleIdentifier

    private var removalCompleted: Bool {
        if case .completed? = uninstallControls.removalResult { true } else { false }
    }

    var body: some View {
        Section("Uninstall") {
            Button("Uninstall Remozio…") {
                settingsWindowNumber = NSApp.keyWindow?.windowNumber
                uninstallControls = MacUninstallControls()
                showingUninstall = true
            }
            .disabled(removalCompleted)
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
                applicationDelegate.terminateAfterUninstall(preferencesDomain: preferencesDomain)
            }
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

private struct SetupOverview: View {
    @Environment(\.scenePhase) private var scenePhase
    let presence: PresenceControls
    let setup: MacSetupServiceControls
    @State private var showingSetupPreview = false
    @State private var showingPairing = false
    @State private var rePairControls = MacPairingControls()
    @State private var showingPairedPhones = false
    @State private var gatewayRevocationStatus: GatewayRevocationStatus?
    @State private var gatewayStatusUnavailable = false
    let recovery: MacSetupRecoveryControls
    @State private var showingAuditUpgrade = false
    @State private var showingSetupRecovery = false
    @State private var showingAccountSetup = {
        #if DEBUG
        CommandLine.arguments.contains("--preview-account-setup")
        #else
        false
        #endif
    }()
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                VStack(alignment: .leading, spacing: 8) {
                    Text("Remozio").font(.largeTitle).accessibilityAddTraits(.isHeader)
                    Text("Approvals from your Macs, on your Android devices.")
                        .font(.title3).foregroundStyle(.secondary)
                }
                GroupBox {
                    VStack(alignment: .leading, spacing: 12) {
                        Label(presence.status != nil ? "This Mac’s authority is connected" : presence.configured ? "This Mac’s authority is unavailable" : "This Mac is not configured", systemImage: "macbook.and.iphone")
                            .font(.headline)
                        Divider()
                        SetupServiceSection(controls: setup)
                        if presence.status != nil {
                            if let gatewayRevocationStatus {
                                GatewayRevocationWarning(status: gatewayRevocationStatus)
                            }
                            if gatewayStatusUnavailable {
                                Text("Gateway delivery status unavailable.").foregroundStyle(.secondary)
                            }
                        }
                        if setup.state == .enabled {
                            Button("Set up command approvals…") { showingAccountSetup = true }
                            Button("Audit history setup…") { showingAuditUpgrade = true }
                            Button("Setup recovery…") { showingSetupRecovery = true }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(12)
                }
                HStack(spacing: 12) {
                    Button("Pair a phone…") { showingPairing = true }
                    Button("Paired phones…") { showingPairedPhones = true }
                    Button("Import setup file…") { showingSetupPreview = true }
                }
                HStack {
                    SettingsLink()
                    Spacer()
                    Text("Development build").font(.caption).foregroundStyle(.secondary)
                }
            }
            .padding(28)
            .frame(maxWidth: 720)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .frame(minWidth: 440, minHeight: 340)
        .onChange(of: presence.status?.binding) {
            gatewayRevocationStatus = nil
            gatewayStatusUnavailable = false
        }
        .task(id: gatewayStatusBinding) {
            guard let binding = gatewayStatusBinding else { return }
            while !Task.isCancelled {
                do {
                    let status = try await readGatewayStatus(binding)
                    guard !Task.isCancelled, gatewayStatusBinding == binding else { return }
                    gatewayRevocationStatus = status
                    gatewayStatusUnavailable = false
                } catch {
                    guard !Task.isCancelled, gatewayStatusBinding == binding else { return }
                    gatewayStatusUnavailable = true
                }
                do { try await Task.sleep(for: .seconds(10)) } catch { return }
            }
        }
        .sheet(isPresented: $showingPairing) { PairingSheet() }
        .sheet(isPresented: $showingPairedPhones) { PairedPhonesSheet(rePairControls: rePairControls) }
        .sheet(isPresented: $showingSetupPreview) {
            SetupFilePreview(setup: setup, accountPreparation: { AnyView(AccountSetupSheet(importingSetupFile: true)) })
        }
        .sheet(isPresented: $showingAccountSetup) { OrdinarySetupSheet { AccountSetupSheet() } }
        .sheet(isPresented: $showingAuditUpgrade) { AuditUpgradeSheet() }
        .sheet(isPresented: $showingSetupRecovery) { SetupRecoverySheet(controls: recovery) }
    }

    private var gatewayStatusBinding: AuthorityPresenceBinding? {
        guard scenePhase == .active, !showingPairing, !showingPairedPhones else { return nil }
        return presence.status?.binding
    }

    private func readGatewayStatus(_ binding: AuthorityPresenceBinding) async throws -> GatewayRevocationStatus {
        let channel = try AuthorityPairingChannel.forCurrentAccount()
        defer { channel.abort() }
        let context = try await channel.start()
        guard context.macID == binding.macID, context.accountID == binding.accountID else {
            throw AuthorityPairingChannelError.wrongAccount
        }
        return try await channel.gatewayRevocationStatus()
    }
}

private struct RemozioMenu: View {
    @Environment(\.openWindow) private var openWindow
    let presence: PresenceControls

    var body: some View {
        Text(presence.headline)
        if presence.status != nil {
            Button("Automatic") { Task { await presence.setMode(.automatic) } }
                .disabled(presence.changing)
            Button("Present") { Task { await presence.setMode(.present) } }
                .disabled(presence.changing)
            Button("Away") { Task { await presence.setMode(.away) } }
                .disabled(presence.changing)
        }
        if let notice = presence.notice { Text(notice) }
        Divider()
        Button("Open Remozio") {
            openWindow(id: "main")
            NSApplication.shared.activate()
        }
        SettingsLink()
        Divider()
        Button("Quit Remozio") { NSApplication.shared.terminate(nil) }
            .keyboardShortcut("q")
    }
}

private struct LoginItemSettingsSection: View {
    @Environment(\.scenePhase) private var scenePhase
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
        .onChange(of: scenePhase) { _, next in
            if next == .active { controls.refresh() }
        }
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

private struct SetupServiceSection: View {
    @Environment(\.scenePhase) private var scenePhase
    let controls: MacSetupServiceControls

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Mac setup service").font(.headline)
            statusText.foregroundStyle(.secondary)
            if let operation = controls.operation {
                switch operation {
                case .inspecting: ProgressView("Checking setup service…")
                case .registering: ProgressView("Enabling setup service…")
                }
            }
            HStack {
                if controls.state == .notRegistered {
                    Button("Enable setup service") { Task { await controls.enable() } }
                        .buttonStyle(.borderedProminent)
                }
                if controls.state == .requiresApproval {
                    Button("Approve in System Settings…") { controls.openSettings() }
                        .buttonStyle(.borderedProminent)
                }
                Button("Refresh setup status") { Task { await controls.refresh() } }
            }
            .disabled(controls.operation != nil)
            if let notice = controls.notice {
                switch notice {
                case .inspectionFailed:
                    Label("Could not check the setup service. Refresh to try again.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                case .registrationFailed:
                    Label("Could not finish enabling the setup service. Review its current status before trying again.", systemImage: "exclamationmark.triangle")
                        .foregroundStyle(.red)
                }
            }
        }
        .task { await controls.refresh() }
        .onChange(of: scenePhase) { _, next in
            if next == .active { Task { await controls.refresh() } }
        }
    }
    private var statusText: Text {
        switch controls.state {
        case .requiresInstallation:
            Text("Install Remozio with its package, then open the installed app.")
        case .notRegistered:
            Text("Enable the setup service to continue setting up this Mac. macOS requires administrator approval.")
        case .requiresApproval:
            Text("Approve Remozio in Login Items & Extensions, then return here.")
        case .enabled:
            Text("macOS allows the setup service to run. Prepare command approvals for this account.")
        case .notFound:
            Text("macOS could not find the setup service. Reinstall Remozio with its package.")
        case .unavailable:
            Text("The setup service status is unavailable. Refresh to try again.")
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
                    Text("Set up command approvals").font(.title2).accessibilityAddTraits(.isHeader)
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
        .task { await controls.refresh() }
        .onDisappear { work?.cancel() }
    }
    private func run(_ operation: @escaping @MainActor () async -> Void) {
        work?.cancel()
        work = Task { await operation(); work = nil }
    }
}
