import AppKit
import CryptoKit
import RemozioProtocol
import RemozioCore
import SwiftUI

#if DEBUG
@main
struct RenderSetupPreview {
    @MainActor static func renderAudit(output: URL, app: NSApplication) throws {
        func progress(_ stage: SetupAuditUpgradeProgress.Stage) throws -> SetupAuditUpgradeProgress {
            let limits = try CBORLimits(maxBytes: 2048, maxDepth: 2, maxItems: 64)
            func id(_ byte: UInt8, _ count: Int = 16) -> CBORValue { .bytes(Data(repeating: byte, count: count)) }
            let runtime = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: id(1), 2: id(2), 3: id(3),
                4: id(4), 5: .unsigned(501), 6: id(5), 7: id(6), 8: .boolean(true)]), limits: limits)
            return try .decode(DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(runtime), 2: id(7),
                3: id(8, 32), 4: id(9, 32), 5: .unsigned(stage.rawValue),
                6: .array(stage == .registrationObserved ? [.unsigned(2), .unsigned(4)] : [])]), limits: limits))
        }
        let cases: [(String, SetupAuditUpgradeProgress.Stage?, MacAuditUpgradeActivity?, MacAuditUpgradeNotice?, Bool)] = [
            ("ready", .ready, nil, nil, true), ("waiting", .waitingForQuiescence, nil, nil, true),
            ("files", .filesChanging, nil, nil, true), ("committed", .metadataCommitted, nil, nil, true),
            ("registered", .registrationObserved, nil, nil, false), ("current", .alreadyCurrent, nil, nil, false),
            ("empty", nil, nil, nil, false), ("unknown", nil, nil, .outcomeUnknown, false),
            ("unavailable", nil, nil, .progressUnavailable, false),
            ("changed", nil, nil, .progressChanged, false), ("failed-read", nil, nil, .refreshFailed, false),
            ("running", .ready, .upgrading, nil, false), ("reading", nil, .refreshing, nil, false)
        ]
        for (label, stage, activity, notice, canUpgrade) in cases {
            for dark in [false, true] {
                let name = "audit-" + label + (dark ? "-dark" : "-light")
                let value = try stage.map(progress)
                let view = AuditUpgradeContent(progress: value, loaded: activity == nil && notice == nil,
                    activity: activity, notice: notice, canUpgrade: canUpgrade, onRefresh: {}, onUpgrade: {}, onClose: {})
                app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
                host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: 560, height: 560)
                let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
                window.contentView = host; host.layoutSubtreeIfNeeded()
                RunLoop.current.run(until: Date().addingTimeInterval(0.2)); host.displayIfNeeded()
                guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
                host.cacheDisplay(in: host.bounds, to: bitmap)
                guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
                try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
                print(name + ": inert audit state; frame=\(host.frame); fitting=\(host.fittingSize)")
            }
        }
    }
    @MainActor static func renderMainWindow(output: URL, app: NSApplication) throws {
        let states: [(String, MainWindowState, Bool)] = [
            ("checking", .checking, false), ("needs-installation", .needsInstallation, false), ("needs-setup", .needsSetup, false),
            ("system-approval", .needsSystemApproval, false), ("not-running", .notRunning, false), ("no-phone", .noPhone, false),
            ("new-pairing", .needsNewPairing, false), ("ready", .ready(phones: 1, name: "Pixel 11 Pro"), false),
            ("ready-unnamed", .ready(phones: 1), false), ("ready-late", .ready(phones: 2), true),
            ("ready-local", .readyOnThisMac, false),
            ("services-not-loaded", .services(.notLoaded(startFailed: false)), false),
            ("services-start-failed", .services(.notLoaded(startFailed: true)), false),
            ("services-starting", .services(.starting), false), ("services-turned-off", .services(.turnedOff), false),
            ("services-keep-stopping", .services(.keepsStopping(.code(78))), false),
            ("services-not-answering", .services(.notAnswering), false), ("services-conflicting", .services(.conflicting), false),
        ]
        for (label, state, late) in states {
            for dark in [false, true] {
                let name = "main-" + label + (dark ? "-dark" : "-light")
                let view = MainWindowContent(state: state, notificationsMayBeLate: late, onAction: { _ in })
                app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
                host.appearance = app.appearance; host.frame = NSRect(origin: .zero, size: host.fittingSize)
                let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
                window.contentView = host; host.layoutSubtreeIfNeeded()
                RunLoop.current.run(until: Date().addingTimeInterval(0.2)); host.displayIfNeeded()
                guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
                host.cacheDisplay(in: host.bounds, to: bitmap)
                guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
                try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
                print(name + ": inert main window state; fitting=\(host.fittingSize)")
            }
        }
    }
    @MainActor static func renderAuditSizing(output: URL, app: NSApplication) throws {
        let limits = try CBORLimits(maxBytes: 2048, maxDepth: 2, maxItems: 64), id = Data(repeating: 3, count: 16)
        let runtime = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(id), 2: .bytes(id), 3: .bytes(id),
            4: .bytes(id), 5: .unsigned(501), 6: .bytes(id), 7: .bytes(id), 8: .boolean(true)]), limits: limits)
        let value = try SetupAuditUpgradeProgress.decode(DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(runtime),
            2: .bytes(id), 3: .bytes(Data(repeating: 4, count: 32)), 4: .bytes(Data(repeating: 5, count: 32)),
            5: .unsigned(1), 6: .array([])]), limits: limits))
        for (name, size, width, height) in [("audit-compact", DynamicTypeSize.large, 480.0, 440.0),
                                          ("audit-large-text", .accessibility3, 560.0, 640.0)] {
            let view = AuditUpgradeContent(progress: value, loaded: true, activity: nil, notice: nil, canUpgrade: true,
                onRefresh: {}, onUpgrade: {}, onClose: {}, detailsExpanded: true)
            app.appearance = NSAppearance(named: .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, .light).dynamicTypeSize(size))
            host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: width, height: height)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host; host.layoutSubtreeIfNeeded(); RunLoop.current.run(until: Date().addingTimeInterval(0.2))
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
            print(name + ": inert audit sizing; frame=\(host.frame); fitting=\(host.fittingSize)")
        }
    }
    @MainActor static func renderSettings(output: URL, app: NSApplication) throws {
        let address = "https://push-relay.example.com"
        func relay(_ status: PushRelayControlReply.Status, _ endpoint: String? = address) -> PushRelayDisplay {
            .init(reply: SampleModel.relayReply(status, endpoint: endpoint))
        }
        let ready = PresenceDisplay(mode: .automatic, detail: "New requests go to your phones.")
        let windows: [(String, MacLoginItemState, PresenceDisplay, PushRelayDisplay)] = [
            ("ready", .enabled, ready, relay(.ready)),
            ("login-approval", .requiresApproval, ready, relay(.notConfigured, nil)),
            ("relay-problem", .notRegistered, .init(mode: .present, detail: "New requests stay on this Mac."), relay(.unreachable)),
            ("not-set-up", .notRegistered, .init(detail: "Set up command approvals on this Mac first."), .init(notSetUp: true)),
        ]
        let sheets: [(String, PushRelayDisplay, String)] = [
            ("new", relay(.notConfigured, nil), ""), ("ready", relay(.ready), address), ("not-allowed", relay(.macNotAllowed), address),
        ]
        for dark in [false, true] {
            for (label, login, presence, relay) in windows {
                try render("settings-" + label, dark: dark, output: output, app: app, Form {
                    GeneralSettingsSection(showsMenuBarItem: .constant(true), login: .init(state: login), setLogin: { _ in }, openLoginItems: {})
                    PresenceSettingsSection(display: presence, setMode: { _ in })
                    PushRelaySettingsRow(display: relay, open: {})
                    UninstallSettingsSection(terminate: { _ in })
                }.settingsWindow())
            }
            for (label, permission, allowed) in [("background", MacPermission.background, false), ("disk", .fullDiskAccess, false), ("done", .background, true)] {
                try render("guide-" + label, dark: dark, output: output, app: app, PermissionGuideCard(permission: permission, allowed: allowed, close: {}))
            }
            for (label, display, url) in sheets {
                try render("settings-relay-" + label, dark: dark, output: output, app: app,
                    PushRelaySheet(display: display, url: .constant(url), send: { _ in }, close: {}))
            }
        }
    }
    @MainActor private static func render(_ label: String, dark: Bool, output: URL, app: NSApplication, _ view: some View) throws {
        let name = label + (dark ? "-dark" : "-light")
        app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
        host.appearance = app.appearance; host.frame = NSRect(origin: .zero, size: host.fittingSize)
        let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
        window.contentView = host; host.layoutSubtreeIfNeeded()
        RunLoop.current.run(until: Date().addingTimeInterval(0.2)); host.displayIfNeeded()
        guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
        host.cacheDisplay(in: host.bounds, to: bitmap)
        guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
        try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
        print(name + ": inert settings; fitting=\(host.fittingSize)")
    }
    @MainActor static func renderRecovery(output: URL) throws {
        typealias Status = MacSetupRecoveryControls.StatusSummary
        typealias Attempt = MacSetupRecoveryControls.AttemptSummary
        let cases: [(String, Status, Attempt)] = [
            ("unavailable", .unavailable, .idle), ("no-action", .noAction, .idle), ("busy", .busy, .idle),
            ("restore", .restoreAvailable, .idle), ("pending", .busy, .pending), ("unconfirmed", .unread, .unconfirmed)
        ]
        for (name, status, attempt) in cases {
            for dark in [false, true] {
                let view = SetupRecoveryContent(status: status, attempt: attempt, canRestore: name == "restore",
                    canCheckProgress: attempt == .pending || attempt == .unconfirmed,
                    canStopTracking: attempt == .unconfirmed,
                    onRefresh: {}, onRestore: {}, onProgress: {}, onStopTracking: {}, onClose: {})
                // The panel's native group box requires an AppKit view hierarchy for capture.
                let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                let host = NSHostingView(rootView: view.background(.background)
                    .environment(\.colorScheme, dark ? .dark : .light))
                host.appearance = appearance
                host.frame = NSRect(x: 0, y: 0, width: 500, height: 320)
                let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
                window.appearance = appearance
                window.contentView = host
                defer { window.contentView = nil }
                host.layoutSubtreeIfNeeded()
                RunLoop.current.run(until: Date().addingTimeInterval(0.2))
                host.displayIfNeeded()
                guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
                    throw CocoaError(.fileWriteUnknown)
                }
                host.cacheDisplay(in: host.bounds, to: bitmap)
                guard let png = bitmap.representation(using: .png, properties: [:]) else {
                    throw CocoaError(.fileWriteUnknown)
                }
                let filename = "recovery-" + name + (dark ? "-dark.png" : "-light.png")
                try png.write(to: output.appendingPathComponent(filename))
                print(filename + " rendered from an inert recovery state")
            }
        }
    }

    @MainActor static func renderOrdinarySetup(output: URL, app: NSApplication) throws {
        typealias State = MacOrdinarySetupControls.State
        typealias Notice = MacOrdinarySetupControls.Notice
        let states: [(String, [State], Notice?, Bool)] = [
            ("choices", [.pending, .pending, .pending, .pending], nil, false),
            ("retrying", [.pending, .pending, .pending, .pending], .unavailable, false),
            ("unavailable", [.pending, .pending, .pending, .pending], .unavailable, false),
            ("running", [.done, .done, .running, .pending], .running, true),
            ("incomplete", [.done, .done, .incomplete, .pending], .incomplete, false),
            ("interrupted", [.done, .done, .interrupted, .pending], .interrupted, false),
            ("recovery", [.done, .done, .pending, .pending], .retained, false),
            ("done", [.done, .done, .done, .done], nil, false),
        ]
        app.appearance = NSAppearance(named: .aqua)
        for (name, phases, notice, working) in states {
            let rows = zip(MacOrdinarySetupControls.Phase.allCases, phases).map {
                MacOrdinarySetupControls.Row(phase: $0, state: $1, elapsedMilliseconds: $1 == .running ? 240_000 : nil)
            }
            let retrying = name == "retrying"
            let firstRun = name == "choices" || name == "unavailable" || retrying
            let view = OrdinarySetupContent(ownerName: "Taylor", ownerUID: 501,
                savedTargets: firstRun ? nil : [0], rows: rows,
                notice: notice, working: working, retrying: retrying, completed: name == "done", continuing: !firstRun,
                canStart: !working && notice != .unavailable && notice != .retained,
                startBlockedReason: retrying ? "Setup progress is not available yet. Remozio is trying again."
                    : notice == .unavailable ? "Setup progress is unavailable. Refresh to try again."
                    : notice == .retained ? "This setup needs recovery. Choose Setup recovery… in the Setup menu." : nil,
                canCancel: working, canClose: !working, targets: .constant("0"),
                policyAccepted: .constant(true), custodyAccepted: .constant(true),
                onRefresh: {}, onStart: {}, onCancel: {}, onClose: {})
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, .light))
            host.appearance = app.appearance
            // The sheet takes this size, whatever the size of the window behind it.
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            guard host.frame.width == 560, host.frame.height > 250 else { fatalError("\(name) is squeezed to \(host.frame.size)") }
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
            host.displayIfNeeded()
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else {
                throw CocoaError(.fileWriteUnknown)
            }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else {
                throw CocoaError(.fileWriteUnknown)
            }
            let file = "ordinary-setup-" + name + ".png"
            try png.write(to: output.appendingPathComponent(file))
            window.contentView = nil
            print(file + " rendered from an inert setup state")
        }
    }

    @MainActor static func main() throws {
        if SampleMode.isRequested(bundleIdentifier: Bundle.main.bundleIdentifier) { return SampleApp.main() }
        let mode = CommandLine.arguments.dropFirst(2)
        guard CommandLine.arguments.count >= 2, mode.isEmpty || mode.elementsEqual(["--audit-only"])
            || mode.elementsEqual(["--recovery-only"]) || mode.elementsEqual(["--ordinary-setup-only"]) || mode.elementsEqual(["--main-window-only"]) || mode.elementsEqual(["--settings-only"]) else {
            fatalError("Supply a snapshot output directory and optional --audit-only, --recovery-only, --ordinary-setup-only, --main-window-only or --settings-only")
        }
        let output = URL(fileURLWithPath: CommandLine.arguments[1], isDirectory: true)
        try FileManager.default.createDirectory(at: output, withIntermediateDirectories: true)
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        if mode.first == "--ordinary-setup-only" {
            try renderOrdinarySetup(output: output, app: app)
            return
        }
        if mode.first == "--main-window-only" {
            try renderMainWindow(output: output, app: app)
            return
        }
        if mode.first == "--settings-only" {
            try renderSettings(output: output, app: app)
            return
        }
        if mode.first == "--audit-only" {
            try renderAudit(output: output, app: app)
            try renderAuditSizing(output: output, app: app)
            return
        }
        if mode.isEmpty { try renderMainWindow(output: output, app: app) }
        try renderRecovery(output: output)
        if mode.first == "--recovery-only" { return }
        try renderOrdinarySetup(output: output, app: app)
        let defaults = try SharedSetupDefaults(
            presence: PresenceConfiguration(observationLifetimeMilliseconds: 5000, unavailableGraceMilliseconds: 1000),
            wake: GatewayWakePolicy(maximumEntries: 8, maximumAttempts: 2, minimumEnrollmentIntervalMillis: 1000, maximumLifetimeMillis: 60_000, maximumTTLSeconds: 60),
            delivery: GatewayDeliveryPolicy(maximumFlights: 2, minimumSendIntervalMillis: 100))
        let scope = try SetupCloudflareConfiguration(accountID: String(repeating: "a", count: 32), zoneID: String(repeating: "b", count: 32),
                                                    dnsSuffix: "remozio.example.invalid", apiToken: "synthetic-not-used")
        let preview = PortableSetup(defaults: defaults, cloudflare: scope).preview
        for (name, view) in [
            ("empty-light", SetupFilePreview()),
            ("scope-light", SetupFilePreview(snapshotPreview: preview)),
            ("scope-dark", SetupFilePreview(snapshotPreview: preview)),
            ("error-light", SetupFilePreview(snapshotPreview: nil, snapshotError: "Could not open this setup file. Check the password and use a supported Remozio export.")),
        ] {
            let dark = name.hasSuffix("dark")
            app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
            host.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            host.frame = NSRect(x: 0, y: 0, width: 540, height: name.hasPrefix("scope") ? 590 : 340)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png"))
            window.contentView = nil
            print(name + ": rendered synthetic preview")
        }
        let portableGateway = try GatewayRuntimeSettingsSelection(service: .init(delivery: defaults.delivery,
            probe: .init(maximumAttempts: 2, minimumRetryDelayMillis: 1000, maximumTTLSeconds: 30), wake: defaults.wake),
            activation: .init(wakePollMilliseconds: 2500, wakeTimeoutMilliseconds: 5000))
        let portableDefaults = SharedSetupDefaults(presence: defaults.presence, gateway: portableGateway)
        let portablePreferences = try PortableAppPreferences(preferences: [PortableAppPreferences.menuBarKey: false])
        let portableKeyProcess = Process(), portableKeyPipe = Pipe()
        portableKeyProcess.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        portableKeyProcess.arguments = ["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"]
        portableKeyProcess.standardOutput = portableKeyPipe; portableKeyProcess.standardError = FileHandle.nullDevice
        try portableKeyProcess.run()
        let portableKey = portableKeyPipe.fileHandleForReading.readDataToEndOfFile(); portableKeyProcess.waitUntilExit()
        guard portableKeyProcess.terminationStatus == 0 else { fatalError("Could not generate the disposable preview key") }
        let portableProvider = try SetupFCMConfiguration(project: "remozio-preview", clientEmail: "preview@fixture.iam.gserviceaccount.com",
            privateKeyID: "synthetic-preview-key", privateKeyPEM: String(decoding: portableKey, as: UTF8.self))
        let portableClient = try SetupPushClientConfiguration(projectID: "remozio-preview", senderID: "123456789012", packageName: "dev.sebastiano.remozio.android")
        let portableFull = PortableSetup(defaults: portableDefaults, fcm: portableProvider,
            pushClient: portableClient, appPreferences: portablePreferences).preview
        let portableSettingsOnly = PortableSetup(defaults: portableDefaults).preview
        let portableSparse = PortableSetup(defaults: defaults, appPreferences: portablePreferences).preview
        let portableEmpty = PortableSetup(defaults: defaults, appPreferences: try PortableAppPreferences(preferences: [:])).preview
        for (name, portableScope, bottom) in [
            ("portable-preview-full-light", portableFull, false),
            ("portable-preview-full-dark", portableFull, false),
            ("portable-preview-full-bottom-light", portableFull, true),
            ("portable-preview-full-bottom-dark", portableFull, true),
            ("portable-preview-settings-only-light", portableSettingsOnly, false),
            ("portable-preview-settings-only-dark", portableSettingsOnly, false),
            ("portable-preview-sparse-light", portableSparse, false),
            ("portable-preview-sparse-dark", portableSparse, false),
            ("portable-preview-empty-preferences-light", portableEmpty, false),
            ("portable-preview-empty-preferences-dark", portableEmpty, false),
        ] {
            let dark = name.hasSuffix("dark"), view = SetupFilePreview(snapshotPreview: portableScope)
            app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
            host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: 540, height: 590)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host; host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.5))
            if bottom {
                func portableScroll(_ view: NSView) -> NSScrollView? {
                    if let scroll = view as? NSScrollView { return scroll }
                    for child in view.subviews { if let scroll = portableScroll(child) { return scroll } }
                    return nil
                }
                guard let scroll = portableScroll(host), let document = scroll.documentView else {
                    fatalError("No portable preview scroll view")
                }
                let edge = document.isFlipped ? max(0, document.bounds.height - scroll.contentView.bounds.height) : 0
                scroll.contentView.scroll(to: NSPoint(x: 0, y: edge)); scroll.reflectScrolledClipView(scroll.contentView)
                RunLoop.current.run(until: Date().addingTimeInterval(0.2))
            }
            host.displayIfNeeded()
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
            print(name + ": rendered synthetic portable scope; frame=\(host.frame); fitting=\(host.fittingSize)")
        }
        let combinedScope = PortableSetup(defaults: portableDefaults, fcm: portableProvider, cloudflare: scope,
            pushClient: portableClient, appPreferences: portablePreferences).preview
        for (label, state, bottom) in [
            ("ready", SetupFileImportSnapshot.ready, false),
            ("ready-bottom", .ready, true),
            ("running", .importing, true),
            ("cleanup", .cleanup, true),
            ("unresolved", .reconciliation, true),
            ("completed", .completed, true),
            ("unavailable", .unavailable, true),
            ("refused-tunnel", .rejectedTunnel, false),
            ("refused-access", .rejectedAccess, false),
            ("refused-dns", .rejectedDNS, false),
            ("refused-dns-storage", .rejectedDNS, true),
            ("refused-details-unavailable", .refusalDetailsUnavailable, false),
        ] {
            for dark in [false, true] {
                let name = "setup-import-" + label + (dark ? "-dark" : "-light")
                let view = SetupFilePreview(snapshotPreview: combinedScope, importState: state, acceptedCustody: label != "refused-dns-storage")
                app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
                let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
                host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: 540, height: 640)
                let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
                window.contentView = host; host.layoutSubtreeIfNeeded()
                RunLoop.current.run(until: Date().addingTimeInterval(0.2))
                if bottom {
                    func importScroll(_ view: NSView) -> NSScrollView? {
                        if let scroll = view as? NSScrollView { return scroll }
                        for child in view.subviews { if let scroll = importScroll(child) { return scroll } }
                        return nil
                    }
                    if let scroll = importScroll(host), let document = scroll.documentView {
                        let edge = document.isFlipped ? max(0, document.bounds.height - scroll.contentView.bounds.height) : 0
                        scroll.contentView.scroll(to: NSPoint(x: 0, y: edge)); scroll.reflectScrolledClipView(scroll.contentView)
                    }
                }
                host.displayIfNeeded()
                guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
                host.cacheDisplay(in: host.bounds, to: bitmap)
                guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
                try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
                print(name + ": rendered inert import state")
            }
        }
        func gatewayProgress(stage: Int) throws -> SetupGatewayActivationProgress {
            let id = Data(repeating: 1, count: 16), digest = Data(repeating: 2, count: 32)
            let setup = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("remozio-gateway-setup-progress"),
                2: .bytes(id), 3: .bytes(id), 4: .bytes(id), 5: .bytes(id), 6: .unsigned(501), 7: .bytes(id),
                8: .bytes(digest), 9: stage > 0 ? .bytes(id) : .null,
                10: stage > 0 ? .bytes(digest) : .null, 11: .boolean(stage > 1)]), limits: .init(maxBytes: 640, maxDepth: 1, maxItems: 25))
            let settings = try GatewayRuntimeActivationSettings()
            let bytes = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("remozio-gateway-activation-progress"),
                2: .bytes(setup), 3: stage > 2 ? .bytes(digest) : .null,
                4: stage > 2 ? .bytes(settings.bytes) : .null, 5: .boolean(stage > 2), 6: .boolean(stage > 2)]), limits: .init(maxBytes: 1280, maxDepth: 1, maxItems: 15))
            return try .decode(bytes)
        }
        for (name, stage, loaded, notice) in [
            ("push-empty-light", -1, true, Optional<MacGatewaySetupNotice>.none),
            ("push-provider-light", 0, true, nil),
            ("push-advanced-light", 0, true, nil),
            ("push-journal-light", 1, true, nil),
            ("push-activate-light", 2, true, nil),
            ("push-registered-light", 3, true, nil),
            ("push-registered-dark", 3, true, nil),
            ("push-uncertain-light", 1, false, .operationFailed),
        ] {
            let dark = name.hasSuffix("dark"), progress = stage < 0 ? nil : try gatewayProgress(stage: stage)
            let view = GatewaySetupContent(progress: progress, loaded: loaded, operation: nil, notice: notice,
                cleanupComplete: nil, form: .constant(GatewaySetupForm()), project: nil, importFailed: false, canPrepare: false,
                onImport: {}, onRefresh: {}, onPrepare: {}, onJournal: {}, onActivate: {}, onClose: {}, advanced: name == "push-advanced-light")
            app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
            host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: 560, height: stage == 0 ? 640 : 520)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host; host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.5))
            host.displayIfNeeded()
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
            print(name + ": rendered synthetic push setup state; frame=\(host.frame); fitting=\(host.fittingSize); layout=\(window.contentLayoutRect)")
        }
        let originalSelection = try GatewayRuntimeSettingsSelection(service: .init(delivery: defaults.delivery,
            probe: .init(maximumAttempts: 2, minimumRetryDelayMillis: 1000, maximumTTLSeconds: 30), wake: defaults.wake),
            activation: .init())
        let changedSelection = try GatewayRuntimeSettingsSelection(service: originalSelection.service,
            activation: .init(wakePollMilliseconds: 2500, wakeTimeoutMilliseconds: 5000))
        let savedActivation = try gatewayProgress(stage: 3)
        func settingsProgress(pending: Bool, supported: Bool = true) throws -> SetupGatewaySettingsProgress {
            let id = Data(repeating: 1, count: 16), digest = Data(repeating: 2, count: 32)
            let revision = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("remozio-gateway-settings-revision"),
                2: .bytes(Data(repeating: 3, count: 16)), 3: .bytes(id), 4: .bytes(digest), 5: .unsigned(1),
                6: .bytes(digest), 7: .bytes(changedSelection.bytes), 8: .bytes(digest), 9: .bytes(digest)]),
                limits: .init(maxBytes: 32768, maxDepth: 1, maxItems: 21))
            return try .decode(DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text("remozio-gateway-settings-progress"),
                2: .bytes(savedActivation.bytes), 3: .null, 4: pending ? .bytes(revision) : .null,
                5: pending ? .unsigned(0) : .null, 6: .bytes(originalSelection.bytes), 7: .boolean(supported)]),
                limits: .init(maxBytes: SetupGatewaySettingsProgress.maximumByteCount, maxDepth: 1, maxItems: 17)))
        }
        for (name, pending, changed, width, height) in [
            ("push-settings-saved-light", false, false, 560.0, 680.0),
            ("push-settings-saved-dark", false, false, 560.0, 680.0),
            ("push-settings-changed-light", false, true, 560.0, 680.0),
            ("push-settings-pending-light", true, true, 560.0, 680.0),
            ("push-settings-limits-light", false, false, 560.0, 760.0),
            ("push-settings-narrow-light", true, true, 500.0, 680.0),
            ("push-settings-legacy-light", false, false, 560.0, 740.0),
            ("push-settings-legacy-limits-light", false, false, 560.0, 760.0),
        ] {
            var form = GatewaySetupForm(); form.selectRetained(changed ? changedSelection : originalSelection)
            let dark = name.hasSuffix("dark"), progress = try settingsProgress(pending: pending, supported: !name.contains("legacy"))
            let view = GatewaySetupContent(progress: savedActivation, loaded: true, operation: nil, notice: nil,
                cleanupComplete: nil, form: .constant(form), project: nil, importFailed: false, canPrepare: false,
                onImport: {}, onRefresh: {}, onPrepare: {}, onJournal: {}, onActivate: {}, onClose: {},
                settingsProgress: progress, advanced: name.contains("limits"), wakeLimitsExpanded: name.contains("limits"))
            app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
            host.appearance = app.appearance; host.frame = NSRect(x: 0, y: 0, width: width, height: height)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host; host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.5))
            if name.contains("limits") {
                func findScroll(_ view: NSView) -> NSScrollView? {
                    if let scroll = view as? NSScrollView { return scroll }
                    for child in view.subviews { if let scroll = findScroll(child) { return scroll } }
                    return nil
                }
                if let scroll = findScroll(host), let document = scroll.documentView {
                    let bottom = max(0, document.bounds.height - scroll.contentView.bounds.height)
                    scroll.contentView.scroll(to: NSPoint(x: 0, y: bottom)); scroll.reflectScrolledClipView(scroll.contentView)
                    RunLoop.current.run(until: Date().addingTimeInterval(0.2))
                    print(name + ": scrolled actual native content to the wake limits")
                }
            }
            host.displayIfNeeded()
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png")); window.contentView = nil
            print(name + ": rendered synthetic settings state; frame=\(host.frame); fitting=\(host.fittingSize)")
        }
        for (name, phase, dark) in [
            ("pairing-waiting-light", MacPairingSessionPhase.waitingForPhone, false),
            ("pairing-re-pair-light", MacPairingSessionPhase.waitingForPhone, false),
            ("pairing-two-phones-light", MacPairingSessionPhase.waitingForPhone, false),
            ("pairing-code-light", MacPairingSessionPhase.comparing, false),
            ("pairing-code-dark", MacPairingSessionPhase.comparing, true),
            ("pairing-code-mismatch-light", MacPairingSessionPhase.comparing, false),
            ("pairing-comparison-failed-light", MacPairingSessionPhase.comparisonFailed, false),
            ("pairing-expired-light", MacPairingSessionPhase.expired, false),
            ("pairing-lost-receipt-light", MacPairingSessionPhase.registeredOnMac, false),
            ("pairing-connecting-light", MacPairingSessionPhase.receiptSent, false),
            ("pairing-connection-late-light", MacPairingSessionPhase.receiptSent, false),
            ("pairing-connected-light", MacPairingSessionPhase.receiptSent, false),
            ("pairing-connected-dark", MacPairingSessionPhase.receiptSent, true),
        ] {
            var state = PairingPresentation()
            state.phase = phase
            let invitation = try PairingInvitation(macID: Data(repeating: 1, count: 16),
                accountID: Data(repeating: 2, count: 16), label: "Synthetic Mac",
                authorityPublicKey: P256.Signing.PrivateKey().publicKey.x963Representation,
                transportPublicKey: P256.Signing.PrivateKey().publicKey.x963Representation,
                minimumEnvelopeVersion: 1)
            if phase == .waitingForPhone {
                state.invitationText = try PairingInvitationV2(invitation: invitation, windowID: Data(repeating: 3, count: 16),
                    secret: Data(repeating: 4, count: 32), lifetimeMilliseconds: 120_000).exportText()
                state.invitationIsCredential = true
            }
            state.comparisonCodePrefix = phase == .comparing ? "37MRQ S9XSE 3EMYL" : nil
            state.comparisonMismatch = name == "pairing-code-mismatch-light"
            state.remainingSeconds = 42
            state.phoneName = "Pixel 11 Pro"
            state.firstConnection = name.contains("late") ? .late : name.contains("connected") ? .connected : .waiting
            state.phones = [.init(id: Data(repeating: 1, count: 16), title: "Pixel 11 Pro")]
            if name.contains("two-phones") { state.phones.append(.init(id: Data(repeating: 2, count: 16), title: "Ada’s phone")) }
            let view = PairingSheetContent(state: state, working: false, onSelect: { _ in }, onConfirm: { _ in }, onClose: {},
                rePairTitle: name == "pairing-re-pair-light" ? "Pixel 11 Pro" : nil)
            app.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
            let host = NSHostingView(rootView: view.background(.background).environment(\.colorScheme, dark ? .dark : .light))
            host.appearance = app.appearance
            host.frame = NSRect(origin: .zero, size: host.fittingSize)
            let window = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            window.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.current.run(until: Date().addingTimeInterval(0.2))
            guard let bitmap = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { fatalError("No bitmap") }
            host.cacheDisplay(in: host.bounds, to: bitmap)
            guard let png = bitmap.representation(using: .png, properties: [:]) else { fatalError("No PNG") }
            try png.write(to: output.appendingPathComponent(name + ".png"))
            window.contentView = nil
            print(name + ": rendered synthetic pairing state; size=\(host.frame.size)")
        }
    }
}

#else
@main
struct RenderSetupPreviewUnavailable {
    static func main() { fatalError("Synthetic snapshots require a Debug build") }
}
#endif
