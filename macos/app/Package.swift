// swift-tools-version: 6.2
import PackageDescription

// Synthetic offscreen previews. This is not the application product or an installer.
let package = Package(name: "SetupPreviewSnapshots", platforms: [.macOS("26.0")],
    dependencies: [.package(path: "../core")],
    targets: [.executableTarget(name: "SetupPreviewSnapshots", dependencies: [.product(name: "RemozioCore", package: "core")],
        path: ".", exclude: ["Authority", "Setup", "Gateway", "Transport", "CommandChild", "CommandMonitor", "CommandFrontend", "Remozio.xcodeproj", "README.md", "App/RemozioApp.swift", "App/en.lproj", "App/Resources", "Tests", "Snapshots/Sample-Info.plist", "Snapshots/Sample.entitlements"],
        sources: ["App/Look.swift", "App/MainWindow.swift", "App/OrdinarySetupSheet.swift", "App/AuditUpgradeSheet.swift", "App/SetupRecoverySheet.swift", "App/SetupFilePreview.swift", "App/PairingSheet.swift", "App/GatewaySetupSheet.swift", "App/UninstallSheet.swift", "App/PermissionGuide.swift", "App/PresenceControls.swift", "App/SettingsWindow.swift", "App/PushRelaySettingsSection.swift", "Snapshots/Render.swift", "Snapshots/Sample.swift", "Snapshots/SampleWindow.swift"]),
        .testTarget(name: "UninstallAccessibilityTests", dependencies: ["SetupPreviewSnapshots", .product(name: "RemozioCore", package: "core")])])
