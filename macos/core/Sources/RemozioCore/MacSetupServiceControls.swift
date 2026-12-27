import Darwin
import Foundation
import Observation
import Security
import ServiceManagement

/// Registration describes macOS permission to launch. It is not a service health result.
public enum MacSetupServiceState: Equatable, Sendable {
    case requiresInstallation, notRegistered, requiresApproval, enabled, notFound, unavailable
}
public enum MacSetupServiceOperation: Equatable, Sendable { case inspecting, registering }
public enum MacSetupServiceNotice: Equatable, Sendable { case inspectionFailed, registrationFailed }

protocol MacSetupServiceDriver: Sendable {
    func inspect() async throws -> MacSetupServiceState
    func register() async throws -> MacSetupServiceState
    /// Reads only the approval status. It verifies nothing, so it can only start a full inspection.
    func waitsForApproval() async -> Bool
}

enum MacSetupServiceLocation {
    static func matches(bundlePath: String, codePath: String) -> Bool {
        let installed = MachineBootstrap.bundlePath
        return bundlePath == installed && [installed, installed + "/Contents/MacOS/Remozio"].contains(codePath)
    }
}

private actor NativeMacSetupServiceDriver: MacSetupServiceDriver {
    func inspect() throws -> MacSetupServiceState { try Self.perform(registering: false) }
    func register() throws -> MacSetupServiceState { try Self.perform(registering: true) }
    func waitsForApproval() -> Bool {
        SMAppService.daemon(plistName: AdministrativeSetupConfiguration.plistName).status == .requiresApproval
    }

    func enrollmentChannel(serviceAccounts: Bool = false, runtime: Bool = false, activation: Bool = false, gateway: Bool = false, gatewayActivation: Bool = false, gatewaySettings: Bool = false, gatewayOperationTimeoutMilliseconds: UInt64 = 60_000) throws -> AdministrativeSetupChannel {
        var channel: AdministrativeSetupChannel?
        let state = try Self.perform(registering: false) { release in
            guard let component = release.manifest.components.first(where: { $0.role == .setupController }),
                  let team = component.teamID, let hash = release.codeDirectoryHashes[.setupController] else {
                throw SetupRegistrationError.wrongRelease
            }
            let policy = try XPCPeerPolicy(teamID: team, componentIdentifier: component.identifier,
                approvedCodeDirectoryHashes: [hash], expectedUserID: 0)
            channel = try AdministrativeSetupChannel(serviceName: AdministrativeSetupConfiguration.serviceName,
                rootPolicy: policy, ownerUID: getuid(), serviceAccounts: serviceAccounts, runtime: runtime, activation: activation, gateway: gateway,
                gatewayActivation: gatewayActivation, gatewaySettings: gatewaySettings, gatewayOperationTimeoutMilliseconds: gatewayOperationTimeoutMilliseconds, timeoutMilliseconds: 60_000)
        }
        guard state == .enabled, let channel else { throw SetupRegistrationError.unavailable }
        return channel
    }
    func portableImportChannel(preferRecovery: Bool = false) throws -> PortableSetupImportChannel {
        var channel: PortableSetupImportChannel?
        let state = try Self.perform(registering: false) { release in
            guard let component = release.manifest.components.first(where: { $0.role == .setupController }),
                  let team = component.teamID, let hash = release.codeDirectoryHashes[.setupController] else {
                throw SetupRegistrationError.wrongRelease
            }
            let policy = try XPCPeerPolicy(teamID: team, componentIdentifier: component.identifier,
                approvedCodeDirectoryHashes: [hash], expectedUserID: 0)
            let recovery = preferRecovery && component.formats.contains {
                $0.name == AdministrativeSetupInterface.formatName &&
                $0.readers.contains(AdministrativeSetupInterface.portableImportRecoveryVersion) &&
                $0.writers.contains(AdministrativeSetupInterface.portableImportRecoveryVersion)
            }
            channel = try PortableSetupImportChannel(serviceName: AdministrativeSetupConfiguration.serviceName,
                rootPolicy: policy, ownerUID: getuid(), recoveryEnabled: recovery)
        }
        guard state == .enabled, let channel else { throw SetupRegistrationError.unavailable }
        return channel
    }
    /// The installed app and setup components must both declare setup version 11 and progress codec 1.
    func auditUpgradeChannel(expected: SetupAuditUpgradeProgress? = nil, timeoutMilliseconds: UInt64 = 60_000,
                             operationTimeoutMilliseconds: UInt64 = 60_000) throws -> AuditUpgradeSetupChannel {
        var channel: AuditUpgradeSetupChannel?
        let state = try Self.perform(registering: false) { release in
            let roles: [AuthorityCodeRole] = [.app, .authority, .transport, .notificationGateway, .commandFrontend, .commandMonitor, .commandChild, .setupController]
            let policy = try AuthorityCodePolicy(entries: roles.map { role in
                guard let component = release.manifest.components.first(where: { $0.role == role }),
                      let team = component.teamID, let hash = release.codeDirectoryHashes[role] else {
                    throw SetupRegistrationError.wrongRelease
                }
                return try .init(role: component.role, teamID: team, identifier: component.identifier,
                    installedGeneration: component.generation, minimumGeneration: component.generation,
                    codeDirectoryHash: hash, active: true)
            })
            try SetupAuditUpgradeLocalContract.validate(release, policy: policy)
            guard let component = release.manifest.components.first(where: { $0.role == .setupController }),
                  let team = component.teamID, let hash = release.codeDirectoryHashes[.setupController] else {
                throw SetupRegistrationError.wrongRelease
            }
            let root = try XPCPeerPolicy(teamID: team, componentIdentifier: component.identifier,
                approvedCodeDirectoryHashes: [hash], expectedUserID: 0)
            channel = try AuditUpgradeSetupChannel(serviceName: AdministrativeSetupConfiguration.serviceName,
                rootPolicy: root, ownerUID: getuid(), expected: expected, timeoutMilliseconds: timeoutMilliseconds,
                operationTimeoutMilliseconds: operationTimeoutMilliseconds)
        }
        guard state == .enabled, let channel else { throw SetupRegistrationError.unavailable }
        return channel
    }
    func ordinarySetupTransport() throws -> MacOrdinarySetupTransport? {
        var transport: MacOrdinarySetupTransport?
        let state = try Self.perform(registering: false) { release in
            if MacOrdinarySetupTransport.supports(release) {
                transport = .init(release: release)
            }
        }
        guard state == .enabled else { throw SetupRegistrationError.unavailable }
        return transport
    }

    func recoveryClient(lane: MacSetupRecoveryLane) throws -> MacSetupRecoveryChannel {
        var channel: MacSetupRecoveryChannel?
        let state = try Self.perform(registering: false) { release in
            channel = try MacSetupRecoveryChannel(lane: lane, verifiedRelease: release)
        }
        guard state == .enabled, let channel else { throw SetupRegistrationError.unavailable }
        return channel
    }

    static func perform(registering: Bool, onVerified: ((SignedReleaseEvidence) throws -> Void)? = nil) throws -> MacSetupServiceState {
        guard getuid() > 0, getuid() == geteuid() else { throw SetupRegistrationError.wrongProcess }
        let bundle = URL(fileURLWithPath: MachineBootstrap.bundlePath)
        let ownBundle = Bundle.main.bundleURL.resolvingSymlinksInPath().path
        guard ownBundle == bundle.path else { return .requiresInstallation }
        let ownCode = URL(fileURLWithPath: try DynamicCodeValidation.selfPath()).resolvingSymlinksInPath().path
        guard MacSetupServiceLocation.matches(bundlePath: ownBundle, codePath: ownCode) else { return .requiresInstallation }
        let placement = try ReleaseDestinationLease.readForServiceRegistration(path: bundle.deletingLastPathComponent().path)
        defer { placement.close() }
        _ = try placement.inspectInstalledApplication(name: bundle.lastPathComponent)
        let identity = try runningIdentity()
        let release = try SignedReleaseInspection.inspect(bundle, teamID: identity.team, appIdentifier: "dev.sebastiano.remozio.macos")
        guard release.codeDirectoryHashes[.app] == identity.hash,
              release.manifest.components.first(where: { $0.role == .setupController })?.relativePath
                == AdministrativeSetupConfiguration.executablePath else { throw SetupRegistrationError.wrongRelease }
        try validateManifest(bundle)
        try placement.validate()
        let service = SMAppService.daemon(plistName: AdministrativeSetupConfiguration.plistName)
        var registrationAttempted = false
        if registering {
            switch MacSetupServiceStatus.state(service.status, manifestVerified: true) {
            case .notRegistered:
                try service.register()
                registrationAttempted = true
            case .enabled, .requiresApproval: break
            default: throw SetupRegistrationError.unavailable
            }
        }
        let result = MacSetupServiceStatus.state(service.status, manifestVerified: true,
            registrationAttempted: registrationAttempted)
        try placement.validate()
        _ = try placement.inspectInstalledApplication(name: bundle.lastPathComponent)
        let current = try SignedReleaseInspection.inspect(bundle, teamID: identity.team, appIdentifier: "dev.sebastiano.remozio.macos")
        guard try InstallationInventory.digest(current) == InstallationInventory.digest(release) else {
            throw SetupRegistrationError.wrongRelease
        }
        try DynamicCodeValidation.validateSelf(requirement: identity.requirement)
        if result == .enabled { try onVerified?(current) }
        return result
    }

    private struct Identity { let team: String; let hash: Data; let requirement: String }
    private static func runningIdentity() throws -> Identity {
        // Trust starts with the running process, not the candidate bundle's release declaration.
        var code: SecCode?, staticCode: SecStaticCode?, information: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let values = information as? [String: Any],
              values[kSecCodeInfoIdentifier as String] as? String == "dev.sebastiano.remozio.macos",
              let team = values[kSecCodeInfoTeamIdentifier as String] as? String,
              let hash = values[kSecCodeInfoUnique as String] as? Data else { throw SetupRegistrationError.wrongRelease }
        let requirement = try XPCPeerPolicy(teamID: team, componentIdentifier: "dev.sebastiano.remozio.macos",
            approvedCodeDirectoryHashes: [hash], expectedUserID: getuid()).requirement
        try DynamicCodeValidation.validateSelf(requirement: requirement)
        return Identity(team: team, hash: hash, requirement: requirement)
    }
    private static func validateManifest(_ bundle: URL) throws {
        let expected: [String: Any] = ["Label": AdministrativeSetupConfiguration.serviceName,
            "BundleProgram": AdministrativeSetupConfiguration.executablePath,
            "ProgramArguments": [AdministrativeSetupConfiguration.executablePath, "--configuration", AdministrativeSetupConfiguration.startupPath],
            "UserName": "root", "RunAtLoad": true, "KeepAlive": true,
            "MachServices": [AdministrativeSetupConfiguration.serviceName: true]]
        let path = bundle.appendingPathComponent("Contents/Library/LaunchDaemons/" + AdministrativeSetupConfiguration.plistName).path
        let bytes = try ProtectedServiceConfiguration.readPublic(path: path)
        guard let actual = try PropertyListSerialization.propertyList(from: bytes, format: nil) as? [String: Any],
              NSDictionary(dictionary: expected).isEqual(to: actual) else { throw SetupRegistrationError.wrongRelease }
    }
}

enum MacSetupServiceStatus {
    static func state(_ value: SMAppService.Status, manifestVerified: Bool,
        registrationAttempted: Bool = false) -> MacSetupServiceState {
        switch value {
        case .notRegistered: .notRegistered
        case .requiresApproval: .requiresApproval
        case .enabled: .enabled
        case .notFound: manifestVerified && !registrationAttempted ? .notRegistered : .notFound
        @unknown default: .unavailable
        }
    }
}
enum SetupRegistrationError: Error { case wrongProcess, wrongRelease, unavailable }

/// Explicit setup registration only. It never registers approval services, grants access or prompts on startup.
@MainActor @Observable
public final class MacSetupServiceControls {
    public private(set) var state: MacSetupServiceState = .unavailable
    public private(set) var operation: MacSetupServiceOperation?
    public private(set) var notice: MacSetupServiceNotice?
    @ObservationIgnored private let driver: any MacSetupServiceDriver
    @ObservationIgnored private var inspection: Task<Void, Never>?
    public convenience init() { self.init(driver: NativeMacSetupServiceDriver()) }
    init(driver: any MacSetupServiceDriver) { self.driver = driver }

    public func refresh() async {
        guard operation == nil else { return }
        operation = .inspecting
        let work = Task {
            defer { operation = nil }
            do {
                state = try await driver.inspect()
                if state == .enabled || state == .requiresApproval || notice == .inspectionFailed { notice = nil }
            } catch { state = .unavailable; notice = .inspectionFailed }
        }
        inspection = work
        await work.value
    }
    /// Inspects again only when macOS no longer waits for the user's approval. The check is cheap enough to repeat.
    public func refreshAfterApproval() async {
        guard state == .requiresApproval, !(await driver.waitsForApproval()) else { return }
        await refresh()
    }
    /// Waits for a running inspection, so that a click during it is not lost.
    public func enable() async {
        while operation == .inspecting, let inspection { await inspection.value }
        guard operation == nil else { return }
        operation = .registering; notice = nil
        defer { operation = nil }
        do {
            state = try await driver.inspect()
            switch state {
            case .enabled, .requiresApproval: return
            case .notRegistered: break
            default: notice = .registrationFailed; return
            }
            state = try await driver.register()
            if state != .enabled && state != .requiresApproval { notice = .registrationFailed }
        } catch {
            // A failed reply does not undo registration. Read current system state; never repeat the mutation.
            state = (try? await driver.inspect()) ?? .unavailable
            notice = state == .enabled || state == .requiresApproval ? nil : .registrationFailed
        }
    }
    public func openSettings() { SMAppService.openSystemSettingsLoginItems() }
}

/// Verifies protected placement and the running app before opening a pinned Root setup connection.
public enum MacAccountSetupConnection {
    static func ordinarySetupTransport() async throws -> MacOrdinarySetupTransport? {
        try await NativeMacSetupServiceDriver().ordinarySetupTransport()
    }

    static func openRecoveryClient(lane: MacSetupRecoveryLane) async throws -> MacSetupRecoveryChannel {
        try await NativeMacSetupServiceDriver().recoveryClient(lane: lane)
    }

    static func requireInstalledUninstallDriver() throws {
        guard try NativeMacSetupServiceDriver.perform(registering: false) == .enabled else {
            throw SetupRegistrationError.unavailable
        }
    }

    public static func openPortableImport(preferRecovery: Bool = false) async throws -> PortableSetupImportChannel {
        try await NativeMacSetupServiceDriver().portableImportChannel(preferRecovery: preferRecovery)
    }

    /// Opening a maintenance channel never registers or starts services. The caller must call `start()`.
    public static func openAuditUpgrade(expected: SetupAuditUpgradeProgress? = nil, timeoutMilliseconds: UInt64 = 60_000,
                                        operationTimeoutMilliseconds: UInt64 = 60_000) async throws -> AuditUpgradeSetupChannel {
        try await NativeMacSetupServiceDriver().auditUpgradeChannel(expected: expected, timeoutMilliseconds: timeoutMilliseconds,
            operationTimeoutMilliseconds: operationTimeoutMilliseconds)
    }

    public static func open(serviceAccounts: Bool = false, runtime: Bool = false, activation: Bool = false, gateway: Bool = false, gatewayActivation: Bool = false, gatewaySettings: Bool = false, gatewayOperationTimeoutMilliseconds: UInt64 = 60_000) async throws -> AdministrativeSetupChannel {
        try await NativeMacSetupServiceDriver().enrollmentChannel(serviceAccounts: serviceAccounts, runtime: runtime, activation: activation, gateway: gateway,
            gatewayActivation: gatewayActivation, gatewaySettings: gatewaySettings, gatewayOperationTimeoutMilliseconds: gatewayOperationTimeoutMilliseconds)
    }
}
