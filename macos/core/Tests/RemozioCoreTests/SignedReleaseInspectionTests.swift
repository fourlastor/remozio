import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class SignedReleaseInspectionTests: XCTestCase {
    private func inspect(_ url: URL, identifier: String,
                         hostVersion: OperatingSystemVersion = ProcessInfo.processInfo.operatingSystemVersion) throws -> SignedReleaseEvidence {
        try SignedReleaseInspection.inspect(url, expectedAppIdentifier: identifier, expectedTeamID: nil,
                                            hostVersion: hostVersion) { identifier, _ in
            "identifier \"\(identifier)\""
        }
    }
    private var repository: URL {
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        return root
    }
    func testBuiltDebugAndReleaseDeclarationsMatchSignedComponentsAndCompiledContracts() throws {
        // scripts/check.sh sets "Debug" when CI builds only the Debug app for a pull request; the declarations do not
        // depend on the configuration. Every other run checks both apps.
        let onlyDebug = ProcessInfo.processInfo.environment["REMOZIO_MAC_APP_CONFIGURATIONS"] == "Debug"
        for configuration in onlyDebug ? ["Debug"] : ["Debug", "Release"] {
            let app = repository.appendingPathComponent(".build/macos-app/DerivedData/Build/Products/\(configuration)/Remozio.app")
            guard FileManager.default.fileExists(atPath: app.path) else {
                throw XCTSkip("Build the app first; scripts/check.sh checks both real bundles before these tests.")
            }
            let identifier = "dev.sebastiano.remozio.macos" + (configuration == "Debug" ? ".debug" : "")
            let evidence = try inspect(app, identifier: identifier)
            try MachineUpdateStableReleaseRecord.requireFormats(evidence)
            try AuthorityMaintenanceUnboundRequest.requireFormats(evidence)
            try MacSetupRecoveryChannel.requireFormats(lane: .recovery, release: evidence)
            XCTAssertTrue(SetupRetainedStatusV3Wire.supports(evidence))
            XCTAssertEqual(evidence.manifest.components.count, 8)
            XCTAssertEqual(evidence.codeDirectoryHashes.count, 8)
            XCTAssertFalse(evidence.manifest.absentRoles.contains(.setupController))
            let setup = try XCTUnwrap(evidence.manifest.components.first { $0.role == .setupController })
            XCTAssertEqual(setup.relativePath, AdministrativeSetupConfiguration.executablePath)
            XCTAssertEqual(setup.codeDirectoryHash, evidence.codeDirectoryHashes[.setupController])
            XCTAssertEqual(setup.formats.first { $0.name == "setup.service-config" }?.readers, [1])
            let uninstall = try XCTUnwrap(setup.formats.first { $0.name == UninstallDrainRecord.formatName })
            XCTAssertEqual(uninstall.readers, [UninstallDrainRecord.persistentVersion])
            XCTAssertEqual(uninstall.writers, [UninstallDrainRecord.persistentVersion])
            XCTAssertTrue(uninstall.migrations.isEmpty)
            let activationFormats = [SetupRetainedActivationContract.Progress.formatName,
                SetupRetainedActivationContract.Request.formatName, SetupRetainedActivationContract.Result.formatName]
            for role: AuthorityCodeRole in [.app, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                let local = try XCTUnwrap(component.formats.first { $0.name == "setup.local-ipc" })
                XCTAssertEqual(local.readers, AdministrativeSetupInterface.supportedVersions)
                XCTAssertEqual(local.writers, AdministrativeSetupInterface.supportedVersions)
                for name in activationFormats {
                    let format = try XCTUnwrap(component.formats.first { $0.name == name })
                    XCTAssertEqual(format.readers, [1])
                    XCTAssertEqual(format.writers, [1])
                    XCTAssertTrue(format.migrations.isEmpty)
                }
                let progress = try XCTUnwrap(component.formats.first { $0.name == SetupAuditUpgradeProgress.formatName })
                XCTAssertEqual(progress.readers, SetupAuditUpgradeProgress.supportedVersions)
                XCTAssertEqual(progress.writers, SetupAuditUpgradeProgress.supportedVersions)
                XCTAssertTrue(progress.migrations.isEmpty)
            }
            for component in evidence.manifest.components where ![AuthorityCodeRole.app, .setupController].contains(component.role) {
                XCTAssertNil(component.formats.first { $0.name == SetupAuditUpgradeProgress.formatName })
                for name in activationFormats {
                    XCTAssertNil(component.formats.first { $0.name == name })
                }
            }
            let authority = try XCTUnwrap(evidence.manifest.components.first { $0.role == .authority })
            func formats(_ name: String) throws -> ReleaseFormat { try XCTUnwrap(authority.formats.first { $0.name == name }) }
            for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                for name in ["runtime.retained-setup-release", "runtime.retained-setup-completion",
                             "runtime.retained-setup-completion-archive", "runtime.retained-setup-completion-configuration",
                             "runtime.retained-setup-completion-publication"] {
                    let declaration = component.formats.first { $0.name == name }
                    let shared = name == "runtime.retained-setup-release" || name == "runtime.retained-setup-completion"
                    if shared || role == .authority || role == .setupController {
                        let format = try XCTUnwrap(declaration)
                        XCTAssertEqual(format.readers, [1])
                        XCTAssertEqual(format.writers, role == .setupController && name != "runtime.retained-setup-release" ? [1] : [])
                        XCTAssertTrue(format.migrations.isEmpty)
                    } else {
                        XCTAssertNil(declaration)
                    }
                }
            }
            for role: AuthorityCodeRole in [.authority, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                let preparation = try XCTUnwrap(component.formats.first { $0.name == "authority.installation-preparation" })
                let versions = Set(PreparationIntentStore.supportedSchemaVersions.map(UInt64.init))
                XCTAssertEqual(preparation.readers, versions)
                XCTAssertEqual(preparation.writers, role == .setupController ? Set(1...25).union([29]) : Set(1...25))
                XCTAssertEqual(preparation.migrations[24], 25)
                let policy = try XCTUnwrap(component.formats.first { $0.name == MachineUpdateRetainedSetupPolicyIntentRecord.formatName })
                XCTAssertEqual(policy.readers, [MachineUpdateRetainedSetupPolicyIntentRecord.currentFormatVersion])
                XCTAssertEqual(policy.writers, [MachineUpdateRetainedSetupPolicyIntentRecord.currentFormatVersion])
                XCTAssertTrue(policy.migrations.isEmpty)
                XCTAssertNil(preparation.migrations[25])
                let completion = try XCTUnwrap(component.formats.first { $0.name == MachineUpdateRetainedSetupCompletionIntentRecord.formatName })
                XCTAssertEqual(completion.readers, MachineUpdateRetainedSetupCompletionIntentRecord.supportedReaderVersions)
                XCTAssertEqual(completion.writers, role == .setupController
                    ? [MachineUpdateRetainedSetupCompletionIntentRecord.incarnationFormatVersion] : [])
                XCTAssertTrue(completion.migrations.isEmpty)
                XCTAssertNil(preparation.migrations[26])
                let promotion = try XCTUnwrap(component.formats.first { $0.name == MachineUpdateRetainedSetupPromotionIntentRecord.formatName })
                XCTAssertEqual(promotion.readers, [MachineUpdateRetainedSetupPromotionIntentRecord.currentFormatVersion])
                XCTAssertEqual(promotion.writers, role == .setupController ? [MachineUpdateRetainedSetupPromotionIntentRecord.currentFormatVersion] : [])
                XCTAssertTrue(promotion.migrations.isEmpty)
                XCTAssertNil(preparation.migrations[27])
                let ready = try XCTUnwrap(component.formats.first { $0.name == MachineUpdateRetainedSetupPromotionReadyRecord.formatName })
                XCTAssertEqual(ready.readers, [1])
                XCTAssertTrue(ready.writers.isEmpty)
                XCTAssertTrue(ready.migrations.isEmpty)
                let maintenance = try XCTUnwrap(component.formats.first { $0.name == RuntimeMaintenanceWindowRecord.formatName })
                XCTAssertEqual(maintenance.readers, [1, 2, 3, 4, 5])
                XCTAssertFalse(maintenance.writers.contains(2), "Binding writer 2 requires the future C02 production entry")
                XCTAssertEqual(maintenance.writers, role == .setupController ? [1, 3, 4] : [])
                XCTAssertTrue(maintenance.migrations.isEmpty)
                XCTAssertEqual(preparation.migrations[28], role == .setupController ? 29 : nil)
                XCTAssertNil(preparation.migrations[29])
                let settings = try XCTUnwrap(component.formats.first { $0.name == "authority.gateway-settings-control" })
                XCTAssertEqual(settings.readers, GatewaySettingsControlInterface.supportedVersions)
                XCTAssertEqual(settings.writers, GatewaySettingsControlInterface.supportedVersions)
                let channel = try XCTUnwrap(component.formats.first { $0.name == AuthorityMaintenanceChannelScope.formatName })
                XCTAssertEqual(channel.readers, [AuthorityMaintenanceChannelScope.protocolVersion]); XCTAssertEqual(channel.writers, [AuthorityMaintenanceChannelScope.protocolVersion]); XCTAssertTrue(channel.migrations.isEmpty)
                let gate = try XCTUnwrap(component.formats.first { $0.name == AuthorityMaintenanceGateRequest.formatName })
                XCTAssertEqual(gate.readers, [2]); XCTAssertEqual(gate.writers, [2]); XCTAssertTrue(gate.migrations.isEmpty)
                let close = try XCTUnwrap(component.formats.first { $0.name == AuthorityMaintenanceCloseMarker.formatName })
                XCTAssertEqual(close.readers, [1, 2]); XCTAssertEqual(close.writers, role == .authority ? [2] : []); XCTAssertTrue(close.migrations.isEmpty)
                let host = try XCTUnwrap(component.formats.first { $0.name == "authority.command-host-config" })
                XCTAssertEqual(host.readers, InstalledAuthorityCommandConfiguration.supportedVersions)
                XCTAssertEqual(host.writers, InstalledAuthorityCommandConfiguration.supportedVersions)
            }
            try RuntimeMaintenanceWindowStorage.requireReaderFormats(evidence)
            try RuntimeMaintenanceWindowStorage.requireWriteFormats(evidence, sourceSchema: 28)
            try RuntimeMaintenanceWindowStorage.requireWriteFormats(evidence, sourceSchema: 29)
            try RuntimeMaintenanceWindowStorage.requireReaderFormats(evidence, recordVersions: [1, 2])
            XCTAssertThrowsError(try RuntimeMaintenanceWindowStorage.requireWriteFormats(evidence, sourceSchema: 29, recordVersion: 2))
            for component in evidence.manifest.components where ![AuthorityCodeRole.authority, .setupController].contains(component.role) {
                XCTAssertNil(component.formats.first { $0.name == RuntimeMaintenanceWindowRecord.formatName })
                XCTAssertNil(component.formats.first { $0.name == AuthorityMaintenanceChannelScope.formatName })
                XCTAssertNil(component.formats.first { $0.name == AuthorityMaintenanceCloseMarker.formatName })
                XCTAssertNil(component.formats.first { $0.name == AuthorityMaintenanceGateRequest.formatName })
            }
            for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                var records: [(String, Set<UInt64>)] = [
                    (GatewayRuntimeExtension.formatName, GatewayRuntimeExtension.supportedVersions),
                    (GatewayRuntimeCommit.formatName, GatewayRuntimeCommit.supportedVersions),
                    (GatewayRuntimeSettingsRevision.formatName, GatewayRuntimeSettingsRevision.supportedVersions)
                ]
                if role == .authority || role == .setupController {
                    records += [(GatewayRuntimeExtensions.formatName, GatewayRuntimeExtensions.supportedVersions),
                                (GatewayRuntimeActivationPlan.formatName, GatewayRuntimeActivationPlan.supportedVersions)]
                }
                for (name, versions) in records {
                    let declaration = try XCTUnwrap(component.formats.first { $0.name == name })
                    XCTAssertEqual(declaration.readers, versions)
                    let writers: Set<UInt64>
                    if role == .setupController { writers = versions }
                    else if role == .authority && name == GatewayRuntimeCommit.formatName { writers = [2] }
                    else if role == .authority && name == GatewayRuntimeSettingsRevision.formatName {
                        writers = GatewayRuntimeSettingsRevision.supportedVersions
                    } else { writers = [] }
                    XCTAssertEqual(declaration.writers, writers)
                    XCTAssertTrue(declaration.migrations.isEmpty)
                }
            }
            for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                let fence = try XCTUnwrap(component.formats.first { $0.name == GatewayRuntimeSettingsFence.formatName })
                XCTAssertEqual(fence.readers, GatewayRuntimeSettingsFence.supportedVersions)
                let writers: Set<UInt64> = role == .setupController ? [GatewayRuntimeSettingsFence.settingsVersion] :
                    role == .authority ? [GatewayRuntimeSettingsFence.recoveryVersion] : []
                XCTAssertEqual(fence.writers, writers)
                XCTAssertTrue(fence.migrations.isEmpty)
            }
            for consumer in GatewaySettingsConsumerRole.allCases {
                for role in [consumer.codeRole, .setupController, .authority] {
                    let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                    let control = try XCTUnwrap(component.formats.first { $0.name == consumer.formatName })
                    let versions: Set<UInt64> = role == .setupController ? [GatewaySettingsConsumerInterface.settingsRequestVersion] :
                        role == .authority ? [GatewaySettingsConsumerInterface.recoveryRequestVersion] :
                        GatewaySettingsConsumerInterface.supportedRequestVersions
                    XCTAssertEqual(control.readers, versions)
                    XCTAssertEqual(control.writers, versions)
                    XCTAssertTrue(control.migrations.isEmpty)
                }
            }
            for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                let contracts: [(String, Set<UInt64>, Set<UInt64>)] = [
                    (GatewaySettingsConsumerHostConfiguration.formatName, GatewaySettingsConsumerHostConfiguration.archiveReadVersions,
                     role == .setupController ? GatewaySettingsConsumerHostConfiguration.supportedVersions
                        .union([GatewaySettingsConsumerHostConfiguration.retainedSetupCompletionVersion]) : []),
                    (TransportPairingStartupConfiguration.formatName, TransportPairingStartupConfiguration.supportedVersions,
                     role == .transport || role == .setupController ? TransportPairingStartupConfiguration.supportedVersions : []),
                    (GatewayServiceConfiguration.formatName, GatewayServiceConfiguration.supportedVersions,
                     role == .notificationGateway || role == .setupController ? GatewayServiceConfiguration.supportedVersions : [])
                ]
                for (name, readers, writers) in contracts {
                    let declaration = try XCTUnwrap(component.formats.first { $0.name == name })
                    XCTAssertEqual(declaration.readers, readers); XCTAssertEqual(declaration.writers, writers)
                    XCTAssertTrue(declaration.migrations.isEmpty)
                }
            }
            for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway, .setupController] {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == role })
                var records = [(RuntimeMaterialReference.formatName, RuntimeMaterialReference.supportedVersions),
                               (ServiceReleaseActivityReference.formatName, ServiceReleaseActivityReference.supportedVersions),
                               (RuntimeAuditUpgradeStartupFence.formatName, RuntimeAuditUpgradeStartupFence.supportedVersions)]
                if role == .authority || role == .setupController {
                    records.append((RuntimePreparationMaterial.formatName, RuntimePreparationMaterial.supportedVersions))
                    records.append((RuntimeAuditUpgradeRecord.formatName, RuntimeAuditUpgradeRecord.supportedVersions))
                    records.append((RuntimeAuditUpgradeGraph.formatName, RuntimeAuditUpgradeGraph.supportedVersions))
                    records.append((RuntimeAuditUpgradeGraphRecord.formatName, RuntimeAuditUpgradeGraphRecord.supportedVersions))
                    records.append((RuntimeAuditUpgradeCutoverRecord.formatName, RuntimeAuditUpgradeCutoverRecord.supportedVersions))
                }
                for (name, versions) in records {
                    let declaration = try XCTUnwrap(component.formats.first { $0.name == name })
                    XCTAssertEqual(declaration.readers, versions)
                    XCTAssertEqual(declaration.writers, role == .setupController ? versions : [])
                    XCTAssertTrue(declaration.migrations.isEmpty)
                }
            }
            for item in try CommandMonitorActivityContract.requirements {
                let component = try XCTUnwrap(evidence.manifest.components.first { $0.role == item.role })
                let declaration = try XCTUnwrap(component.formats.first { $0.name == item.name })
                XCTAssertEqual(declaration.readers, item.readVersions)
                XCTAssertEqual(declaration.writers, item.writeVersions)
                XCTAssertTrue(declaration.migrations.isEmpty)
            }
            XCTAssertEqual(try formats("authority.command-host-config").readers, InstalledAuthorityCommandConfiguration.supportedVersions)
            XCTAssertEqual(try formats("authority.command-config").readers, AuthorityCommandStartupConfiguration.supportedVersions)
            XCTAssertEqual(try formats("authority.command-execution-config").readers, AuthorityCommandExecutionConfiguration.supportedVersions)
            XCTAssertEqual(try formats("command.capture").readers, CommandCapture.supportedSchemaVersions)
            XCTAssertEqual(Set(authority.requests.map(\.schemaVersion)), CommandCapture.supportedSchemaVersions)
            for contract in authority.requests {
                XCTAssertEqual(contract.kind, 0); XCTAssertEqual(contract.wireVersion, 1); XCTAssertEqual(contract.actions, [0, 2])
                XCTAssertEqual(contract.purposes, [.issuedRequest, .cancellation, .biometricAuthorization, .status])
            }
            XCTAssertThrowsError(try SignedReleaseInspection.inspect(app, teamID: "ABCDEFGHIJ", appIdentifier: identifier))
        }
    }
    func testMinimumMacOSComparesNumericComponents() throws {
        let floor = OperatingSystemVersion(majorVersion: 26, minorVersion: 0, patchVersion: 0)
        for version in ["26.0", "26.0.0"] {
            try SignedReleaseInspection.requireSupportedMacOS(["LSMinimumSystemVersion": version], hostVersion: floor)
        }
        let host = OperatingSystemVersion(majorVersion: 26, minorVersion: 10, patchVersion: 0)
        try SignedReleaseInspection.requireSupportedMacOS(["LSMinimumSystemVersion": "26.9.99"], hostVersion: host)
        XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS(["LSMinimumSystemVersion": "26.10.1"], hostVersion: host)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .requiresNewerMacOS(minimum: "26.10.1"))
        }
    }

    func testMinimumMacOSRejectsMalformedOrBelowBaselineMetadata() {
        let host = OperatingSystemVersion(majorVersion: 27, minorVersion: 0, patchVersion: 0)
        let invalidValues: [Any] = [26, "", "26", "26.", "26..0", "26.0.0.0", " 26.0", "26.0 ", "26.0beta",
                                    "+26.0", "26.-1", "026.0", "26.00", "26.0.01", "２６.０", "\(Int.max)0.0", "25.99.99"]
        for value in invalidValues {
            XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS(["LSMinimumSystemVersion": value],
                                                                                     hostVersion: host), "\(value)") {
                XCTAssertEqual($0 as? ReleaseManifestError, .identityMismatch)
            }
        }
        XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS([:], hostVersion: host)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .identityMismatch)
        }
    }

    func testMinimumMacOSUsesTheHigherArm64Requirement() throws {
        let host = OperatingSystemVersion(majorVersion: 26, minorVersion: 4, patchVersion: 0)
        var plist: [String: Any] = ["LSMinimumSystemVersion": "26.4", "LSMinimumSystemVersionByArchitecture": ["arm64": "26.3", "x86_64": "99.0"]]
        try SignedReleaseInspection.requireSupportedMacOS(plist, hostVersion: host)
        plist["LSMinimumSystemVersion"] = "26.5"
        XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS(plist, hostVersion: host)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .requiresNewerMacOS(minimum: "26.5"))
        }
        plist["LSMinimumSystemVersion"] = "26.0"
        plist["LSMinimumSystemVersionByArchitecture"] = ["arm64": "26.4.1"]
        XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS(plist, hostVersion: host)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .requiresNewerMacOS(minimum: "26.4.1"))
        }
        plist["LSMinimumSystemVersionByArchitecture"] = ["x86_64": "99.0"]
        try SignedReleaseInspection.requireSupportedMacOS(plist, hostVersion: host)
        let invalidOverrides: [Any] = ["26.0", ["arm64": 26], ["arm64": "26.01"], ["arm64": "25.9"]]
        for invalid in invalidOverrides {
            plist["LSMinimumSystemVersionByArchitecture"] = invalid
            XCTAssertThrowsError(try SignedReleaseInspection.requireSupportedMacOS(plist, hostVersion: host)) {
                XCTAssertEqual($0 as? ReleaseManifestError, .identityMismatch)
            }
        }
    }

    func testSignedMinimumMacOSChecksTheHostAndPreservesSignatureValidation() throws {
        let original = repository.appendingPathComponent(".build/macos-app/DerivedData/Build/Products/Debug/Remozio.app")
        guard FileManager.default.fileExists(atPath: original.path) else { throw XCTSkip("Build the app before minimum version checks.") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let copy = root.appendingPathComponent("Remozio.app")
        try FileManager.default.copyItem(at: original, to: copy)
        let plistURL = copy.appendingPathComponent("Contents/Info.plist")
        var plist = try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: plistURL), format: nil) as? [String: Any])
        plist["LSMinimumSystemVersion"] = "26.10"
        plist["LSMinimumSystemVersionByArchitecture"] = ["arm64": "26.10.1", "x86_64": "99.0"]
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: plistURL)
        let identifier = "dev.sebastiano.remozio.macos.debug"
        let compatibleHost = OperatingSystemVersion(majorVersion: 26, minorVersion: 10, patchVersion: 1)
        XCTAssertThrowsError(try inspect(copy, identifier: identifier, hostVersion: compatibleHost))

        let sign = Process(); sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        sign.arguments = ["--force", "--sign", "-", "--options", "runtime", "--identifier", identifier, copy.path]
        sign.standardOutput = FileHandle.nullDevice; sign.standardError = FileHandle.nullDevice
        try sign.run(); sign.waitUntilExit(); XCTAssertEqual(sign.terminationStatus, 0)
        let olderHost = OperatingSystemVersion(majorVersion: 26, minorVersion: 10, patchVersion: 0)
        XCTAssertThrowsError(try inspect(copy, identifier: identifier, hostVersion: olderHost)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .requiresNewerMacOS(minimum: "26.10.1"))
        }
        XCTAssertEqual(try inspect(copy, identifier: identifier, hostVersion: compatibleHost).manifest.components.count, 8)
    }

    func testSignedMetadataAndHelperTamperingAreRejected() throws {
        let original = repository.appendingPathComponent(".build/macos-app/DerivedData/Build/Products/Debug/Remozio.app")
        guard FileManager.default.fileExists(atPath: original.path) else { throw XCTSkip("Build the app before artifact tamper checks.") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        for path in ["Contents/Info.plist", "Contents/Helpers/RemozioCommandChild", AdministrativeSetupConfiguration.executablePath,
                     "Contents/Library/LaunchDaemons/" + AdministrativeSetupConfiguration.plistName] {
            let copy = root.appendingPathComponent(UUID().uuidString + ".app")
            try FileManager.default.copyItem(at: original, to: copy)
            XCTAssertNoThrow(try inspect(copy, identifier: "dev.sebastiano.remozio.macos.debug"))
            let changed = copy.appendingPathComponent(path)
            let file = try FileHandle(forWritingTo: changed); try file.seekToEnd(); try file.write(contentsOf: Data([0x41])); try file.close()
            XCTAssertThrowsError(try inspect(copy, identifier: "dev.sebastiano.remozio.macos.debug"))
        }
    }
    func testReSigningChangedHelperCannotBypassTheAppManifestHash() throws {
        let original = repository.appendingPathComponent(".build/macos-app/DerivedData/Build/Products/Debug/Remozio.app")
        guard FileManager.default.fileExists(atPath: original.path) else { throw XCTSkip("Build the app before artifact identity checks.") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let copy = root.appendingPathComponent("Remozio.app")
        try FileManager.default.copyItem(at: original, to: copy)
        let child = copy.appendingPathComponent("Contents/Helpers/RemozioCommandChild")
        for (path, identifier) in [(child, "dev.sebastiano.remozio.macos.command-child.debug"), (copy, "dev.sebastiano.remozio.macos.debug")] {
            let process = Process(); process.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            // A different code requirement changes the helper CDHash while preserving its identifier and generation.
            process.arguments = ["--force", "--sign", "-", "--options", "runtime", "--identifier", identifier,
                                 "-r", "=designated => identifier \"\(identifier)\" and info[RemozioSecurityGeneration] = \"1\"", path.path]
            process.standardOutput = FileHandle.nullDevice; process.standardError = FileHandle.nullDevice
            try process.run(); process.waitUntilExit(); XCTAssertEqual(process.terminationStatus, 0)
        }
        XCTAssertThrowsError(try inspect(copy, identifier: "dev.sebastiano.remozio.macos.debug")) {
            XCTAssertEqual($0 as? ReleaseManifestError, .identityMismatch)
        }
    }
    func testUndeclaredExecutableCannotBecomeCompleteReleaseEvidence() throws {
        let original = repository.appendingPathComponent(".build/macos-app/DerivedData/Build/Products/Debug/Remozio.app")
        guard FileManager.default.fileExists(atPath: original.path) else { throw XCTSkip("Build the app before inventory checks.") }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        for relativePath in ["Contents/Helpers/UnlistedHelper", "Contents/Resources/UnlistedHelper", "Contents/Resources/UnlistedScript", "Contents/Helpers/UnlistedAlias", "Contents/Resources/UnlistedDirectoryAlias", "Contents/Resources/UnlistedTree"] {
            let copy = root.appendingPathComponent(UUID().uuidString + ".app")
            try FileManager.default.copyItem(at: original, to: copy)
            let extra = copy.appendingPathComponent(relativePath)
            if relativePath.hasSuffix("Tree") {
                let version = extra.appendingPathComponent("Versions/B")
                try FileManager.default.createDirectory(at: version.appendingPathComponent("PrivateHeaders"), withIntermediateDirectories: true)
                try FileManager.default.createDirectory(at: version.appendingPathComponent("Resources"), withIntermediateDirectories: false)
                try FileManager.default.copyItem(at: copy.appendingPathComponent("Contents/Helpers/RemozioCommandChild"),
                    to: version.appendingPathComponent("UnlistedHelper"))
                for (name, target) in [("PrivateHeaders", "Versions/Current/PrivateHeaders"),
                                       ("Resources", "Versions/Current/Resources"),
                                       ("Versions/Current", "B"), ("UnlistedHelper", "Versions/Current/UnlistedHelper")] {
                    try FileManager.default.createSymbolicLink(atPath: extra.appendingPathComponent(name).path, withDestinationPath: target)
                }
            } else if relativePath.hasSuffix("DirectoryAlias") {
                try FileManager.default.createSymbolicLink(atPath: extra.path, withDestinationPath: "../Helpers")
            } else if relativePath.hasSuffix("Alias") {
                try FileManager.default.createSymbolicLink(atPath: extra.path, withDestinationPath: "RemozioCommandChild")
            } else if relativePath.hasSuffix("Script") {
                try Data("#!/bin/sh\nexit 0\n".utf8).write(to: extra)
                try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: extra.path)
            } else {
                try FileManager.default.copyItem(at: copy.appendingPathComponent("Contents/Helpers/RemozioCommandChild"), to: extra)
            }
            let sign = Process(); sign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            sign.arguments = ["--force", "--sign", "-", "--options", "runtime", "--identifier", "dev.sebastiano.remozio.macos.debug", copy.path]
            sign.standardOutput = FileHandle.nullDevice; sign.standardError = FileHandle.nullDevice
            try sign.run(); sign.waitUntilExit(); XCTAssertEqual(sign.terminationStatus, 0)
            let verify = Process(); verify.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
            verify.arguments = ["--verify", "--deep", "--strict", copy.path]
            verify.standardOutput = FileHandle.nullDevice; verify.standardError = FileHandle.nullDevice
            try verify.run(); verify.waitUntilExit(); XCTAssertEqual(verify.terminationStatus, 0)
            XCTAssertThrowsError(try inspect(copy, identifier: "dev.sebastiano.remozio.macos.debug"), relativePath) {
                XCTAssertEqual($0 as? ReleaseManifestError, .identityMismatch)
            }
        }
    }
    func testInventoryBoundsAndInternalAliasesDoNotHideCode() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let contents = root.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents, withIntermediateDirectories: false)
        let code = contents.appendingPathComponent("code")
        // Even a non-executable Mach-O file belongs to the code inventory.
        try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: code)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: code.path)
        try FileManager.default.createSymbolicLink(at: contents.appendingPathComponent("alias"), withDestinationURL: code)
        XCTAssertEqual(try SignedReleaseInspection.executableInventory(root), ["Contents/code", "Contents/alias"])
        let data = contents.appendingPathComponent("data")
        try Data("plain resource".utf8).write(to: data)
        try FileManager.default.createSymbolicLink(at: contents.appendingPathComponent("data-alias"), withDestinationURL: data)
        XCTAssertEqual(try SignedReleaseInspection.executableInventory(root), ["Contents/code", "Contents/alias"])
        XCTAssertThrowsError(try SignedReleaseInspection.executableInventory(root, maximumEntries: 1))
        try FileManager.default.createSymbolicLink(at: contents.appendingPathComponent("external"), withDestinationURL: repository)
        XCTAssertThrowsError(try SignedReleaseInspection.executableInventory(root)) {
            XCTAssertEqual($0 as? ReleaseManifestError, .unsafePath)
        }
    }
    func testFrameworkLinksDoNotSkipCanonicalVersionCode() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let framework = root.appendingPathComponent("Contents/Frameworks/Vendor.framework")
        let version = framework.appendingPathComponent("Versions/B")
        try FileManager.default.createDirectory(at: version.appendingPathComponent("PrivateHeaders"), withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: version.appendingPathComponent("Resources"), withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        try Data([0xcf, 0xfa, 0xed, 0xfe]).write(to: version.appendingPathComponent("Vendor"))
        for (name, target) in [("PrivateHeaders", "Versions/Current/PrivateHeaders"),
                               ("Resources", "Versions/Current/Resources"),
                               ("Versions/Current", "B"), ("Vendor", "Versions/Current/Vendor")] {
            try FileManager.default.createSymbolicLink(atPath: framework.appendingPathComponent(name).path, withDestinationPath: target)
        }
        XCTAssertEqual(try SignedReleaseInspection.executableInventory(root), [
            "Contents/Frameworks/Vendor.framework/Versions/B/Vendor",
            "Contents/Frameworks/Vendor.framework/Versions/Current/Vendor",
            "Contents/Frameworks/Vendor.framework/Vendor"
        ])
    }

    func testSymlinkBundleCannotBecomeInspectionEvidence() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let link = root.appendingPathComponent("candidate.app")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: repository)
        XCTAssertThrowsError(try inspect(link, identifier: "dev.sebastiano.remozio.macos.debug")) {
            XCTAssertEqual($0 as? ReleaseManifestError, .unsafePath)
        }
    }
    func testReleaseEntitlementsBindToTrustedTeamAndComponent() {
        let identifier = "dev.sebastiano.remozio.macos", team = "ABCDEFGHIJ"
        let applicationKey = "com.apple.application-identifier", teamKey = "com.apple.developer.team-identifier"
        for values: [String: Any] in [[:], [applicationKey: team + "." + identifier], [teamKey: team],
                                      [applicationKey: team + "." + identifier, teamKey: team]] {
            XCTAssertTrue(SignedReleaseInspection.validEntitlements(values, identifier: identifier, teamID: team))
        }
        for values: [String: Any] in [[applicationKey: identifier], [applicationKey: "OTHERTEAM1." + identifier],
                                      [applicationKey: team + ".dev.remozio.other"], [applicationKey: 1],
                                      [teamKey: "OTHERTEAM1"], [teamKey: true], [teamKey: NSNull()],
                                      ["com.apple.security.get-task-allow": false],
                                      ["com.apple.security.cs.disable-library-validation": true],
                                      ["keychain-access-groups": [team + ".shared"]]] {
            XCTAssertFalse(SignedReleaseInspection.validEntitlements(values, identifier: identifier, teamID: team))
        }
    }
    func testAdHocFixtureEntitlementsCannotClaimATeam() {
        let identifier = "dev.sebastiano.remozio.macos"
        XCTAssertTrue(SignedReleaseInspection.validEntitlements([:], identifier: identifier, teamID: nil))
        XCTAssertTrue(SignedReleaseInspection.validEntitlements(["com.apple.application-identifier": identifier], identifier: identifier, teamID: nil))
        for values: [String: Any] in [["com.apple.application-identifier": "ABCDEFGHIJ." + identifier],
                                      ["com.apple.developer.team-identifier": "ABCDEFGHIJ"],
                                      ["com.apple.developer.team-identifier": NSNull()]] {
            XCTAssertFalse(SignedReleaseInspection.validEntitlements(values, identifier: identifier, teamID: nil))
        }
    }
    func testProductionIdentityInputsCannotInjectARequirement() throws {
        for team in ["", "abcdef1234", "ABCDEFGHIJ\" or true"] {
            XCTAssertThrowsError(try SignedReleaseInspection.inspect(repository, teamID: team, appIdentifier: "dev.sebastiano.remozio.macos")) {
                XCTAssertEqual($0 as? ReleaseManifestError, .invalidDeclaration)
            }
        }
    }
}
