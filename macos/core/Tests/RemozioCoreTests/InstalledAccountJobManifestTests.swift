import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class InstalledAccountJobManifestTests: XCTestCase {
    private let account = Data(repeating: 1, count: 16)
    private let bundle = MachineBootstrap.bundlePath
    private func job(_ role: AuthorityCodeRole = .authority, account: Data? = nil, bundlePath: String? = nil) throws -> InstalledAccountJobManifest {
        let account = account ?? self.account
        return try .init(accountID: account, role: role, executionUID: role == .authority ? 0 : role == .notificationGateway ? 20001 : 20000,
            userName: role == .authority ? "root" : ServiceAccountClaim.recordName(accountID: account, role: role == .notificationGateway ? .gateway : .transport),
            bundlePath: bundlePath ?? bundle)
    }
    // Logical signed-release metadata only. No native signing, installation or launchd admission is claimed.
    private func release(bundlePath: String? = nil, includingGateway: Bool = false) throws -> SignedReleaseEvidence {
        let roles: [AuthorityCodeRole] = [.app, .authority, .transport] + (includingGateway ? [.notificationGateway] : [])
        let components = try roles.map { role -> ReleaseComponent in
            let path: String
            switch role {
            case .app: path = "Contents/MacOS/Remozio"
            case .authority: path = InstalledAuthorityCommandConfiguration.executablePath
            case .notificationGateway: path = "Contents/Library/LaunchServices/RemozioGateway"
            default: path = "Contents/Library/LaunchServices/RemozioTransport"
            }
            return try .init(role: role, identifier: "dev.remozio.role-\(role.rawValue)", generation: 1, relativePath: path,
                codeDirectoryHash: role == .app ? nil : Data(repeating: UInt8(role.rawValue), count: 20), build: "1", teamID: "ABCDEFGHIJ", formats: [])
        }
        return try .init(manifest: .init(release: "1", build: "1", components: components),
            codeDirectoryHashes: Dictionary(uniqueKeysWithValues: roles.map { ($0, Data(repeating: UInt8($0.rawValue), count: 20)) }))
    }
    private func inventory(account: Data? = nil, bundlePath: String? = nil, includingGateway: Bool = false) throws -> InstallationInventory {
        let account = account ?? self.account, bundlePath = bundlePath ?? bundle
        return try .init(macID: Data(repeating: 2, count: 16), installationID: Data(repeating: 3, count: 16),
            revision: Data(repeating: 4, count: 16), bundlePath: bundlePath, releaseDigest: InstallationInventory.digest(release(includingGateway: includingGateway)),
            accounts: [.init(accountID: account, ownerUID: 501)],
            services: [job(.authority, account: account, bundlePath: bundlePath).declaration,
                       job(.transport, account: account, bundlePath: bundlePath).declaration] +
                (includingGateway ? [job(.notificationGateway, account: account, bundlePath: bundlePath).declaration] : []))
    }
    private func dictionary(_ bytes: Data) throws -> [String: Any] {
        try XCTUnwrap(PropertyListSerialization.propertyList(from: bytes, options: [], format: nil) as? [String: Any])
    }
    func testAuthorityJobBindsTheRootHostAndAllAccountEndpoints() throws {
        let value = try job(), paths = try RuntimePreparationPaths(accountID: account), fields = try dictionary(value.bytes)
        XCTAssertEqual(value.path, "/Library/LaunchDaemons/" + paths.namespace + ".authority.plist")
        XCTAssertEqual(value.declaration.accountID, account); XCTAssertEqual(value.declaration.executionUID, 0)
        XCTAssertEqual(fields["UserName"] as? String, "root"); XCTAssertEqual(fields["GroupName"] as? String, "wheel")
        XCTAssertNil(fields["BundleProgram"])
        XCTAssertEqual(fields["Program"] as? String, bundle + "/" + InstalledAuthorityCommandConfiguration.executablePath)
        XCTAssertEqual(fields["ProgramArguments"] as? [String], [value.executablePath, "--command-configuration", paths.privateDirectory + "/command-host.cbor"])
        XCTAssertEqual(Set(try XCTUnwrap(fields["MachServices"] as? [String: Bool]).keys),
            [paths.authorityService, paths.commandService, paths.presenceService])
        XCTAssertNoThrow(try value.validate(value.bytes, inventory: inventory(), release: release()))
    }
    func testTransportJobUsesOnlyTheReservedIdentityAndPairingConfiguration() throws {
        let value = try job(.transport), paths = try RuntimePreparationPaths(accountID: account), fields = try dictionary(value.bytes)
        let name = ServiceAccountClaim.recordName(accountID: account, role: .transport)
        XCTAssertEqual(value.declaration.executionUID, 20000)
        XCTAssertEqual(fields["UserName"] as? String, name); XCTAssertEqual(fields["GroupName"] as? String, name)
        XCTAssertEqual(fields["ProgramArguments"] as? [String], [value.executablePath, "--pairing-configuration", paths.transportConfiguration])
        XCTAssertEqual(Set(try XCTUnwrap(fields["MachServices"] as? [String: Bool]).keys), [paths.pairingService])
        XCTAssertNoThrow(try value.validate(value.bytes, inventory: inventory(), release: release()))
    }
    func testGatewayJobUsesItsReservedAccountAndBothDistinctEndpoints() throws {
        let value = try job(.notificationGateway), paths = try RuntimePreparationPaths(accountID: account)
        let fields = try dictionary(value.bytes)
        XCTAssertEqual(value.declaration.executionUID, 20001)
        XCTAssertEqual(value.userName, ServiceAccountClaim.recordName(accountID: account, role: .gateway))
        XCTAssertEqual(fields["ProgramArguments"] as? [String], [value.executablePath, "--configuration", paths.gatewayConfiguration])
        XCTAssertEqual(Set(try XCTUnwrap(fields["MachServices"] as? [String: Bool]).keys), [paths.gatewayService, paths.gatewayWakeService])
        XCTAssertEqual(value.executablePath, bundle + "/Contents/Library/LaunchServices/RemozioGateway")
        XCTAssertNoThrow(try value.validate(value.bytes, inventory: inventory(includingGateway: true), release: release(includingGateway: true)))
        XCTAssertThrowsError(try value.validate(value.bytes, inventory: inventory(), release: release()))
        let file = AdministrativeSetupPublication.File.accountJob(accountID: account, role: .notificationGateway)
        XCTAssertNoThrow(try file.validate()); XCTAssertEqual(file.name, value.declaration.plistName)
    }

    func testChangedProgramIdentityArgumentsEndpointsOrExtraKeysCannotPass() throws {
        let value = try job(), original = try dictionary(value.bytes)
        let changes: [(String, Any)] = [("Program", "/usr/bin/true"), ("UserName", "nobody"), ("GroupName", "staff"),
            ("ProgramArguments", [value.executablePath, "--configuration", value.configurationPath]),
            ("MachServices", ["dev.remozio.injected": true]), ("KeepAlive", false),
            ("EnvironmentVariables", ["DYLD_INSERT_LIBRARIES": "/private/other"]),
            ("BundleProgram", InstalledAuthorityCommandConfiguration.executablePath)]
        for (key, replacement) in changes {
            var changed = original; changed[key] = replacement
            let bytes = try PropertyListSerialization.data(fromPropertyList: changed, format: .binary, options: 0)
            XCTAssertThrowsError(try value.validate(bytes, inventory: inventory(), release: release()))
        }
        XCTAssertThrowsError(try value.validate(value.bytes, inventory: inventory(account: Data(repeating: 8, count: 16)), release: release()))
        XCTAssertThrowsError(try value.validate(value.bytes, inventory: inventory(bundlePath: "/Library/Other.app"), release: release()))
    }
    func testReconstructionKeepsBytesAndAccountNamespacesIndependent() throws {
        for role: AuthorityCodeRole in [.authority, .transport, .notificationGateway] {
            let first = try job(role), again = try job(role), other = try job(role, account: Data(repeating: 8, count: 16))
            XCTAssertEqual(first.bytes, again.bytes); XCTAssertEqual(first.path, again.path)
            XCTAssertNotEqual(first.path, other.path); XCTAssertNotEqual(first.configurationPath, other.configurationPath)
            XCTAssertTrue(first.machServices.isDisjoint(with: other.machServices))
        }
    }
    func testXMLPreservesSpecialPathCharactersWithoutAddingPlistKeys() throws {
        let path = "/Library/R&m's <fixture>\r\n\t/Remozio.app", value = try job(bundlePath: path)
        let fields = try dictionary(value.bytes)
        XCTAssertEqual(fields["Program"] as? String, value.executablePath)
        XCTAssertEqual(fields["ProgramArguments"] as? [String], value.arguments)
        XCTAssertEqual(Set(fields.keys), ["Label", "Program", "UserName", "GroupName", "ProgramArguments", "RunAtLoad", "KeepAlive", "MachServices"])
    }
    func testUnsupportedRolesIdentitiesAndInvalidPathsAreRejectedBeforePublication() throws {
        for (role, uid, name): (AuthorityCodeRole, UInt32, String) in [(.authority, 501, "root"), (.authority, 0, "nobody"),
            (.transport, 0, "root"), (.transport, 20000, "other"), (.notificationGateway, 20001, "gateway")] {
            XCTAssertThrowsError(try InstalledAccountJobManifest(accountID: account, role: role, executionUID: uid, userName: name, bundlePath: bundle))
        }
        for path in ["relative.app", "/Library/../Other.app", "/Library//Other.app", "/Library/\u{1}/Other.app", "/Library/\u{fffe}/Other.app"] {
            XCTAssertThrowsError(try job(bundlePath: path))
        }
    }
}

extension InstalledAccountJobManifestTests {
    func testSettingsEndpointIsOptInAndOnlyChangesTheAuthorityServiceSet() throws {
        let original = try job(), paths = try RuntimePreparationPaths(accountID: account)
        let enabled = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true)
        XCTAssertEqual(enabled.declaration, original.declaration); XCTAssertEqual(enabled.path, original.path)
        XCTAssertEqual(enabled.arguments, original.arguments); XCTAssertEqual(enabled.configurationPath, original.configurationPath)
        XCTAssertEqual(enabled.machServices, original.machServices.union([paths.gatewaySettingsControlService]))
        XCTAssertEqual(Set(try XCTUnwrap(dictionary(enabled.bytes)["MachServices"] as? [String: Bool]).keys), enabled.machServices)
        XCTAssertNoThrow(try enabled.validate(enabled.bytes, inventory: inventory(), release: release()))
        XCTAssertThrowsError(try enabled.validate(original.bytes, inventory: inventory(), release: release()))
        XCTAssertThrowsError(try original.validate(enabled.bytes, inventory: inventory(), release: release()))
        XCTAssertEqual(try job().bytes, original.bytes)
        for role: AuthorityCodeRole in [.transport, .notificationGateway] {
            let value = try job(role)
            XCTAssertThrowsError(try InstalledAccountJobManifest(accountID: account, role: role,
                executionUID: value.declaration.executionUID, userName: value.userName, bundlePath: bundle,
                gatewaySettingsControlEnabled: true))
        }
    }
}

extension InstalledAccountJobManifestTests {
    func testInstalledReadinessAddsOnlyTheProtectedAuthorityMachService() throws {
        let settings = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true)
        let readiness = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true, installedReadinessEnabled: true)
        let service = try MachineUpdateAuthorityReadinessDeclaration.serviceName(accountID: account)
        XCTAssertEqual(readiness.machServices, settings.machServices.union([service]))
        XCTAssertEqual(readiness.arguments, settings.arguments)
        XCTAssertThrowsError(try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, installedReadinessEnabled: true))
        XCTAssertThrowsError(try readiness.validate(settings.bytes, inventory: inventory(), release: release()))
    }
}

extension InstalledAccountJobManifestTests {
    func testRetainedHealthJobValueIsOptInAndRequiresTheAuthoritySettingsJob() throws {
        let ordinary = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true)
        let retained = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true, retainedSetupHealthEnabled: true)
        let health = try MachineUpdateRetainedSetupHealthService.authority(accountID: account)
        let startupView = try MachineUpdateRetainedSetupHealthService.transportStartupView(accountID: account)
        XCTAssertNotEqual(health, startupView)
        XCTAssertEqual(retained.machServices, ordinary.machServices.union([health, startupView]))
        let plist = try dictionary(retained.bytes)
        let declared = try XCTUnwrap(plist["MachServices"] as? [String: Bool])
        XCTAssertEqual(Set(declared.keys), retained.machServices)
        XCTAssertTrue(declared.values.allSatisfy { $0 })
        XCTAssertEqual(retained.arguments, ordinary.arguments); XCTAssertEqual(retained.declaration, ordinary.declaration)
        XCTAssertEqual(retained.path, ordinary.path); XCTAssertEqual(retained.configurationPath, ordinary.configurationPath)
        let explicitFalse = try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, gatewaySettingsControlEnabled: true, retainedSetupHealthEnabled: false)
        XCTAssertEqual(explicitFalse.bytes, ordinary.bytes)
        XCTAssertThrowsError(try InstalledAccountJobManifest(accountID: account, role: .authority, executionUID: 0,
            userName: "root", bundlePath: bundle, retainedSetupHealthEnabled: true)) {
            XCTAssertEqual($0 as? InstallationServiceManifestError, .invalidExpectation)
        }
        for role: AuthorityCodeRole in [.transport, .notificationGateway] {
            let original = try job(role)
            XCTAssertThrowsError(try InstalledAccountJobManifest(accountID: account, role: role,
                executionUID: original.declaration.executionUID, userName: original.userName, bundlePath: bundle,
                retainedSetupHealthEnabled: true)) {
                XCTAssertEqual($0 as? InstallationServiceManifestError, .invalidExpectation)
            }
        }
    }
}

extension InstalledAccountJobManifestTests {
    func testOrdinaryAuthorityJobStillUsesItsOriginalManifest() throws {
        let fixture = try RuntimeActivationFixture()
        let config = fixture.plan.host
        let selected = try InstalledAuthorityCommandRegistration.systemAccountJob(
            configuration: config, bundlePath: fixture.plan.bundlePath)
        XCTAssertEqual(selected.bytes, fixture.plan.authorityJob.bytes)
        XCTAssertFalse(selected.machServices.contains(try MachineUpdateRetainedSetupHealthService.authority(
            accountID: config.command.accountID)))
    }

    func testRegisteredRetainedAuthorityJobRequiresExactV6Bytes() throws {
        try MachineUpdateReplacementTests.withRetainedRuntimeCompatibilityFixture { fixture in
            let plan = fixture.plan
            let inventory = try plan.enrolledInventory(plan.retainedSetupInventory)
            let selected = try InstalledAuthorityCommandRegistration.systemAccountJob(
                configuration: plan.host, bundlePath: plan.bundlePath, retained: .init(plan: plan, jobsRegistered: true))
            XCTAssertEqual(selected.bytes, plan.authorityJob.bytes)
            XCTAssertNoThrow(try selected.validate(plan.authorityJob.bytes, inventory: inventory, release: fixture.candidate))
            let ordinary = try InstalledAuthorityCommandRegistration.systemAccountJob(
                configuration: plan.host, bundlePath: plan.bundlePath)
            XCTAssertThrowsError(try selected.validate(ordinary.bytes, inventory: inventory, release: fixture.candidate)) {
                XCTAssertEqual($0 as? InstallationServiceManifestError, .declarationMismatch)
            }
            XCTAssertThrowsError(try InstalledAuthorityCommandRegistration.systemAccountJob(configuration: plan.host,
                bundlePath: plan.bundlePath, retained: .init(plan: plan, jobsRegistered: false))) {
                XCTAssertEqual($0 as? InstalledAuthorityCommandError, .changedConfiguration)
            }
        }
    }
}
