import CryptoKit
import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

final class RetainedSetupInstalledStartupTests: XCTestCase {
    private func retainedHost() throws -> GatewaySettingsConsumerHostConfiguration {
        let fixture = try RetainedSetupConsumerHostArchiveTests.Fixture()
        return try .decodeForReleaseArchive(fixture.bytes(stage: 3))
    }

    private func digests() throws -> RetainedSetupTransportHealthDigests {
        try .init(activationPlan: Data(repeating: 3, count: 32), inventory: Data(repeating: 4, count: 32))
    }

    func testUnboundTransportOpensOrdinaryWithoutLookingUpAuthority() async throws {
        let fixture = try RetainedSetupConsumerHostArchiveTests.Fixture()
        let opened = try await GatewaySettingsTransportHost.routeStartup(host: fixture.f.host(.transport),
            requireCurrent: { XCTFail("Unexpected retained verification") },
            read: { _, _, _ in XCTFail("Unexpected Authority lookup"); return (0, nil) },
            ordinary: { true }, health: { _ in XCTFail("Unexpected health owner"); return false })
        XCTAssertEqual(opened, true)
    }

    func testRegisteredRetainedTransportOpensOnlyOrdinary() async throws {
        let opened = try await GatewaySettingsTransportHost.routeStartup(host: retainedHost(), requireCurrent: {},
            read: { scope, challenge, _ in
                try RetainedSetupTransportStartupProjection.ordinary.reply(scope: scope, challenge: challenge)
            }, ordinary: { true }, health: { _ in XCTFail("Unexpected health owner"); return false })
        XCTAssertEqual(opened, true)
    }

    func testUnregisteredRetainedTransportOpensOnlyHealthWithTheSelectedPin() async throws {
        let selected = try digests()
        let opened = try await GatewaySettingsTransportHost.routeStartup(host: retainedHost(), requireCurrent: {},
            read: { scope, challenge, _ in
                try RetainedSetupTransportStartupProjection.activationHealth(selected).reply(scope: scope, challenge: challenge)
            },
            ordinary: { XCTFail("Unexpected ordinary owner"); return false },
            health: { pin in
                XCTAssertEqual(pin.requirement.activationPlanDigest, selected.activationPlan)
                XCTAssertEqual(pin.requirement.inventoryDigest, selected.inventory)
                return true
            })
        XCTAssertEqual(opened, true)
    }

    func testFailedRetainedLookupConstructsNeitherOwner() async throws {
        do {
            _ = try await GatewaySettingsTransportHost.routeStartup(host: retainedHost(), requireCurrent: {},
                read: { _, _, _ in (0, nil) },
                ordinary: { XCTFail("Unexpected ordinary owner") }, health: { _ in XCTFail("Unexpected health owner") })
            XCTFail("Expected the invalid reply to retire startup")
        } catch {
            XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, .invalidReply)
        }
    }

    func testInstalledAuthoritySelectionRejectsAlteredV6PlistAfterRegistration() throws {
        try MachineUpdateReplacementTests.withRegisteredRetainedAuthorityStartupFixture { snapshot, plan, release in
            XCTAssertTrue(snapshot.state.jobsRegistered)
            let scope = try XCTUnwrap(RetainedSetupTransportStartupScope.select(XCTUnwrap(plan.transport.settingsHost)))
            let selected = try RetainedSetupAuthorityStartup.requireSelection(configuration: plan.host,
                scope: scope, snapshot: snapshot, release: release, readJob: { path in
                    XCTAssertEqual(path, plan.authorityJob.path)
                    return plan.authorityJob.bytes
                })
            XCTAssertEqual(selected.authorityJob.bytes, plan.authorityJob.bytes)
            let ordinary = try InstalledAuthorityCommandRegistration.systemAccountJob(configuration: plan.host, bundlePath: plan.bundlePath)
            XCTAssertThrowsError(try RetainedSetupAuthorityStartup.requireSelection(configuration: plan.host,
                scope: scope, snapshot: snapshot, release: release, readJob: { _ in ordinary.bytes })) {
                XCTAssertEqual($0 as? InstallationServiceManifestError, .declarationMismatch)
            }
        }
    }

    func testRegisteredAuthorityReleasesSharedActivityAtCommandCheckIn() throws {
        let fixture = try ReleaseActivityFixture(), authority = try fixture.open(), updater = try fixture.open()
        let activity = try RetainedSetupAuthorityStartup.StartupActivity(token: authority.acquireShared(), registered: true)
        try activity.validate()
        XCTAssertThrowsError(try updater.acquireExclusive()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        activity.didTakeCommandReceiveRight()
        let update = try updater.acquireExclusive()
        defer { update.close() }
        try update.validateExclusive()
        XCTAssertNoThrow(try activity.validate())
    }

    func testHealthAuthorityKeepsSharedActivityUntilRetirement() throws {
        let fixture = try ReleaseActivityFixture(), authority = try fixture.open(), updater = try fixture.open()
        var activity: RetainedSetupAuthorityStartup.StartupActivity? =
            try .init(token: authority.acquireShared(), registered: false)
        try XCTUnwrap(activity).validate()
        activity?.didTakeCommandReceiveRight()
        XCTAssertThrowsError(try updater.acquireExclusive()) { XCTAssertEqual($0 as? ReleaseActivityError, .busy) }
        activity = nil
        let update = try updater.acquireExclusive()
        defer { update.close() }
        try update.validateExclusive()
    }

    func testEnrollmentWriterStillRefusesAnAlreadyRegisteredPlan() throws {
        try MachineUpdateReplacementTests.withRegisteredRetainedAuthorityStartupFixture { snapshot, plan, _ in
            XCTAssertThrowsError(try snapshot.requireInventoryEnrollmentSource(plan)) {
                XCTAssertEqual($0 as? RuntimeActivationError, .incomplete)
            }
            XCTAssertThrowsError(try snapshot.requireExactInventoryEnrollment(plan)) {
                XCTAssertEqual($0 as? PreparationStoreError, .staleRevision)
            }
            XCTAssertNoThrow(try snapshot.requireExactEnrolledInventory(plan))
        }
    }

    func testHealthLifetimeReceivesOneDrainOnlyAfterTheFinalGreeting() async throws {
        let host = try retainedHost(), scope = try XCTUnwrap(RetainedSetupTransportStartupScope.select(host))
        let key = P256.Signing.PrivateKey()
        let selected = try digests()
        let requirement = try MachineUpdateRetainedSetupHealthEvidence.Requirement(binding: scope.binding,
            activationPlanDigest: selected.activationPlan, inventoryDigest: selected.inventory, role: .transport,
            executionUID: scope.job.declaration.executionUID, code: scope.transportCode, publicKey: key.publicKey.x963Representation)
        let pin = try MachineUpdateRetainedSetupHealthPin(requirement: requirement, job: scope.job)
        let drained = Mutex(0)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: pin, verifyInvocation: {}, validateScope: {},
            onDrained: { drained.withLock { $0 += 1 } }, answer: {
                try MachineUpdateRetainedSetupHealthEvidence.answerActivation($0, expected: requirement,
                    sign: { try key.signature(for: $0).rawRepresentation })
            })
        func greet() async -> (UInt64, Data?) {
            await withCheckedContinuation { continuation in
                endpoint.healthHello { continuation.resume(returning: ($0, $1)) }
            }
        }
        let first = await greet()
        XCTAssertEqual(first.0, 1)
        let request = try MachineUpdateRetainedSetupHealthEvidence.activationChallenge(nonce: Data(repeating: 7, count: 32),
            expected: requirement)
        let response: Data? = await withCheckedContinuation { continuation in
            endpoint.checkUpdateHealth(request) { continuation.resume(returning: $0) }
        }
        XCTAssertNotNil(response)
        XCTAssertEqual(drained.withLock { $0 }, 0)
        let last = await greet()
        XCTAssertEqual(last.0, 1)
        XCTAssertEqual(drained.withLock { $0 }, 0)
        endpoint.connectionDidClose()
        endpoint.connectionDidClose()
        XCTAssertEqual(drained.withLock { $0 }, 1)
    }

    private final class Listener: NSObject, NSXPCListenerDelegate {
        let endpoint: RetainedSetupHealthXPCEndpoint
        init(endpoint: RetainedSetupHealthXPCEndpoint) { self.endpoint = endpoint }
        func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
            endpoint.exportHealth(on: connection)
            connection.activate()
            return true
        }
    }

    func testOrdinaryRecoveryCallerOnTheHealthListenerCannotChangeState() async throws {
        let host = try retainedHost(), scope = try XCTUnwrap(RetainedSetupTransportStartupScope.select(host))
        let pin = try digests().pin(scope: scope), admissions = Mutex(0)
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: pin, verifyInvocation: { admissions.withLock { $0 += 1 } },
            validateScope: {}, answer: { _ in XCTFail("The recovery client reached a signer"); return Data() })
        let native = NSXPCListener.anonymous(), delegate = Listener(endpoint: endpoint)
        native.delegate = delegate
        native.activate()
        defer { native.invalidate(); withExtendedLifetime(delegate) {} }
        let connection = NSXPCConnection(listenerEndpoint: native.endpoint)
        let driver = NativeGatewaySettingsConsumerDriver(connection: connection, verifyPeer: {})
        let channel = try GatewaySettingsConsumerChannel(driver: driver, role: .transport,
            macID: scope.binding.macID, accountID: scope.binding.accountID, expectedGeneration: nil,
            timeoutMilliseconds: 2_000, requestVersion: 2, challenge: { Data(repeating: 7, count: 32) })
        do {
            _ = try await channel.observeBinding()
            XCTFail("The recovery client received an ordinary binding")
        } catch let failure as GatewaySettingsControlChannelError {
            XCTAssertTrue(failure == .closed || failure == .invalidReply)
        }
        XCTAssertEqual(admissions.withLock { $0 }, 0)
        let greeting: (UInt64, Data?) = await withCheckedContinuation { continuation in
            endpoint.healthHello { continuation.resume(returning: ($0, $1)) }
        }
        XCTAssertEqual(greeting.0, 1)
        XCTAssertEqual(greeting.1, try pin.requirement.encoded)
    }
}
