import Darwin
import Foundation
import RemozioProtocol
import Security
import XCTest
@testable import RemozioCore

final class RuntimeSetupTests: XCTestCase {
    private enum Interrupted: Error { case injected }
    // These actual SQLite/file fixtures do not prove Root ownership, native accounts, or service registration.
    private final class Fixture {
        let f: AccountPreparationFixture
        let machine: PreparationIntentStore
        let account: AccountPreparationIntent
        let plan: ServiceAccountPlan
        let directory: ProtectedSetupDirectory
        var creations = 0, publications = 0
        init(pairingPolicy: SetupPairingPolicy) throws {
            let roles: [AuthorityCodeRole] = [.app, .authority, .transport, .notificationGateway, .commandFrontend, .commandMonitor, .commandChild]
            let policy = try AuthorityCodePolicy(entries: roles.map { role in
                try .init(role: role, teamID: "ABCDEFGHIJ", identifier: "dev.remozio.role-\(role.rawValue)",
                    installedGeneration: 1, minimumGeneration: 1, codeDirectoryHash: Data(repeating: UInt8(role.rawValue), count: 20), active: true)
            })
            let fixture = try AccountPreparationFixture(policy: policy)
            f = fixture
            try fixture.open(initialize: true).close()
            let setup = try SetupAccountOwner(openMachine: { try fixture.open() }, expectedReleaseDigest: fixture.release,
                resume: { _, _ in throw Interrupted.injected }, accountCodePolicy: fixture.policy,
                pairingPolicy: pairingPolicy, lookupAccount: { _ in fixture.identity })
            let reserved = try setup.beginEnrollment(callerUID: getuid(), allowedTargetUIDs: [0], disclosureAccepted: true)
            try setup.close()
            machine = try f.open()
            account = try f.resume(machine, reserved)
            plan = try .init(account: account, planID: AccountPreparationIntent.randomID(), claims: [
                .init(accountID: account.accountID, role: .transport, number: 20000, userID: UUID(), groupID: UUID()),
                .init(accountID: account.accountID, role: .gateway, number: 20001, userID: UUID(), groupID: UUID())])
            try machine.retainServiceAccountPlan(plan); try machine.completeServiceAccountPlan(plan)
            directory = try .init(anchor: f.root.path, relativePath: "runtime", owner: getuid())
        }
        deinit { directory.close(); try? machine.close() }
        var state: RuntimePreparationState { get throws { try machine.runtimePreparation(accountID: account.accountID) } }
        func prepare(_ expected: RuntimePreparationState, verify: @escaping () throws -> Void = {},
                     verifyBoundary: () throws -> Void = {}, writeCommandFile: Bool = false,
                     publishFixtureFiles: (Data, () throws -> Void) throws -> Void = { _, _ in },
                     stage: (RuntimePublicationController.Stage) throws -> Void = { _ in }) throws -> RuntimePreparationState {
            try RuntimePublicationController.prepare(machine: machine, account: account, expected: expected,
                verifyCurrent: verify, verifyBoundary: verifyBoundary, verifyServices: { services in XCTAssertEqual(services, self.plan) },
                verifyAuthority: { XCTAssertEqual($0.authorityPublicKey, self.account.authorityPublicKey) },
                restoreMaterial: { services, reference, check in
                    try RuntimeMaterialPreparation.restoreOrCreate(directory: self.directory, owner: getuid(), account: self.account,
                        services: services, expected: reference, verifyCurrent: check, verifyBoundary: verifyBoundary, make: {
                            self.creations += 1
                            let now = Date()
                            return try .create(services: services, notValidBefore: now.addingTimeInterval(-60), notValidAfter: now.addingTimeInterval(600))
                        })
                }, publish: { bundle, material, check in
                    try check(); self.publications += 1
                    XCTAssertEqual(bundle.transport.transport.identityPublicKeyInfo, material.transportPublicKeyInfo)
                    XCTAssertEqual(bundle.command.presence.pairing?.transportPublicKey, try material.reference.transportPublicKeyX963)
                    XCTAssertEqual(bundle.frontendClient.serviceName, bundle.command.serviceName)
                    try withoutActuallyEscaping(check) { scopedCheck in
                        try publishFixtureFiles(bundle.command.canonicalBytes, scopedCheck)
                    }
                    if writeCommandFile {
                        _ = try AdministrativeSetupPublication.publish(bundle.command.canonicalBytes, file: .commandConfiguration,
                            directory: self.directory, owner: getuid(), verify: check)
                    }
                }, didStage: stage)
        }
        func owner() throws -> SetupAccountOwner {
            try .init(machine: machine, expectedReleaseDigest: f.release, resume: { _, _ in throw Interrupted.injected },
                accountCodePolicy: f.policy, lookupAccount: { uid in
                    guard uid == self.f.identity.uid else { throw AdministrativeSetupError.wrongAccount }; return self.f.identity
                }, prepareRuntime: { machine, account, expected, accepted, verify in
                    XCTAssertTrue(machine === self.machine); XCTAssertEqual(account, self.account); XCTAssertTrue(accepted)
                    return try withoutActuallyEscaping(verify) { try self.prepare(expected, verify: $0) }
                })
        }
    }
    func testSignedRuntimeChecksScaleWithDurableFilesAndStayOutOfLeafCallbacks() throws {
        var currentsByStage: [[Int]] = []
        var walksByStage: [[Int]] = []
        for fileCount in [1, 8] {
            let fixture = try fixture()
            let inventory = try XCTUnwrap(fixture.machine.inventory())
            let bundle = fixture.f.root.appendingPathComponent("release/Fixture.app")
            try FileManager.default.createDirectory(at: bundle, withIntermediateDirectories: true)
            let lease = try ReleaseDestinationLease(anchor: fixture.f.root.path,
                relativeDirectory: "release", owner: getuid())
            defer { lease.close() }
            let host = RuntimePublicationController.HostCheck()
            var signed = 0, currents = 0, walks = 0
            var checkpointCounts: [Int] = []
            var currentCounts: [Int] = []
            var walkCounts: [Int] = []
            func verify(_ kind: RuntimePublicationController.HostCheck.Kind) throws {
                if kind.isCurrent { currents += 1 }
                try host.verify(inventory: inventory, kind: kind, snapshot: {
                    walks += 1
                    return try lease.snapshotInstalledApplication(name: "Fixture.app")
                }, verifySigned: { signed += 1 }, verifyExecutable: {})
            }
            try verify(.boundary)
            let state = try fixture.prepare(fixture.state, verify: { try verify(.current) },
                verifyBoundary: { try verify(.boundary) }, publishFixtureFiles: { bytes, check in
                    for index in 0..<fileCount {
                        let before = signed
                        for _ in 0..<11 { try check() }
                        XCTAssertEqual(signed, before)
                        let directory = try ProtectedSetupDirectory(anchor: fixture.f.root.path,
                            relativePath: "leaf-\(index)", owner: getuid())
                        defer { directory.close() }
                        _ = try AdministrativeSetupPublication.publish(bytes, file: .commandConfiguration, directory: directory,
                            owner: getuid(), verify: check, verifyBoundary: { try verify(.boundary) })
                        XCTAssertEqual(signed, before + 2)
                    }
                }, stage: { _ in
                    checkpointCounts.append(signed)
                    currentCounts.append(currents)
                    walkCounts.append(walks)
                })
            XCTAssertTrue(state.configurationPublished)
            XCTAssertEqual(checkpointCounts, [3, 4, 4 + 2 * fileCount, 8 + 2 * fileCount])
            XCTAssertEqual(walkCounts, zip(currentCounts, checkpointCounts).map { current, signed in current + 2 * signed })
            try verify(.boundary)
            XCTAssertEqual(signed, 9 + 2 * fileCount)
            XCTAssertEqual(walks, currents + 2 * signed)
            currentsByStage.append(currentCounts + [currents])
            walksByStage.append(walkCounts + [walks])
        }
        // Each new file adds eleven nested callbacks, three publication callbacks, and two signed checks.
        XCTAssertEqual(zip(currentsByStage[1], currentsByStage[0]).map { eight, one in eight - one }, [0, 0, 98, 98, 98])
        XCTAssertEqual(zip(walksByStage[1], walksByStage[0]).map { eight, one in eight - one }, [0, 0, 126, 126, 126])
    }

    func testFreshRuntimeChecksTheSignatureBeforeEveryPublication() throws {
        let fixture = try fixture()
        let inventory = try XCTUnwrap(fixture.machine.inventory())
        let root = fixture.f.root
        let sharedRoot = URL(fileURLWithPath: "/private/tmp").appendingPathComponent("remozio-runtime-shared-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: sharedRoot, withIntermediateDirectories: false,
            attributes: [.posixPermissions: 0o755])
        defer { try? FileManager.default.removeItem(at: sharedRoot) }
        try FileManager.default.createDirectory(at: root.appendingPathComponent("release/Fixture.app"),
            withIntermediateDirectories: true)
        let release = try ReleaseDestinationLease(anchor: root.path, relativeDirectory: "release", owner: getuid())
        defer { release.close() }
        let host = RuntimePublicationController.HostCheck()
        var fullChecks: [RuntimePreparationState] = []
        var stageCounts: [Int] = []
        func check(_ kind: RuntimePublicationController.HostCheck.Kind) throws {
            try host.verify(inventory: inventory, kind: kind, snapshot: {
                try release.snapshotInstalledApplication(name: "Fixture.app")
            }, verifySigned: { fullChecks.append(try fixture.state) }, verifyExecutable: {})
        }
        func full() throws { try check(.boundary) }
        let current = { try check(.current) }

        func publishDirectory(_ relativePath: String, anchor: URL,
                              visibility: ProtectedSetupDirectory.Visibility) throws -> ProtectedSetupDirectory {
            let before = fullChecks.count
            return try ProtectedSetupDirectory(anchor: anchor.path, relativePath: relativePath, owner: getuid(),
                visibility: visibility, beforePublication: {
                    XCTAssertFalse(FileManager.default.fileExists(atPath: anchor.appendingPathComponent(relativePath).path))
                    try full()
                }, didStage: { stage in
                    if case .published = stage { XCTAssertEqual(fullChecks.count, before + 1) }
                })
        }
        try full()
        var openedRuntime: ProtectedSetupDirectory?
        defer { openedRuntime?.close() }
        let state = try RuntimePublicationController.prepare(machine: fixture.machine, account: fixture.account,
            expected: fixture.state, verifyCurrent: current, verifyBoundary: full,
            verifyServices: { XCTAssertEqual($0, fixture.plan) }, verifyAuthority: { _ in },
            restoreMaterial: { services, reference, verify in
                if reference == nil {
                    openedRuntime = try publishDirectory("new-runtime", anchor: root, visibility: .privateState)
                    let servicesDirectory = try publishDirectory("Services", anchor: sharedRoot, visibility: .sharedMetadata)
                    defer { servicesDirectory.close() }
                    let shared = try publishDirectory("Services/account", anchor: sharedRoot, visibility: .sharedMetadata)
                    defer { shared.close() }
                    var stagedAt = 0
                    _ = try ServiceReleaseActivityFileProvisioning.prepare(parent: shared, owner: getuid(),
                        groups: [.transport: getgid(), .gateway: getgid()], mode: .createIfAbsent, expected: nil,
                        verifyCurrent: current, verifyBoundary: full, verifyReadback: current, didStage: { stage in
                            switch stage {
                            case .staged: stagedAt = fullChecks.count
                            case .published: XCTAssertEqual(fullChecks.count, stagedAt + 1)
                            }
                        })
                }
                let directory = try XCTUnwrap(openedRuntime)
                let before = fullChecks.count
                return try RuntimeMaterialPreparation.restoreOrCreate(directory: directory, owner: getuid(),
                    account: fixture.account, services: services, expected: reference, verifyCurrent: verify,
                    verifyBoundary: full, publicationChecks: reference == nil ? .runtimePreparation : .confirmedRuntimeReadback,
                    make: {
                        XCTAssertNil(reference)
                        let now = Date()
                        return try .create(services: services, notValidBefore: now.addingTimeInterval(-60),
                            notValidAfter: now.addingTimeInterval(600))
                    }, didStage: { stage in
                        if case .published = stage { XCTAssertEqual(fullChecks.count, before + 1) }
                    })
            }, publish: { bundle, _, verify in
                try full()
                for index in 0..<8 {
                    let directory = try ProtectedSetupDirectory(anchor: root.path, relativePath: "output-\(index)", owner: getuid())
                    defer { directory.close() }
                    let before = fullChecks.count
                    try AdministrativeSetupPublication.publishRuntimeFile(bundle.command.canonicalBytes,
                        file: .commandConfiguration, directory: directory, owner: getuid(),
                        verifyCurrent: verify, verifyBoundary: full, didStage: { stage in
                            if case .published = stage { XCTAssertEqual(fullChecks.count, before + 1) }
                        })
                    XCTAssertEqual(fullChecks.count, before + 1)
                }
            }, didStage: { _ in stageCounts.append(fullChecks.count) })
        XCTAssertTrue(state.configurationPublished)
        XCTAssertEqual(stageCounts, [7, 8, 17, 19])
        XCTAssertEqual(fullChecks.count, 19)
        XCTAssertNil(fullChecks.dropFirst(7).first?.reference)
        XCTAssertEqual(fullChecks.last?.reference, state.reference)
        XCTAssertEqual(fullChecks.last?.configurationPublished, false)
    }

    func testRuntimeMaterialReplayRequiresFullCheckBeforeSynchronizing() throws {
        let fixture = try fixture()
        let now = Date()
        let material = try RuntimeMaterialPreparation.restoreOrCreate(directory: fixture.directory, owner: getuid(),
            account: fixture.account, services: fixture.plan, expected: nil, verifyCurrent: {}, make: {
                try .create(services: fixture.plan, notValidBefore: now.addingTimeInterval(-60),
                    notValidAfter: now.addingTimeInterval(600))
            })
        let reference = try material.reference
        let cases: [(RuntimeMaterialPreparation.PublicationChecks, Int)] = [(.runtimePreparation, 1), (.confirmedRuntimeReadback, 0)]
        for (checks, expectedFullChecks) in cases {
            var fullChecks = 0
            let retained = try RuntimeMaterialPreparation.restoreOrCreate(directory: fixture.directory, owner: getuid(),
                account: fixture.account, services: fixture.plan, expected: reference, verifyCurrent: {},
                verifyBoundary: { fullChecks += 1 }, publicationChecks: checks, make: { throw Interrupted.injected })
            XCTAssertEqual(try retained.reference, reference)
            XCTAssertEqual(fullChecks, expectedFullChecks)
        }
    }

    private func fixture(pairingPolicy: SetupPairingPolicy = .disabled) throws -> Fixture {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary-owner setup fixture") }
        return try .init(pairingPolicy: pairingPolicy)
    }

    func testRootPairingSelectionSurvivesReservationAndPublicationRetry() throws {
        let scope = try PairingLANScope(interfaceName: "en0", family: .ipv6)
        let selections: [SetupPairingPolicy] = [.disabled, .v2WithDecisionProof(lanScope: nil), .v2WithDecisionProof(lanScope: scope)]
        for selection in selections {
            let f = try fixture(pairingPolicy: selection)
            let retained = try XCTUnwrap(f.machine.accountPreparation(ownerUID: getuid()))
            XCTAssertEqual(retained.pairingPolicy, selection)
            let replay = try f.f.begin(f.machine, pairingPolicy: .disabled)
            XCTAssertEqual(replay, retained)
            XCTAssertThrowsError(try f.prepare(f.state, writeCommandFile: true, stage: {
                if $0 == .filesPublished { throw Interrupted.injected }
            })) { XCTAssertTrue($0 is Interrupted) }
            func published() throws -> Data {
                try ProtectedServiceConfiguration.read(anchor: f.directory.path,
                    relativePath: AdministrativeSetupPublication.File.commandConfiguration.name, owner: getuid())
            }
            let before = try published()
            let command = try AuthorityCommandStartupConfiguration.decode(before)
            let pairing = try XCTUnwrap(command.presence.pairing)
            XCTAssertEqual(pairing.transportPublicKey, try XCTUnwrap(f.state.reference).transportPublicKeyX963)
            switch selection {
            case .disabled:
                let legacy = try AuthorityPairingSetupConfiguration(transportPublicKey: pairing.transportPublicKey)
                XCTAssertEqual(pairing.canonicalBytes, legacy.canonicalBytes)
                XCTAssertNil(pairing.v2ActivationEnabled)
                XCTAssertFalse(pairing.decisionProofRequired)
            case .v2WithDecisionProof(let scope):
                XCTAssertEqual(pairing.v2ActivationEnabled, true)
                XCTAssertTrue(pairing.decisionProofRequired)
                XCTAssertEqual(pairing.lanScope, scope)
            }
            XCTAssertTrue(try f.prepare(f.state, writeCommandFile: true).configurationPublished)
            XCTAssertEqual(try published(), before)
            XCTAssertEqual(f.creations, 1)
        }
    }
    func testEveryInterruptedStageResumesTheSameIdentityWithoutResettingCompletion() throws {
        let stages: [RuntimePublicationController.Stage] = [.materialRestored, .referenceRetained, .filesPublished, .completed]
        for stop in stages {
            let f = try fixture(), before = try f.state
            XCTAssertThrowsError(try f.prepare(before, stage: { if $0 == stop { throw Interrupted.injected } })) {
                XCTAssertTrue($0 is Interrupted)
            }
            let privateBytes = try Data(contentsOf: URL(fileURLWithPath: f.directory.path + "/runtime-material.cbor"))
            let reference = try RuntimePreparationMaterial.decode(privateBytes).reference
            let done = try f.prepare(f.state)
            XCTAssertTrue(done.configurationPublished); XCTAssertEqual(done.reference, reference); XCTAssertEqual(f.creations, 1)
            let publications = f.publications
            XCTAssertEqual(try f.prepare(done), done); XCTAssertEqual(f.publications, publications)
            XCTAssertEqual(try Data(contentsOf: URL(fileURLWithPath: f.directory.path + "/runtime-material.cbor")), privateBytes)
            XCTAssertTrue(try XCTUnwrap(f.machine.inventory()).accounts.isEmpty)
        }
    }
    func testMissingEstablishedMaterialCannotBeRecreated() throws {
        let f = try fixture()
        XCTAssertThrowsError(try f.prepare(f.state, stage: { if $0 == .referenceRetained { throw Interrupted.injected } }))
        try FileManager.default.removeItem(atPath: f.directory.path + "/runtime-material.cbor")
        XCTAssertThrowsError(try f.prepare(f.state)) { XCTAssertEqual($0 as? RuntimePreparationError, .missingMaterial) }
        XCTAssertEqual(f.creations, 1); XCTAssertEqual(f.publications, 0); XCTAssertFalse(try f.state.configurationPublished)
    }
    func testChangedInventoryStopsBeforePublicationAndRetainsRecoveryMaterial() throws {
        let f = try fixture()
        XCTAssertThrowsError(try f.prepare(f.state, stage: { stage in
            if stage == .referenceRetained {
                let old = try XCTUnwrap(f.machine.inventory())
                _ = try f.machine.writeInventory(.init(macID: old.macID, installationID: old.installationID,
                    revision: AccountPreparationIntent.randomID(), bundlePath: old.bundlePath, releaseDigest: old.releaseDigest,
                    accounts: old.accounts, services: old.services, formatVersion: old.formatVersion), expectedRevision: old.revision)
            }
        })) { XCTAssertEqual($0 as? RuntimePreparationError, .changedScope) }
        XCTAssertEqual(f.publications, 0); XCTAssertNotNil(try f.state.reference); XCTAssertFalse(try f.state.configurationPublished)
    }
    func testOwnerRequiresCurrentProgressCallerAndExplicitCustodyConsent() throws {
        let f = try fixture(), owner = try f.owner(); defer { try? owner.close() }
        let before = try XCTUnwrap(owner.runtimeProgress(callerUID: getuid()))
        XCTAssertNil(before.materialID); XCTAssertFalse(before.configurationPublished)
        XCTAssertThrowsError(try owner.resumeRuntime(callerUID: getuid(), expected: before, fileCustodyAccepted: false)) {
            XCTAssertEqual($0 as? RuntimePreparationError, .custodyNotAccepted)
        }
        XCTAssertThrowsError(try owner.resumeRuntime(callerUID: getuid() + 1, expected: before, fileCustodyAccepted: true))
        XCTAssertEqual(f.creations, 0)
        let done = try owner.resumeRuntime(callerUID: getuid(), expected: before, fileCustodyAccepted: true)
        XCTAssertTrue(done.configurationPublished); XCTAssertNotNil(done.materialID)
        XCTAssertThrowsError(try owner.resumeRuntime(callerUID: getuid(), expected: before, fileCustodyAccepted: true)) {
            XCTAssertEqual($0 as? AdministrativeSetupError, .staleProgress)
        }
        XCTAssertEqual(try owner.resumeRuntime(callerUID: getuid(), expected: done, fileCustodyAccepted: true), done)
        XCTAssertEqual(f.creations, 1); XCTAssertEqual(f.publications, 1)
    }
    private final class Driver: SetupClientDriver, @unchecked Sendable {
        let endpoint: AdministrativeSetupXPCEndpoint
        init(_ endpoint: AdministrativeSetupXPCEndpoint) { self.endpoint = endpoint }
        func start(closed: @escaping @Sendable () -> Void) {}
        func close() { endpoint.close() }
        func invoke(_ call: SetupClientCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            switch call {
            case .runtimeHello: endpoint.runtimeHello { reply(.version($0)) }
            case .runtimeProgress: endpoint.runtimeProgress { reply(.progress($0)) }
            case .prepareRuntime(let expected, let accepted, let form):
                do { endpoint.prepareRuntime(try expected.bytes, fileCustodyAccepted: accepted, authorization: form) { reply(.progress($0)) } }
                catch { reply(.failed) }
            default: reply(.failed)
            }
        }
    }
    func testVersionFourChannelReadsWithoutAuthorizationAndPreparesOnlyOnExplicitCall() async throws {
        let f = try fixture(), owner = try f.owner(); defer { try? owner.close() }
        var authorizations = 0
        let endpoint = AdministrativeSetupXPCEndpoint(owner: owner, verify: { getuid() }, authorize: { _ in authorizations += 1 }, invalidate: {})
        let channel = AdministrativeSetupChannel(driver: Driver(endpoint), runtime: true)
        try await channel.start()
        let read = try await channel.runtimeProgress(), before = try XCTUnwrap(read)
        XCTAssertEqual(authorizations, 0); XCTAssertEqual(f.creations, 0)
        let done = try await channel.prepareRuntime(before, fileCustodyAccepted: true,
            authorization: Data(repeating: 0, count: MemoryLayout<AuthorizationExternalForm>.size))
        XCTAssertTrue(done.configurationPublished); XCTAssertEqual(authorizations, 1)
        let after = try await channel.runtimeProgress(); XCTAssertEqual(after, done); XCTAssertEqual(authorizations, 1)
        let bytes = try done.bytes
        XCTAssertNil(bytes.range(of: Data(f.directory.path.utf8)))
        XCTAssertNil(bytes.range(of: try Data(contentsOf: URL(fileURLWithPath: f.directory.path + "/runtime-material.cbor"))))
        await channel.close()
    }
    func testOldHandshakeAndDeniedAdministratorCannotCreateMaterial() throws {
        for version in [1, 2, 3, 4] {
            let f = try fixture(), owner = try f.owner(); defer { try? owner.close() }
            let before = try XCTUnwrap(owner.runtimeProgress(callerUID: getuid()))
            var authorizations = 0
            let endpoint = AdministrativeSetupXPCEndpoint(owner: owner, verify: { getuid() }, authorize: { _ in
                authorizations += 1; throw Interrupted.injected
            }, invalidate: {})
            switch version {
            case 1: endpoint.hello { _ in }
            case 2: endpoint.enrollmentHello { _ in }
            case 3: endpoint.serviceAccountsHello { _ in }
            default: endpoint.runtimeHello { _ in }
            }
            endpoint.prepareRuntime(try before.bytes, fileCustodyAccepted: true,
                authorization: Data(repeating: 0, count: MemoryLayout<AuthorizationExternalForm>.size)) { XCTAssertNil($0) }
            XCTAssertEqual(authorizations, version == 4 ? 1 : 0)
            XCTAssertEqual(f.creations, 0); XCTAssertEqual(try f.f.sql("PRAGMA user_version"), 5)
        }
    }
    func testProgressCodecRejectsUnknownVersionsFieldsAndImpossibleCompletion() throws {
        let f = try fixture(), owner = try f.owner(); defer { try? owner.close() }
        let before = try XCTUnwrap(owner.runtimeProgress(callerUID: getuid()))
        XCTAssertEqual(try SetupRuntimeProgress.decode(before.bytes), before)
        let limits = try CBORLimits(maxBytes: 384, maxDepth: 2, maxItems: 28)
        guard case .map(let fields) = try DeterministicCBOR.decode(before.bytes, limits: limits) else { return XCTFail() }
        for (key, value): (UInt64, CBORValue) in [(0, .unsigned(2)), (9, .null), (8, .boolean(true)), (6, .bytes(Data())), (5, .unsigned(0))] {
            var changed = fields; changed[key] = value
            XCTAssertThrowsError(try SetupRuntimeProgress.decode(DeterministicCBOR.encode(.map(changed), limits: limits)))
        }
    }
    func testNativeControllerRefusesOrdinaryUsersBeforeAnyProtectedWork() throws {
        let f = try fixture()
        XCTAssertThrowsError(try RuntimePublicationController.prepare(machine: f.machine, account: f.account, expected: f.state,
            fileCustodyAccepted: true, verifyCurrent: { XCTFail("Root check must precede operations") })) {
            XCTAssertEqual($0 as? JournalLeaseError, .rootRequired)
        }
    }
}
