import CryptoKit
import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UninstallPreviewTests: XCTestCase {
    private let file = PreparationFileIdentity(device: 1, inode: 2)

    private func release() throws -> SignedReleaseEvidence {
        let components = try [
            ReleaseComponent(role: .app, identifier: "dev.sebastiano.remozio.macos", generation: 1,
                relativePath: "Contents/MacOS/Remozio", codeDirectoryHash: nil, build: "1", teamID: "ABCDEFGHIJ", formats: []),
            ReleaseComponent(role: .authority, identifier: "dev.sebastiano.remozio.macos.authority", generation: 1,
                relativePath: InstalledAuthorityCommandConfiguration.executablePath, codeDirectoryHash: Data(repeating: 3, count: 20),
                build: "1", teamID: "ABCDEFGHIJ", formats: []),
            ReleaseComponent(role: .transport, identifier: "dev.sebastiano.remozio.macos.transport", generation: 1,
                relativePath: "Contents/Library/LaunchServices/RemozioTransport", codeDirectoryHash: Data(repeating: 4, count: 20),
                build: "1", teamID: "ABCDEFGHIJ", formats: []),
            ReleaseComponent(role: .notificationGateway, identifier: "dev.sebastiano.remozio.macos.gateway", generation: 1,
                relativePath: GatewayJournalSetupServiceConfiguration.executableRelativePath, codeDirectoryHash: Data(repeating: 5, count: 20),
                build: "1", teamID: "ABCDEFGHIJ", formats: []),
            ReleaseComponent(role: .setupController, identifier: "dev.sebastiano.remozio.macos.setup-controller", generation: 1,
                relativePath: AdministrativeSetupConfiguration.executablePath, codeDirectoryHash: Data(repeating: 2, count: 20),
                build: "1", teamID: "ABCDEFGHIJ", formats: [])
        ]
        return SignedReleaseEvidence(manifest: try .init(release: "1", build: "1", components: components),
            codeDirectoryHashes: [.app: Data(repeating: 1, count: 20), .setupController: Data(repeating: 2, count: 20),
                .authority: Data(repeating: 3, count: 20), .transport: Data(repeating: 4, count: 20),
                .notificationGateway: Data(repeating: 5, count: 20)])
    }

    private func withFixture(_ body: (AccountPreparationFixture, SignedReleaseEvidence) throws -> Void) throws {
        guard getuid() != 0, geteuid() != 0 else { throw XCTSkip("Ordinary-owner fixture") }
        let release = try release()
        let fixture = try AccountPreparationFixture(releaseDigest: InstallationInventory.digest(release))
        let writer = try fixture.open(initialize: true)
        defer { try? writer.close() }
        let initial = try XCTUnwrap(writer.inventory())
        _ = try writer.writeInventory(.machineBootstrap(macID: initial.macID, installationID: initial.installationID,
            revision: initial.revision, bundlePath: MachineBootstrap.bundlePath, releaseDigest: initial.releaseDigest),
            expectedRevision: initial.revision)
        try writer.close()
        try body(fixture, release)
    }

    private func openReader(_ fixture: AccountPreparationFixture, readOnlyFiles: Bool = true,
                            readOnlySQLite: Bool = true) throws -> PreparationIntentStore {
        try PreparationIntentStore(lease: .init(anchor: fixture.root.path, relativeDirectory: "machine", owner: getuid(),
            fileAccess: readOnlyFiles ? .readOnlySnapshot : .readWrite), macID: fixture.mac, maximumRecords: 64,
            initialize: false, opening: readOnlySQLite ? .retainedPolicyVerification : .mutable)
    }

    private struct FileSnapshot: Equatable {
        let identity: UInt64
        let modifiedSeconds: Int
        let modifiedNanoseconds: Int
        let contents: Data?
    }

    private func snapshot(_ root: URL) throws -> [String: FileSnapshot] {
        let manager = FileManager.default
        let files = try manager.subpathsOfDirectory(atPath: root.path)
        return try Dictionary(uniqueKeysWithValues: ([""] + files).map { name in
            let path = name.isEmpty ? root : root.appendingPathComponent(name)
            var info = stat()
            guard lstat(path.path, &info) == 0 else { throw JournalLeaseError.system(errno) }
            let bytes = info.st_mode & S_IFMT == S_IFREG ? try Data(contentsOf: path) : nil
            return (name, FileSnapshot(identity: info.st_ino, modifiedSeconds: info.st_mtimespec.tv_sec,
                modifiedNanoseconds: info.st_mtimespec.tv_nsec, contents: bytes))
        })
    }

    func testReadOnlyPreviewLeavesFilesAndModificationTimesUnchanged() throws {
        try withFixture { fixture, release in
            let before = try snapshot(fixture.root)
            let reader = try openReader(fixture)
            let scope = try reader.uninstallPreviewScope()
            let preview = try UninstallPreview.capture(scope: scope, release: release, bundle: file, shortcut: nil,
                directoryState: { _, _ in XCTFail("No dedicated accounts"); return .absent },
                listJobs: { [] }, readPlist: { _ in XCTFail("Setup plist comes from the signed bundle"); return nil })
            XCTAssertEqual(preview.recordedJobs.map(\.label), [AdministrativeSetupConfiguration.serviceName])
            XCTAssertEqual(preview.recordedJobs.first?.plistPath, MachineBootstrap.bundlePath + "/Contents/Library/LaunchDaemons/"
                + AdministrativeSetupConfiguration.plistName)
            XCTAssertTrue(preview.accounts.isEmpty)
            XCTAssertTrue(preview.dedicatedAccounts.isEmpty)
            XCTAssertEqual(preview.receiptIdentifiers, ["dev.sebastiano.remozio.macos.pkg.application", "dev.sebastiano.remozio.macos.pkg.bootstrap"])
            XCTAssertEqual(try snapshot(fixture.root), before)
            try reader.close()
            XCTAssertEqual(try snapshot(fixture.root), before)
        }
    }

    func testScopeRequiresBothReadOnlyFileDescriptorsAndReadOnlySQLite() throws {
        try withFixture { fixture, _ in
            let writeFiles = try openReader(fixture, readOnlyFiles: false)
            XCTAssertThrowsError(try writeFiles.uninstallPreviewScope()) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
            try writeFiles.close()
            XCTAssertThrowsError(try openReader(fixture, readOnlySQLite: false)) {
                XCTAssertEqual($0 as? PreparationStoreError, .invalidConfiguration)
            }
        }
    }

    private func snapshotLease(_ fixture: AccountPreparationFixture) throws -> InstallationStorageLease {
        try .init(anchor: fixture.root.path, relativeDirectory: "machine", owner: getuid(), fileAccess: .readOnlySnapshot)
    }

    func testSnapshotDoesNotTakeTheWriterLockOrRecreateMissingFiles() throws {
        try withFixture { fixture, _ in
            let writer = try fixture.open()
            defer { try? writer.close() }
            let before = try snapshot(fixture.root)
            let snapshot = try UninstallPreview.readStableMachine(lease: snapshotLease(fixture), macID: fixture.mac) {
                $0.inventory
            }
            XCTAssertEqual(snapshot, try writer.inventory())
            try writer.close()
            XCTAssertEqual(try self.snapshot(fixture.root), before)
            try FileManager.default.removeItem(at: fixture.root.appendingPathComponent("machine/writer.lock"))
            let missing = try self.snapshot(fixture.root)
            XCTAssertThrowsError(try openReader(fixture))
            XCTAssertEqual(try self.snapshot(fixture.root), missing)
        }
    }

    func testSnapshotRejectsAWriterCommitDuringCapture() throws {
        try withFixture { fixture, _ in
            var committed = false
            XCTAssertThrowsError(try UninstallPreview.readStableMachine(lease: snapshotLease(fixture), macID: fixture.mac) { scope in
                if !committed {
                    let writer = try fixture.open()
                    defer { try? writer.close() }
                    _ = try writer.writeInventory(scope.inventory, expectedRevision: scope.inventory.revision)
                    committed = true
                }
                return scope.inventory
            }) {
                XCTAssertEqual($0 as? UninstallPreviewError, .unstable)
            }
            XCTAssertTrue(committed)
        }
    }

    func testPreviewIncludesReservedAccountAndPartialDedicatedRecords() throws {
        try withFixture { fixture, release in
            let writer = try fixture.open()
            let setup = try fixture.resume(writer, fixture.begin(writer))
            let claims = try [ServiceAccountRole.transport, .gateway].enumerated().map { index, role in
                try ServiceAccountClaim(accountID: setup.accountID, role: role, number: UInt32(450 + index),
                    userID: UUID(), groupID: UUID())
            }
            try writer.retainServiceAccountPlan(.init(account: setup, planID: Data(repeating: 7, count: 16), claims: claims))
            try writer.close()
            let before = try snapshot(fixture.root)
            let reader = try openReader(fixture)
            let preview = try UninstallPreview.capture(scope: reader.uninstallPreviewScope(), release: release,
                bundle: file, shortcut: file, directoryState: { _, kind in kind == .user ? .retained : .absent },
                listJobs: { [] }, readPlist: { _ in nil })
            XCTAssertEqual(preview.accounts.map(\.accountID), [setup.accountID])
            XCTAssertEqual(preview.accounts.map(\.enrolled), [false])
            XCTAssertEqual(preview.dedicatedAccounts.map(\.userID), claims.map(\.userID))
            XCTAssertEqual(preview.dedicatedAccounts.map(\.groupID), claims.map(\.groupID))
            XCTAssertTrue(preview.dedicatedAccounts.allSatisfy { $0.userPresent && !$0.groupPresent })
            try reader.close()
            XCTAssertEqual(try snapshot(fixture.root), before)
        }
    }

    func testPreviewRecordsOnlyBoundJobAndRejectsForeignPlist() throws {
        try withFixture { fixture, release in
            let writer = try fixture.open()
            let setup = try fixture.begin(writer)
            let previous = try XCTUnwrap(writer.inventory())
            let job = try InstalledAccountJobManifest(accountID: setup.accountID, role: .authority, executionUID: 0,
                userName: "root", bundlePath: previous.bundlePath)
            _ = try writer.writeInventory(.init(macID: previous.macID, installationID: previous.installationID,
                revision: previous.revision, bundlePath: previous.bundlePath, releaseDigest: previous.releaseDigest,
                accounts: [.init(accountID: setup.accountID, ownerUID: setup.ownerUID)],
                services: previous.services + [job.declaration], formatVersion: previous.formatVersion), expectedRevision: previous.revision)
            try writer.close()
            let reader = try openReader(fixture)
            defer { try? reader.close() }
            let scope = try reader.uninstallPreviewScope()
            func capture(_ bytes: Data) throws -> UninstallPreview {
                try UninstallPreview.capture(scope: scope, release: release, bundle: file, shortcut: nil,
                    directoryState: { _, _ in .absent }, listJobs: { [job.declaration.plistName!] }, readPlist: { path in
                        XCTAssertEqual(path, job.path)
                        return .init(bytes: bytes, identity: self.file)
                    })
            }
            let preview = try capture(job.bytes)
            XCTAssertEqual(preview.accounts.map(\.enrolled), [true])
            XCTAssertEqual(preview.recordedJobs.filter { $0.accountID != nil }.count, 1)
            let record = try XCTUnwrap(preview.recordedJobs.first { $0.label == job.declaration.label })
            XCTAssertEqual(record.plistIdentity?.inode, file.inode)
            XCTAssertNotNil(record.plistDigest)
            let foreign = String(decoding: job.bytes, as: UTF8.self)
                .replacingOccurrences(of: job.declaration.label, with: job.declaration.label + ".foreign")
            XCTAssertThrowsError(try capture(Data(foreign.utf8))) {
                XCTAssertEqual($0 as? UninstallPreviewError, .unrecognizedJob)
            }
        }
    }

    func testSnapshotReadsRecordedJournalIntent() throws {
        let f = try RuntimeActivationFixture()
        try f.machine.retainRuntimeActivation(f.plan)
        _ = try f.machine.enrollRuntimeActivation(f.plan)
        try f.machine.markRuntimeJobsRegistered(f.plan)
        let material = try GatewayMaterialReference(materialID: AccountPreparationIntent.randomID(), runtime: f.material.reference,
            phonePush: .init(projectID: "synthetic-project", senderID: "123", packageName: "dev.sebastiano.remozio.android",
                gatewayReceiptPublicKey: P256.Signing.PrivateKey().publicKey.x963Representation),
            materialDigest: Data(repeating: 3, count: 32), wakeCredentialID: AccountPreparationIntent.randomID(),
            wakePublicKey: P256.Signing.PrivateKey().publicKey.x963Representation)
        try f.machine.retainGatewayMaterial(material)
        let bundle = try GatewayConfigurationBundle(foreground: f.plan, material: material,
            inventory: XCTUnwrap(f.machine.inventory()), settings: GatewaySetupForm().settingsSelection().service)
        let intent = try GatewayJournalSetupIntent(id: AccountPreparationIntent.randomID(), material: material,
            configuration: bundle.gateway, files: .init(directory: .init(device: 1, inode: 1),
                writer: .init(device: 1, inode: 2), database: .init(device: 1, inode: 3)))
        try f.machine.retainGatewayJournalIntent(intent)
        try f.machine.close()
        let reader = try openReader(f.f)
        defer { try? reader.close() }
        XCTAssertEqual(try reader.uninstallPreviewScope().journalIntentIDs, [intent.accountID: intent.id])
    }

    func testPreparedJobsAreSealedInStableRemovalOrder() throws {
        try withFixture { fixture, release in
            let writer = try fixture.open()
            let account = try fixture.resume(writer, fixture.begin(writer))
            let id = account.accountID
            let claims = try ServiceAccountPlan.roles.enumerated().map { index, role in
                try ServiceAccountClaim(accountID: id, role: role, number: UInt32(450 + index), userID: UUID(), groupID: UUID())
            }
            try writer.retainServiceAccountPlan(.init(account: account, planID: AccountPreparationIntent.randomID(), claims: claims))
            try writer.close()
            let reader = try openReader(fixture)
            defer { try? reader.close() }
            let scope = try reader.uninstallPreviewScope()
            let bundle = scope.inventory.bundlePath
            let authority = try InstalledAccountJobManifest(accountID: id, role: .authority, executionUID: 0, userName: "root", bundlePath: bundle)
            let transport = try InstalledAccountJobManifest(accountID: id, role: .transport, executionUID: claims[0].number,
                userName: claims[0].name, bundlePath: bundle, settingsConsumerHostEnabled: true)
            let journal = try GatewayJournalSetupJobManifest(accountID: id, intentID: AccountPreparationIntent.randomID(), bundlePath: bundle)
            let recorded = UninstallPreview.MachineScope(inventory: scope.inventory, preparations: scope.preparations,
                servicePlans: scope.servicePlans, journalIntentIDs: [id: journal.intentID])
            let files = [authority.path: authority.bytes, transport.path: transport.bytes, journal.path: journal.bytes]
            let names = files.keys.map { URL(fileURLWithPath: $0).lastPathComponent } + ["other.plist"]
            func capture(_ scope: UninstallPreview.MachineScope, _ names: [String], _ files: [String: Data]) throws -> UninstallPreview {
                try UninstallPreview.capture(scope: scope, release: release, bundle: file, shortcut: nil,
                    directoryState: { _, _ in .absent }, listJobs: { names },
                    readPlist: { path in files[path].map { .init(bytes: $0, identity: self.file) } })
            }
            let preview = try capture(recorded, names, files)
            XCTAssertEqual(preview, try capture(recorded, names.reversed(), files))
            XCTAssertEqual(preview.accounts.map(\.enrolled), [false])
            let jobs = preview.recordedJobs.filter { $0.accountID == id }
            XCTAssertEqual(jobs.map(\.label), [authority.declaration.label, journal.label, transport.declaration.label])
            XCTAssertEqual(jobs.map(\.executionUID), [0, claims[1].number, claims[0].number])
            XCTAssertTrue(jobs.allSatisfy { $0.plistIdentity == .init(file) && $0.plistDigest?.count == 32 })
            let drain = try UninstallDrainRecord(phase: .activityQuiesced, preview: preview, admission: .init(testVolume: 1, fileID: 2),
                initiatingOwner: .init(uid: account.ownerUID, directoryID: account.directoryID))
            let plan = try UninstallRemovalPlan(drain: drain, preview: preview)
            let accounts = preview.dedicatedAccounts
            var expected = jobs.map(UninstallRemovalPlan.Effect.stopJob)
            expected += accounts.map { .retireDomain($0) }
            expected += [.verifyServiceProcesses]
            expected += accounts.map { .deleteUser($0) }
            expected += accounts.map { .deleteGroup($0) }
            expected += jobs.map { .removePlist($0) }
            expected += preview.receiptIdentifiers.map { .forgetReceipt($0) }
            expected += [.unregisterSetup, .removeProtectedFiles]
            XCTAssertEqual(plan.effects, expected)
            XCTAssertEqual(UninstallRemovalPlan.effectsVersion, 2)
            XCTAssertEqual(try UninstallRemovalPlan.decode(plan.bytes), plan)

            func reject(_ action: @autoclosure () throws -> UninstallPreview, line: UInt = #line) {
                XCTAssertThrowsError(try action(), line: line) { XCTAssertEqual($0 as? UninstallPreviewError, .unrecognizedJob, line: line) }
            }
            reject(try capture(scope, names, files)) // Same plist, no recorded intent.
            reject(try capture(recorded, names + [authority.declaration.label + ".unknown"], files))
            var changed = files
            changed[journal.path] = transport.bytes
            reject(try capture(recorded, names, changed))
            changed = files
            changed[transport.path] = nil
            reject(try capture(recorded, names, changed))
        }
    }

    func testPreviewRejectsOrdinaryUserBeforeInspectingProtectedPaths() throws {
        guard getuid() != 0, geteuid() != 0 else { throw XCTSkip("Ordinary-user refusal") }
        let profile = try PackageBootstrapProfile(teamID: "ABCDEFGHIJ", setupHash: Data(repeating: 2, count: 20),
            releaseDigest: Data(repeating: 3, count: 32))
        var stages: [PackageBootstrap.FailureStage] = []
        XCTAssertThrowsError(try PackageBootstrap.previewUninstall(profile, onFailure: { stages.append($0) })) {
            XCTAssertEqual($0 as? JournalLeaseError, .rootRequired)
        }
        XCTAssertEqual(stages, [.callerIdentity])
    }
}
