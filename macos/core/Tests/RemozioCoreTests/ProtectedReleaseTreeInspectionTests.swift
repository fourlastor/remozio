import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class ProtectedReleaseTreeInspectionTests: XCTestCase {
    private func fixture(_ body: (URL, ReleaseDestinationLease) throws -> Void) throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("remozio-placement-unit-" + UUID().uuidString)
        let parent = root.appendingPathComponent("Target"), source = root.appendingPathComponent("Source")
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: source, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        XCTAssertEqual(chmod(root.path, 0o700), 0)
        try Data("data".utf8).write(to: source.appendingPathComponent("file"))
        try FileManager.default.createDirectory(at: source.appendingPathComponent("nested"), withIntermediateDirectories: false)
        try Data("abc".utf8).write(to: source.appendingPathComponent("nested/file"))
        try FileManager.default.createSymbolicLink(atPath: source.appendingPathComponent("alias").path, withDestinationPath: "nested/file")
        let lease = try ReleaseDestinationLease(anchor: root.path, relativeDirectory: "Target", owner: geteuid())
        defer { lease.close() }
        _ = try DescriptorTreeCopy.copy(source: source, destination: lease)
        try body(parent.appendingPathComponent("Fixture.app"), lease)
    }

    func testWholeTreeCountsEachNodeAndDoesNotFollowTheAlias() throws {
        try fixture { _, lease in
            let value = try lease.inspectCopiedTree(name: "Fixture.app")
            XCTAssertEqual(value.entries, 4); XCTAssertEqual(value.files, 2)
            XCTAssertEqual(value.links, 1); XCTAssertEqual(value.bytes, 7)
        }
    }

    private func signedReleaseEvidence() throws -> SignedReleaseEvidence {
        let app = try ReleaseComponent(role: .app, identifier: "dev.remozio.app", generation: 1,
            relativePath: "Contents/MacOS/App", codeDirectoryHash: nil, build: "1", teamID: "ABCDEFGHIJ", formats: [])
        return try SignedReleaseEvidence(manifest: .init(release: "0.1.0", build: "1", components: [app], dependencies: []),
            codeDirectoryHashes: [.app: Data(repeating: 7, count: 20)])
    }

    func testRemovalCommitReuseRequiresAnUnchangedSnapshot() throws {
        let release = try signedReleaseEvidence()
        try fixture { copy, lease in
            let name = copy.lastPathComponent
            let bundle = try lease.preparationCopyIdentity(name: name)
            let originalCounts = try lease.inspectInstalledApplication(name: name)
            let original = try lease.snapshotInstalledApplication(name: name)
            let reuse = PackageBootstrap.SignedReleaseReuse(requiresSnapshot: true)
            try reuse.scoped(fresh: true, caller: .commitRemoval) {
                reuse.store(release, bundle: bundle, tree: .counts(originalCounts))
                XCTAssertNil(reuse.evidence(bundle: bundle, tree: .counts(originalCounts)))
                reuse.store(release, bundle: bundle, tree: .snapshot(original))
                XCTAssertNotNil(reuse.evidence(bundle: bundle, tree: .snapshot(original)))

                let handle = try FileHandle(forWritingTo: copy.appendingPathComponent("nested/file"))
                defer { try? handle.close() }
                try handle.write(contentsOf: Data("def".utf8))
                XCTAssertEqual(try lease.inspectInstalledApplication(name: name), originalCounts)
                let changed = try lease.snapshotInstalledApplication(name: name)
                XCTAssertNil(reuse.evidence(bundle: bundle, tree: .snapshot(changed)))
                XCTAssertNil(reuse.evidence(bundle: bundle, tree: .snapshot(original)))
            }
        }
    }

    func testOneSignatureCheckCoversAPreviewOnlyWithEqualSnapshots() throws {
        try fixture { copy, lease in
            let name = copy.lastPathComponent
            func current() throws -> PackageBootstrap.InstalledCopy {
                (try lease.preparationCopyIdentity(name: name), .snapshot(try lease.snapshotInstalledApplication(name: name)))
            }
            let original = try current()
            XCTAssertTrue(PackageBootstrap.signatureCheckCovers(original: original, current: try current()))
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: nil, current: original))
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: original, current: nil))
            let replaced = PreparationFileIdentity(device: original.bundle.device, inode: original.bundle.inode + 1)
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: original, current: (replaced, original.tree)))

            let counts: PackageBootstrap.InstalledCopy = (original.bundle, .counts(try lease.inspectInstalledApplication(name: name)))
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: counts, current: counts), "file counts are not enough")
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: original, current: counts))

            let handle = try FileHandle(forWritingTo: copy.appendingPathComponent("nested/file"))
            defer { try? handle.close() }
            try handle.write(contentsOf: Data("def".utf8))
            let changed = try current()
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: original, current: changed), "same size, new content")

            try descriptor(copy) { fd in try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
            XCTAssertFalse(PackageBootstrap.signatureCheckCovers(original: changed, current: try current()), "root attribute")
        }
    }

    func testRemovalCommitRechecksSignatureAfterRootAttributeChange() throws {
        let release = try signedReleaseEvidence()
        try fixture { copy, lease in
            let name = copy.lastPathComponent
            let bundle = try lease.preparationCopyIdentity(name: name)
            let original = try lease.snapshotInstalledApplication(name: name)
            let reuse = PackageBootstrap.SignedReleaseReuse(requiresSnapshot: true)
            try reuse.scoped(fresh: true, caller: .commitRemoval) {
                reuse.store(release, bundle: bundle, tree: .snapshot(original))
                let reused = try XCTUnwrap(reuse.evidence(bundle: bundle, tree: .snapshot(original)))
                try descriptor(copy) { fd in try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
                let after = try lease.snapshotInstalledApplication(name: name)
                XCTAssertNotEqual(original, after)
                XCTAssertTrue(original.matchesExceptForRootAttributes(after))

                var inspected = 0
                let checked = reuse.recheck(reused, original: (bundle, .snapshot(original)),
                    current: (bundle, .snapshot(after))) {
                    inspected += 1
                    return release
                }
                XCTAssertEqual(inspected, 1)
                XCTAssertTrue(checked.fresh)
                XCTAssertEqual(checked.release.manifest, release.manifest)
            }
        }
    }

    private func uninstallScope(session: UUID = UUID(), incarnation: UUID = UUID(), auditSession: au_asid_t = 9,
                                revision: UInt8 = 3) throws -> SetupUninstallHostProof.Scope {
        let caller = UninstallDrainCoordinator.Caller(peer: .init(processID: 456, userID: 501, auditSessionID: auditSession),
            incarnation: incarnation, consoleUID: 501, directoryID: UUID(uuid: (1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1)))
        let preview = UninstallPreview(macID: Data(repeating: 1, count: 16),
            installationID: Data(repeating: 2, count: 16), inventoryRevision: Data(repeating: revision, count: 16),
            releaseDigest: Data(repeating: 4, count: 32), bundlePath: MachineBootstrap.bundlePath,
            bundleIdentity: .init(.init(device: 1, inode: 20)), protectedRootPath: "/synthetic/remozio",
            applicationEntryIdentity: nil, accounts: [], dedicatedAccounts: [], recordedJobs: [])
        let drain = try UninstallDrainRecord(phase: .activityQuiesced, preview: preview,
            boundary: .legacyActivity(.init(device: 1, inode: 2)), initiatingOwner: caller.owner)
        return .init(session: session, caller: caller, plan: try UninstallRemovalPlan(drain: drain, preview: preview))
    }

    func testUninstallProofRejectsAChangedFileOnTheSameConnection() throws {
        let scope = try uninstallScope()
        try fixture { copy, lease in
            let proof = SetupUninstallHostProof()
            func snapshot() throws -> SetupUninstallHostProof.Snapshot {
                try lease.snapshotInstalledApplication(name: "Fixture.app")
            }
            proof.retain(try snapshot(), scope: scope)
            var liveChecks = 0
            func verify() throws {
                try proof.revalidate(scope: scope, snapshot: snapshot, verifyExecutable: { liveChecks += 1 })
            }
            try verify()
            let handle = try FileHandle(forWritingTo: copy.appendingPathComponent("nested/file"))
            defer { try? handle.close() }
            try handle.write(contentsOf: Data("def".utf8))
            XCTAssertThrowsError(try verify()) {
                XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
            }
            XCTAssertFalse(proof.hasEvidence)
            XCTAssertEqual(liveChecks, 1)
            XCTAssertThrowsError(try verify())
        }
    }

    func testUninstallProofRequiresTheSameConnectionAuditSessionAndPlan() throws {
        let scope = try uninstallScope()
        let changedScopes = try [
            uninstallScope(incarnation: scope.caller.incarnation),
            uninstallScope(session: scope.session),
            uninstallScope(session: scope.session, incarnation: scope.caller.incarnation, auditSession: 10),
            uninstallScope(session: scope.session, incarnation: scope.caller.incarnation, revision: 6),
        ]
        try fixture { _, lease in
            let proof = SetupUninstallHostProof()
            let snapshot = try lease.snapshotInstalledApplication(name: "Fixture.app")
            for changed in changedScopes {
                proof.retain(snapshot, scope: scope)
                XCTAssertThrowsError(try proof.revalidate(scope: changed, snapshot: {
                    XCTFail("Read the tree for a different scope")
                    return snapshot
                }, verifyExecutable: {}))
                XCTAssertFalse(proof.hasEvidence)
            }
        }
    }

    func testUninstallProofClearsOnAConfigurationChangeOrFailedEffect() throws {
        let scope = try uninstallScope()
        try fixture { _, lease in
            let proof = SetupUninstallHostProof()
            let snapshot = try lease.snapshotInstalledApplication(name: "Fixture.app")
            proof.retain(snapshot, scope: scope)
            XCTAssertThrowsError(try proof.clearingOnFailure { throw AdministrativeSetupServiceError.changedConfiguration })
            XCTAssertFalse(proof.hasEvidence)
            proof.retain(snapshot, scope: scope)
            try proof.revalidate(scope: scope, snapshot: { snapshot }, verifyExecutable: {})
            XCTAssertThrowsError(try proof.clearingOnFailure { throw UninstallRemovalExecution.Failure.effectNotVerified })
            XCTAssertFalse(proof.hasEvidence)
        }
    }

    func testUninstallProofFallsBackWhenScopeIsUnavailableOrItsReadIsInterrupted() throws {
        let scope = try uninstallScope()
        try fixture { _, lease in
            let proof = SetupUninstallHostProof()
            let snapshot = try lease.snapshotInstalledApplication(name: "Fixture.app")
            let scopeReads: [() throws -> SetupUninstallHostProof.Scope?] = [
                { nil }, { throw JournalLeaseError.busy }, { throw JournalLeaseError.system(EINTR) },
            ]
            for read in scopeReads {
                proof.retain(snapshot, scope: scope)
                XCTAssertFalse(try proof.tryReuse(scope: read, verify: { _ in XCTFail("Reused an unavailable scope") }))
                XCTAssertFalse(proof.hasEvidence)
            }
            proof.retain(snapshot, scope: scope)
            XCTAssertFalse(try proof.tryReuse(scope: { scope }, verify: { _ in throw JournalLeaseError.system(EINTR) }))
            XCTAssertFalse(proof.hasEvidence)
        }
    }
    func testRuntimeHostCheckRejectsInPlaceChangeToNestedFile() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary-owner setup fixture") }
        let account = try AccountPreparationFixture()
        let machine = try account.open(initialize: true)
        defer { try? machine.close() }
        let inventory = try XCTUnwrap(machine.inventory())
        try fixture { copy, lease in
            let file = copy.appendingPathComponent("nested/file")
            XCTAssertEqual(chmod(file.path, 0o644), 0)
            let check = RuntimePublicationController.HostCheck()
            var signedInspections = 0
            func verify(_ kind: RuntimePublicationController.HostCheck.Kind) throws {
                try check.verify(inventory: inventory, kind: kind, snapshot: {
                    try lease.snapshotInstalledApplication(name: "Fixture.app")
                }, verifySigned: { signedInspections += 1 }, verifyExecutable: {})
            }
            try verify(.boundary)
            try verify(.current)
            let handle = try FileHandle(forWritingTo: file)
            defer { try? handle.close() }
            var before = stat(), after = stat()
            XCTAssertEqual(fstat(handle.fileDescriptor, &before), 0)
            try handle.write(contentsOf: Data("def".utf8))
            XCTAssertEqual(fstat(handle.fileDescriptor, &after), 0)
            XCTAssertEqual(before.st_dev, after.st_dev)
            XCTAssertEqual(before.st_ino, after.st_ino)
            XCTAssertEqual(before.st_size, after.st_size)
            XCTAssertThrowsError(try verify(.current)) {
                XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
            }
            XCTAssertEqual(signedInspections, 1)
        }
    }

    func testRuntimeHostCheckRepinsAllowedRootAttributeBeforeRejectingChildChange() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary-owner setup fixture") }
        let account = try AccountPreparationFixture()
        let machine = try account.open(initialize: true)
        defer { try? machine.close() }
        let inventory = try XCTUnwrap(machine.inventory())
        try fixture { copy, lease in
            let child = copy.appendingPathComponent("nested/file")
            XCTAssertEqual(chmod(child.path, 0o644), 0)
            let check = RuntimePublicationController.HostCheck()
            let timings = SetupRunTimings(span: .phase(.prepareRuntimeFiles))
            var signatures = 0, walks = 0
            func verify(_ kind: RuntimePublicationController.HostCheck.Kind) throws {
                try SetupRunTimings.$current.withValue(timings) {
                    try check.verify(inventory: inventory, kind: kind, snapshot: {
                        walks += 1
                        return try lease.snapshotInstalledApplication(name: "Fixture.app")
                    }, verifySigned: { signatures += 1 }, verifyExecutable: {})
                }
            }
            try verify(.boundary)
            let signed = try lease.snapshotInstalledApplication(name: "Fixture.app")
            try descriptor(copy) { fd in try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
            XCTAssertNotEqual(try lease.snapshotInstalledApplication(name: "Fixture.app"), signed)
            try verify(.current)
            XCTAssertEqual(signatures, 2)
            XCTAssertEqual(walks, 4)
            try verify(.current)
            XCTAssertEqual(signatures, 2)
            XCTAssertEqual(walks, 5)
            let handle = try FileHandle(forWritingTo: child)
            defer { try? handle.close() }
            try handle.write(contentsOf: Data("def".utf8))
            XCTAssertThrowsError(try verify(.current)) {
                XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
            }
            XCTAssertEqual(signatures, 2)
            XCTAssertEqual(walks, 6)
            let sample = try XCTUnwrap(timings.samples().first)
            XCTAssertEqual(sample.count(.fullHost), 2)
            XCTAssertEqual(sample.count(.lightHost), 1)
        }
    }

    func testFailedRuntimeHostCheckRequiresFreshSignatureAndKeepsInventoryPinned() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary-owner setup fixture") }
        let account = try AccountPreparationFixture()
        let other = try AccountPreparationFixture(releaseDigest: Data(repeating: 9, count: 32))
        let machine = try account.open(initialize: true), otherMachine = try other.open(initialize: true)
        defer { try? machine.close(); try? otherMachine.close() }
        let inventory = try XCTUnwrap(machine.inventory())
        let otherInventory = try XCTUnwrap(otherMachine.inventory())
        XCTAssertNotEqual(inventory, otherInventory)

        try fixture { _, lease in
            let check = RuntimePublicationController.HostCheck()
            var failSignature = false
            var signatures = 0
            func verify(_ kind: RuntimePublicationController.HostCheck.Kind, inventory selected: InstallationInventory) throws {
                try check.verify(inventory: selected, kind: kind, snapshot: {
                    try lease.snapshotInstalledApplication(name: "Fixture.app")
                }, verifySigned: {
                    signatures += 1
                    if failSignature { throw PackageBootstrapError.wrongRelease }
                }, verifyExecutable: {})
            }
            try verify(.boundary, inventory: inventory)
            failSignature = true
            XCTAssertThrowsError(try verify(.boundary, inventory: inventory)) {
                XCTAssertEqual($0 as? PackageBootstrapError, .wrongRelease)
            }
            failSignature = false
            XCTAssertThrowsError(try verify(.current, inventory: inventory)) {
                XCTAssertEqual($0 as? AdministrativeSetupServiceError, .wrongRelease)
            }
            XCTAssertThrowsError(try verify(.boundary, inventory: otherInventory)) {
                XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
            }
            XCTAssertEqual(signatures, 2)
            try verify(.boundary, inventory: inventory)
            try verify(.current, inventory: inventory)
            XCTAssertEqual(signatures, 3)
        }
    }

    func testWritableCopiedFileIsRejected() throws {
        try fixture { copy, lease in
            XCTAssertEqual(chmod(copy.appendingPathComponent("file").path, 0o666), 0)
            XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
        }
    }
    func testMutationACLOnCopiedFileIsRejected() throws {
        try fixture { copy, lease in
            let process = Process(); process.executableURL = URL(fileURLWithPath: "/bin/chmod")
            process.arguments = ["+a", "everyone allow write,writeattr,writeextattr", copy.appendingPathComponent("file").path]
            try process.run(); process.waitUntilExit(); XCTAssertEqual(process.terminationStatus, 0)
            XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
        }
    }
    func testHardlinkAddedAfterCopyIsRejected() throws {
        try fixture { copy, lease in
            XCTAssertEqual(link(copy.appendingPathComponent("file").path, copy.appendingPathComponent("hardlink").path), 0)
            XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
        }
    }
    func testInspectionHasAggregateBounds() throws {
        try fixture { _, lease in
            for limits in [try ReleaseCopyLimits(entries: 1), try ReleaseCopyLimits(depth: 0), try ReleaseCopyLimits(bytes: 1)] {
                XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app", limits: limits)) {
                    XCTAssertEqual($0 as? ReleaseCopyError, .limit)
                }
            }
            XCTAssertThrowsError(try lease.inspectCopiedTree(name: "../Fixture.app")) {
                XCTAssertEqual($0 as? ReleaseCopyError, .invalidInput)
            }
        }
    }
    func testClosedLeaseCannotInspectACopy() throws {
        try fixture { _, lease in
            lease.close()
            XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .invalidated)
            }
        }
    }
    func testPublicPreparationRefusesOrdinaryIdentityBeforePolicyOrSourceAccess() throws {
        struct UnexpectedRead: Error {}
        try fixture { _, lease in
            var read = false
            XCTAssertThrowsError(try ProtectedReleasePreparation.prepare(source: URL(fileURLWithPath: "/missing"),
                destination: lease, bundleName: "Other.app", readPolicy: { read = true; throw UnexpectedRead() })) {
                    XCTAssertEqual($0 as? JournalLeaseError, .rootRequired)
                }
            XCTAssertFalse(read)
        }
    }

    private func descriptor(_ path: URL, _ body: (Int32) throws -> Void) throws {
        var info = stat()
        guard lstat(path.path, &info) == 0 else { throw JournalLeaseError.system(errno) }
        let flags = O_RDONLY | O_CLOEXEC | (info.st_mode & S_IFMT == S_IFLNK ? O_SYMLINK : O_NOFOLLOW | O_NONBLOCK)
        let fd = open(path.path, flags)
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        defer { close(fd) }
        try body(fd)
    }
    private func attribute(_ fd: Int32, _ name: String, _ value: Data) throws {
        guard value.withUnsafeBytes({ fsetxattr(fd, name, $0.baseAddress, $0.count, 0, 0) }) == 0 else {
            throw JournalLeaseError.system(errno)
        }
    }
    private func rejectsMetadata(_ lease: ReleaseDestinationLease) {
        XCTAssertThrowsError(try lease.inspectCopiedTree(name: "Fixture.app")) {
            XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
        }
    }
    func testUnexpectedAttributeOnCopiedFileIsRejected() throws {
        try fixture { copy, lease in
            try descriptor(copy.appendingPathComponent("file")) { fd in
                try attribute(fd, "dev.remozio.fixture", Data([1]))
                rejectsMetadata(lease)
            }
        }
    }
    func testUnexpectedAttributeOnCopiedDirectoryIsRejected() throws {
        try fixture { copy, lease in
            try descriptor(copy.appendingPathComponent("nested")) { fd in
                try attribute(fd, "dev.remozio.fixture", Data([1]))
                rejectsMetadata(lease)
            }
        }
    }
    func testUnexpectedAttributeOnCopiedLinkIsRejected() throws {
        try fixture { copy, lease in
            try descriptor(copy.appendingPathComponent("alias")) { fd in
                try attribute(fd, "dev.remozio.fixture", Data([1]))
                rejectsMetadata(lease)
            }
        }
    }
    func testCopiedResourceFinderAndQuarantineAttributesAreRejected() throws {
        try fixture { copy, lease in
            try descriptor(copy.appendingPathComponent("file")) { fd in
                let attributes = [("com.apple.ResourceFork", Data([1])),
                    ("com.apple.FinderInfo", Data([1]) + Data(repeating: 0, count: 31)),
                    ("com.apple.quarantine", Data("0081;00000000;RemozioFixture;".utf8))]
                for (name, value) in attributes {
                    try attribute(fd, name, value)
                    defer { XCTAssertEqual(fremovexattr(fd, name, 0), 0) }
                    rejectsMetadata(lease)
                }
            }
        }
    }
    func testCopiedFileAndDirectoryFlagsAreRejected() throws {
        try fixture { copy, lease in
            for name in ["file", "nested"] {
                try descriptor(copy.appendingPathComponent(name)) { fd in
                    XCTAssertEqual(fchflags(fd, UInt32(UF_NODUMP)), 0)
                    defer { XCTAssertEqual(fchflags(fd, 0), 0) }
                    rejectsMetadata(lease)
                }
                XCTAssertNoThrow(try lease.inspectCopiedTree(name: "Fixture.app"))
            }
        }
    }
    func testInstalledTreeReportsAFileFlagRefusalAndKeepsCleanWalksSilent() throws {
        try fixture { copy, lease in
            var failures: [InstalledTreeFailure] = []
            _ = try lease.inspectInstalledApplication(name: "Fixture.app", onFailure: { failures.append($0) })
            XCTAssertTrue(failures.isEmpty)

            try descriptor(copy.appendingPathComponent("file")) { fd in
                guard fchflags(fd, UInt32(UF_NODUMP)) == 0 else { throw JournalLeaseError.system(errno) }
                defer { XCTAssertEqual(fchflags(fd, 0), 0) }
                XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app", onFailure: { failures.append($0) })) {
                    XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
                }
            }

            XCTAssertEqual(failures.count, 1)
            let failure = try XCTUnwrap(failures.first)
            XCTAssertEqual(failure.point, .descriptorOpen)
            XCTAssertEqual(failure.field, .flags)
            XCTAssertEqual(failure.object, .file)
        }
    }

    private func inspectPackage(_ lease: ReleaseDestinationLease, onFailure: (InstalledTreeFailure) -> Void,
        onRetry: (InstalledTreeFailure, Int) -> Void,
        visit: @escaping (Int32, InstalledTreeFailure.Object) throws -> Void) throws -> ReleaseCopyCounts {
        guard getuid() != 0 else { throw XCTSkip("Owned tree mutation requires an ordinary user") }
        return try lease.inspectInstalledApplicationWithRootCTimeRetry(name: "Fixture.app",
            onFailure: onFailure, onRetry: onRetry, visitOwnedObject: visit)
    }

    func testInstalledApplicationInspectionReplaysAfterOnlyRootCTimeChanges() throws {
        try fixture { _, lease in
            let before = try lease.snapshotInstalledApplication(name: "Fixture.app")
            var roots = 0
            var attempts: [Int] = []
            let counts = try inspectPackage(lease, onFailure: { _ in XCTFail("Unexpected terminal refusal") },
                onRetry: { failure, attempt in
                    XCTAssertEqual(failure.point, .descent)
                    XCTAssertEqual(failure.field, .ctime)
                    XCTAssertEqual(failure.object, .root)
                    attempts.append(attempt)
                }, visit: { fd, object in
                    guard object == .root else { return }
                    roots += 1
                    guard roots == 1 else { return }
                    var original = stat()
                    guard fstat(fd, &original) == 0 else { throw JournalLeaseError.system(errno) }
                    let mode = original.st_mode & 0o777
                    guard fchmod(fd, mode ^ mode_t(S_IXOTH)) == 0, fchmod(fd, mode) == 0 else {
                        throw JournalLeaseError.system(errno)
                    }
                })
            let after = try lease.snapshotInstalledApplication(name: "Fixture.app")
            XCTAssertNotEqual(before, after)
            XCTAssertTrue(before.matchesExceptForRootAttributes(after))
            XCTAssertEqual(roots, 2)
            XCTAssertEqual(attempts, [1])
            XCTAssertEqual(counts.entries, 4)
        }
    }

    func testPackageInspectionFullyReplaysAfterAllowedRootAttributeChanges() throws {
        try fixture { _, lease in
            var roots = 0, files = 0
            var retries: [String] = []
            let counts = try inspectPackage(lease, onFailure: { _ in XCTFail("Unexpected terminal refusal") },
                onRetry: { failure, attempt in
                    retries.append(PackageBootstrap.installedTreeRetryMessage(stage: .installedTree, failure: failure, attempt: attempt))
                }, visit: { fd, object in
                    if object == .file { files += 1 }
                    if object == .root {
                        roots += 1
                        if roots == 1 { try self.attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
                    }
                })
            XCTAssertEqual(roots, 2)
            XCTAssertEqual(files, 4)
            XCTAssertEqual(counts.entries, 4)
            XCTAssertEqual(retries, ["package_inspect_retry stage=installed_tree reason=descent.ctime object=root attempt=1"])
        }
    }

    func testPackageInspectionDoesNotReplayAChildCTimeChange() throws {
        try fixture { _, lease in
            var detail: InstalledTreeFailure?
            var attempts = 0
            XCTAssertThrowsError(try inspectPackage(lease, onFailure: { detail = $0 },
                onRetry: { _, _ in attempts += 1 }, visit: { fd, object in
                    guard object == .file else { return }
                    var status = stat()
                    guard fstat(fd, &status) == 0, fchmod(fd, 0o600) == 0,
                          fchmod(fd, status.st_mode & 0o777) == 0 else { throw JournalLeaseError.system(errno) }
                })) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
            XCTAssertEqual(detail?.point, .descent)
            XCTAssertEqual(detail?.field, .ctime)
            XCTAssertEqual(detail?.object, .file)
            XCTAssertEqual(attempts, 0)
        }
    }

    func testPackageInspectionDoesNotReplayARootModeChange() throws {
        try fixture { _, lease in
            var detail: InstalledTreeFailure?
            var attempts = 0
            XCTAssertThrowsError(try inspectPackage(lease, onFailure: { detail = $0 },
                onRetry: { _, _ in attempts += 1 }, visit: { fd, object in
                    guard object == .root else { return }
                    guard fchmod(fd, 0o700) == 0 else { throw JournalLeaseError.system(errno) }
                })) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
            XCTAssertEqual(detail?.point, .descent)
            XCTAssertEqual(detail?.field, .mode)
            XCTAssertEqual(detail?.object, .root)
            XCTAssertEqual(attempts, 0)
        }
    }

    func testPackageInspectionStopsAfterTwoRootCTimeReplays() throws {
        try fixture { _, lease in
            var roots: UInt8 = 0
            var retries: [Int] = []
            var detail: InstalledTreeFailure?
            XCTAssertThrowsError(try inspectPackage(lease, onFailure: { detail = $0 },
                onRetry: { _, attempt in retries.append(attempt) }, visit: { fd, object in
                    guard object == .root else { return }
                    roots += 1
                    try self.attribute(fd, "com.apple.macl", Data(repeating: roots, count: 72))
                })) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
            XCTAssertEqual(roots, 3)
            XCTAssertEqual(retries, [1, 2])
            XCTAssertEqual(detail?.point, .descent)
            XCTAssertEqual(detail?.field, .ctime)
            XCTAssertEqual(detail?.object, .root)
        }
    }

    func testPackageInspectionRejectsAReplacementRootBeforeReplaying() throws {
        try fixture { copy, lease in
            var roots = 0
            var retries: [Int] = []
            var detail: InstalledTreeFailure?
            XCTAssertThrowsError(try inspectPackage(lease, onFailure: { detail = $0 },
                onRetry: { _, attempt in
                    retries.append(attempt)
                    do {
                        try FileManager.default.moveItem(at: copy,
                            to: copy.deletingLastPathComponent().appendingPathComponent("Previous.app"))
                        try FileManager.default.createDirectory(at: copy, withIntermediateDirectories: false)
                    } catch { XCTFail("Could not replace the fixture root: \(error)") }
                }, visit: { fd, object in
                    guard object == .root else { return }
                    roots += 1
                    try self.attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72))
                })) { XCTAssertEqual($0 as? JournalLeaseError, .identityChanged) }
            XCTAssertEqual(roots, 1)
            XCTAssertEqual(retries, [1])
            XCTAssertEqual(detail?.point, .descriptorOpen)
            XCTAssertEqual(detail?.field, .deviceInode)
            XCTAssertEqual(detail?.object, .root)
        }
    }

    func testInvalidMetadataDescriptorCannotBecomeAnEmptyInventory() {
        XCTAssertThrowsError(try CopiedReleaseMetadata.validate(-1, stat())) {
            XCTAssertEqual($0 as? JournalLeaseError, .system(EBADF))
        }
    }
    func testInstalledApplicationRootAcceptsMACLWithoutChangingCopiedObjectPolicy() throws {
        try fixture { copy, lease in
            try descriptor(copy) { fd in try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
            let value = try lease.inspectInstalledApplication(name: "Fixture.app")
            XCTAssertEqual(value.entries, 4); XCTAssertEqual(value.files, 2); XCTAssertEqual(value.links, 1)
            rejectsMetadata(lease)
        }
    }
    func testInstalledApplicationDoesNotAcceptMACLOnChildrenOrAliases() throws {
        for name in ["file", "nested", "alias"] {
            try fixture { copy, lease in
                try descriptor(copy.appendingPathComponent(name)) { fd in
                    try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72))
                }
                XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app")) {
                    XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
                }
            }
        }
    }
    func testInstalledApplicationMACLDoesNotAdmitOtherRootAttributes() throws {
        for name in ["dev.remozio.fixture", "com.apple.quarantine", "com.apple.FinderInfo"] {
            try fixture { copy, lease in
                try descriptor(copy) { fd in
                    try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72))
                    let value = name == "com.apple.FinderInfo" ? Data([1]) + Data(repeating: 0, count: 31) : Data([1])
                    try attribute(fd, name, value)
                }
                XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app")) {
                    XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
                }
            }
        }
    }
    func testInstalledApplicationMACLDoesNotAdmitWritableChildren() throws {
        try fixture { copy, lease in
            try descriptor(copy) { fd in try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72)) }
            XCTAssertEqual(chmod(copy.appendingPathComponent("file").path, 0o666), 0)
            XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
        }
    }
    func testInstalledApplicationMACLDoesNotAdmitFlagsOrMutationACLs() throws {
        try fixture { copy, lease in
            try descriptor(copy) { fd in
                try attribute(fd, "com.apple.macl", Data(repeating: 0, count: 72))
                XCTAssertEqual(fchflags(fd, UInt32(UF_NODUMP)), 0)
                defer { XCTAssertEqual(fchflags(fd, 0), 0) }
                XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app")) {
                    XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
                }
            }
            let process = Process(); process.executableURL = URL(fileURLWithPath: "/bin/chmod")
            process.arguments = ["+a", "everyone allow write,writeextattr", copy.appendingPathComponent("file").path]
            try process.run(); process.waitUntilExit(); XCTAssertEqual(process.terminationStatus, 0)
            XCTAssertThrowsError(try lease.inspectInstalledApplication(name: "Fixture.app")) {
                XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
            }
        }
    }
    func testInstalledApplicationContextRequiresAnApplicationDirectory() throws {
        try fixture { copy, lease in
            for name in ["Fixture", "../Fixture.app"] {
                XCTAssertThrowsError(try lease.inspectInstalledApplication(name: name)) {
                    XCTAssertEqual($0 as? ReleaseCopyError, .invalidInput)
                }
            }
            try descriptor(copy.appendingPathComponent("file")) { fd in
                var info = stat(); XCTAssertEqual(fstat(fd, &info), 0)
                XCTAssertThrowsError(try CopiedReleaseMetadata.validate(fd, info, context: .installedApplicationRoot)) {
                    XCTAssertEqual($0 as? JournalLeaseError, .unsafeMetadata)
                }
            }
        }
    }

}
