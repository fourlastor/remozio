import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UninstallPackageRecoveryTests: XCTestCase {
    private enum Interruption: Error { case stopped }

    func testRecoveryIgnoresReusedDaemonPIDAfterPreviousBoot() throws {
        try UninstallPackageRecovery.requireFinalizerProcessesExited(.previousBoot) {
            throw JournalLeaseError.busy
        }
    }

    func testRecoveryChecksDaemonPIDAfterSameBootChildExit() throws {
        for observation: RetainedSetupProcessIdentity.ExitObservation in [.missingPID, .replacedPID] {
            var checked = false
            try UninstallPackageRecovery.requireFinalizerProcessesExited(observation) {
                checked = true
            }
            XCTAssertTrue(checked)
            XCTAssertThrowsError(try UninstallPackageRecovery.requireFinalizerProcessesExited(observation) {
                throw JournalLeaseError.busy
            }) {
                XCTAssertEqual($0 as? JournalLeaseError, .busy)
            }
        }
    }

    func testRecoveryRefusesUnconfirmedChildExitBeforeDaemonProbe() {
        XCTAssertThrowsError(try UninstallPackageRecovery.requireFinalizerProcessesExited(.unconfirmed) {
            XCTFail("The daemon probe requires a confirmed child exit")
        }) {
            XCTAssertEqual($0 as? JournalLeaseError, .busy)
        }
    }

    func testOrdinaryPreparationOnlyObservesPendingCustody() throws {
        try withParent { path, outer in
            try UninstallPackageRecovery.requireInstallAdmission(parent: outer, owner: getuid())
            let root = try ProtectedSetupDirectory(anchor: path.path, relativePath: UninstallFinalizerCustody.retainedName, owner: getuid())
            try UninstallPackageRecovery.requireInstallAdmission(parent: outer, owner: getuid())
            let installation = try ProtectedSetupDirectory(anchor: root.path, relativePath: String(repeating: "1", count: 32), owner: getuid())
            XCTAssertThrowsError(try UninstallPackageRecovery.requireInstallAdmission(parent: outer, owner: getuid())) {
                XCTAssertEqual($0 as? PackageBootstrapError, .uninstallRecoveryRequired)
            }
            try installation.validate()
            XCTAssertEqual(try installation.withPrivateDirectory(UninstallFinalizerJobAbsence.readDirectory), [])
        }
    }

    func testPurgeRemovesOnlySealedObjectsAndDoesNotFollowLinks() throws {
        try withPurge(shortcut: true) { purge, root, entry in
            let outside = root.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("outside")
            try Data("keep".utf8).write(to: outside)
            let nested = root.appendingPathComponent("nested")
            try FileManager.default.createDirectory(at: nested, withIntermediateDirectories: false)
            XCTAssertEqual(symlink(outside.path, nested.appendingPathComponent("link").path), 0)
            try Data("delete".utf8).write(to: nested.appendingPathComponent("member"))
            try purge.run(deadline: .now + .seconds(10), verify: {})
            try purge.run(deadline: .now + .seconds(10), verify: {})
            XCTAssertEqual(try Data(contentsOf: outside), Data("keep".utf8))
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
            XCTAssertThrowsError(try FileManager.default.destinationOfSymbolicLink(atPath: entry.path))
            XCTAssertEqual(try purge.journal.read(.purgeComplete, as: UninstallRecoveryPurge.Scope.self), purge.scope)
        }
    }

    func testPurgeResumesAfterAnEmptyRootRemovalIntent() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            try Data("delete".utf8).write(to: root.appendingPathComponent("member"))
            XCTAssertThrowsError(try purge.run(deadline: .now + .seconds(10), verify: {
                if try purge.journal.read(.rootRemoval, as: UninstallRecoveryPurge.Scope.self) != nil { throw Interruption.stopped }
            }))
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: root.path), [])
            try purge.run(deadline: .now + .seconds(10), verify: {})
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        }
    }

    func testPurgeRefusesUnexplainedAbsenceAndDoesNotCreateIntent() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            try FileManager.default.removeItem(at: root)
            XCTAssertThrowsError(try purge.run(deadline: .now + .seconds(10), verify: {}))
            XCTAssertNil(try purge.journal.read(.purgeIntent, as: UninstallRecoveryPurge.Scope.self))
        }
    }

    func testPurgeRescansAfterAFullDirectoryPage() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            for index in 0..<130 {
                try Data().write(to: root.appendingPathComponent(String(index)))
            }
            try purge.run(deadline: .now + .seconds(10), verify: {})
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        }
    }

    func testPurgeUnlinksSocketAndFIFO() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            let fifo = root.appendingPathComponent("fifo")
            let socket = root.appendingPathComponent("socket")
            XCTAssertEqual(mkfifo(fifo.path, 0o600), 0)
            let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
            guard fd >= 0 else { return XCTFail("Could not create the fixture socket") }
            defer { _ = close(fd) }
            var address = sockaddr_un()
            address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
            address.sun_family = sa_family_t(AF_UNIX)
            guard socket.path.utf8.count < MemoryLayout.size(ofValue: address.sun_path) else {
                return XCTFail("The fixture socket path is too long")
            }
            withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: socket.path.utf8) }
            let bound = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
                }
            }
            XCTAssertEqual(bound, 0)
            try purge.run(deadline: .now + .seconds(10), verify: {})
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
        }
    }

    func testPurgeUnlinksRegularHardLinkAndPreservesOutsideName() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            let outside = root.deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("outside")
            let member = root.appendingPathComponent("member")
            let contents = Data("keep".utf8)
            try contents.write(to: outside)
            try FileManager.default.linkItem(at: outside, to: member)
            let fd = open(root.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { return XCTFail("Could not open the fixture root") }
            defer { _ = close(fd) }
            XCTAssertThrowsError(try UninstallRecoveryFiles.named(fd, "member"))
            try purge.run(deadline: .now + .seconds(10), verify: {})
            XCTAssertFalse(FileManager.default.fileExists(atPath: root.path))
            XCTAssertEqual(try Data(contentsOf: outside), contents)
        }
    }

    func testPurgeRefusesAReplacedShortcutBeforeDeletingTheRoot() throws {
        try withPurge(shortcut: true) { purge, root, entry in
            let payload = root.appendingPathComponent("member")
            try Data("keep".utf8).write(to: payload)
            try FileManager.default.moveItem(at: entry, to: entry.appendingPathExtension("original"))
            XCTAssertEqual(symlink(MachineBootstrap.bundlePath, entry.path), 0)
            XCTAssertThrowsError(try purge.run(deadline: .now + .seconds(10), verify: {}))
            XCTAssertEqual(try Data(contentsOf: payload), Data("keep".utf8))
            XCTAssertNil(try purge.journal.read(.purgeIntent, as: UninstallRecoveryPurge.Scope.self))
        }
    }

    func testPurgeRefusesAReplacementPackageAfterIntent() throws {
        try withPurge(shortcut: false) { purge, root, _ in
            let saved = purge.scope
            try purge.journal.publish(saved, as: .purgeIntent, verify: {})
            let changed = UninstallRecoveryPurge.Scope(installation: saved.installation, planDigest: saved.planDigest,
                attempt: saved.attempt, packageHash: Data(repeating: 3, count: 20), packageRelease: saved.packageRelease,
                root: saved.root, shortcut: saved.shortcut)
            XCTAssertThrowsError(try UninstallRecoveryPurge(journal: purge.journal, scope: changed)
                .run(deadline: .now + .seconds(10), verify: {}))
            XCTAssertTrue(FileManager.default.fileExists(atPath: root.path))
        }
    }

    func testRecoveryCarrierPolicyUsesTheRetainedPublisherAndFloor() throws {
        let authority = UninstallRecoveryAuthority(planDigest: Data(repeating: 1, count: 32),
            teamID: "ABCDEFGHIJ", identifier: "dev.sebastiano.remozio.macos.setup-controller", floor: 7)
        let approved = try PackageBootstrapProfile(teamID: "ABCDEFGHIJ", setupHash: Data(repeating: 1, count: 20),
            releaseDigest: Data(repeating: 2, count: 32))
        let changed = try PackageBootstrapProfile(teamID: "KLMNOPQRST", setupHash: approved.setupHash,
            releaseDigest: approved.releaseDigest)
        XCTAssertNotNil(try authority.policy(approved))
        XCTAssertNil(try authority.policy(changed))
        XCTAssertThrowsError(try SignedExecutableValidation.validatedGeneration("6",
            committedFloor: authority.floor, installedGeneration: authority.floor))
        XCTAssertEqual(try SignedExecutableValidation.validatedGeneration("7",
            committedFloor: authority.floor, installedGeneration: authority.floor), 7)
    }

    func testVerifiedClosureRemovesItsReceiptAndKeepsUnrelatedCustody() throws {
        for custodyAlreadyRemoved in [false, true] {
            try withParent { path, outer in
                let root = try ProtectedSetupDirectory(anchor: path.path, relativePath: UninstallFinalizerCustody.retainedName, owner: getuid())
                let id = String(repeating: "1", count: 32), sibling = String(repeating: "2", count: 32)
                let removed = try ProtectedSetupDirectory(anchor: root.path, relativePath: id, owner: getuid())
                let other = try ProtectedSetupDirectory(anchor: root.path, relativePath: sibling, owner: getuid())
                let closeRecords = try ProtectedSetupDirectory(anchor: path.path,
                    relativePath: UninstallPackageRecovery.recordDirectory, owner: getuid())
                let records = UninstallRecoveryJournal(directory: closeRecords, owner: getuid())
                let leaf = URL(fileURLWithPath: removed.path).appendingPathComponent("known")
                try Data("journal".utf8).write(to: leaf)
                let object = try removed.withPrivateDirectory { try XCTUnwrap(UninstallRecoveryFiles.named($0, "known")) }
                let scope = makeScope(root: object.identity, shortcut: nil)
                let closure = try UninstallRecoveryClosure(receipt: .init(installation: id,
                        planDigest: scope.planDigest, attempt: scope.attempt),
                    authority: .init(planDigest: scope.planDigest, teamID: "ABCDEFGHIJ", identifier: "setup", floor: 1),
                    scope: scope, parent: root.withPrivateDirectory(UninstallRecoveryFiles.held),
                    installation: removed.withPrivateDirectory(UninstallRecoveryFiles.held),
                    entries: [.init(name: "known", object: object, children: [])])
                try records.publish(closure, as: .closing, verify: {})
                XCTAssertThrowsError(try UninstallPackageRecovery.requireInstallAdmission(parent: outer, owner: getuid()))
                let otherReceipt = UninstallRecoveryClosure.Receipt(installation: sibling,
                    planDigest: Data(repeating: 3, count: 32), attempt: UUID())
                if custodyAlreadyRemoved {
                    try records.publish(otherReceipt, as: .receipt(sibling), verify: {})
                    try records.publish(closure.receipt, as: .receipt(id), verify: {})
                    try FileManager.default.removeItem(atPath: removed.path)
                } else {
                    try FileManager.default.removeItem(at: leaf)
                }

                try closure.finish(outer: outer, records: records, verify: {})
                try UninstallPackageRecovery.requireNoClosing(parent: outer, owner: getuid())
                if custodyAlreadyRemoved {
                    XCTAssertNil(try records.read(.receipt(id), as: UninstallRecoveryClosure.Receipt.self))
                    XCTAssertEqual(try records.read(.receipt(sibling), as: UninstallRecoveryClosure.Receipt.self), otherReceipt)
                } else {
                    XCTAssertFalse(FileManager.default.fileExists(atPath: closeRecords.path))
                }
                XCTAssertFalse(FileManager.default.fileExists(atPath: removed.path))
                try other.validate()
            }
        }
    }

    private func makeScope(root: UninstallPreview.FileIdentity, shortcut: UninstallPreview.FileIdentity?,
                           attempt: UUID = UUID()) -> UninstallRecoveryPurge.Scope {
        .init(installation: Data(repeating: 0x11, count: 16), planDigest: Data(repeating: 1, count: 32),
            attempt: attempt, packageHash: Data(repeating: 2, count: 20), packageRelease: Data(repeating: 3, count: 32),
            root: root, shortcut: shortcut)
    }

    private func withPurge(shortcut: Bool, _ use: (UninstallRecoveryPurge, URL, URL) throws -> Void) throws {
        try withParent { path, _ in
            let custody = try ProtectedSetupDirectory(anchor: path.path, relativePath: "Custody", owner: getuid())
            let attempt = UUID(), name = attempt.uuidString.lowercased()
            let url = URL(fileURLWithPath: custody.path)
            let root = url.appendingPathComponent(name)
            let entry = url.appendingPathComponent(UninstallShortcutRetirement.quarantineName)
            try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
            if shortcut { XCTAssertEqual(symlink(MachineBootstrap.bundlePath, entry.path), 0) }
            let scope = try custody.withPrivateDirectory { fd in
                let identity = try XCTUnwrap(UninstallRecoveryFiles.named(fd, name)).identity
                let link = try UninstallRecoveryFiles.named(fd, UninstallShortcutRetirement.quarantineName)
                return makeScope(root: identity, shortcut: link?.identity, attempt: attempt)
            }
            try use(.init(journal: .init(directory: custody, owner: getuid()), scope: scope), root, entry)
        }
    }

    private func withParent(_ use: (URL, ProtectedSetupDirectory) throws -> Void) throws {
        var template = Array("/private/tmp/rz-recovery-XXXXXX".utf8CString)
        let anchor = try template.withUnsafeMutableBufferPointer { path in
            let directory = try XCTUnwrap(mkdtemp(path.baseAddress))
            return URL(fileURLWithPath: String(cString: directory))
        }
        defer { try? FileManager.default.removeItem(at: anchor) }
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: anchor.path)
        let parent = try ProtectedSetupDirectory(anchor: anchor.path, relativePath: "Support", owner: getuid(), visibility: .sharedMetadata)
        try use(URL(fileURLWithPath: parent.path), parent)
    }
}
