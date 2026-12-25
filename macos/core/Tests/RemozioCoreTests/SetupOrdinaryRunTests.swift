import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class SetupOrdinaryRunTests: XCTestCase {
    func testRunTimingsKeepTransitionsSeparateAndCountFailedOperations() throws {
        enum Failure: Error { case expected }
        let timings = SetupRunTimings(span: .afterPhase(nil))
        try SetupRunTimings.$current.withValue(timings) {
            SetupRunTimings.measure(.fullHost) {}
            timings.advance(to: .phase(.startServices))
            SetupRunTimings.measure(.releaseInspection) {}
            SetupRunTimings.measure(.launchdWait) {}
            XCTAssertThrowsError(try SetupRunTimings.measure(.lightHost) { throw Failure.expected })
            timings.advance(to: .afterPhase(.startServices))
            SetupRunTimings.measure(.fullHost) {}
        }
        let samples = timings.samples()
        XCTAssertEqual(samples.map { $0.span.label }, ["after_phase_0", "phase_4", "after_phase_4"])
        XCTAssertEqual(samples.map { $0.count(.fullHost) }, [1, 0, 1])
        XCTAssertEqual(samples.map { $0.count(.lightHost) }, [0, 1, 0])
        XCTAssertEqual(samples.map { $0.count(.releaseInspection) }, [0, 1, 0])
        XCTAssertEqual(samples.map { $0.count(.launchdWait) }, [0, 1, 0])
    }

    private typealias Phase = SetupPhaseStatus.Phase

    func testRetainedSetupReturnsTypedResultWithoutReadingOrWritingThePlan() throws {
        let outcome = try SetupOrdinaryRun.execute(ordinary: false, next: { () -> Phase? in
            XCTFail("Read the ordinary plan")
            return .prepareAccount
        }, phase: { $0 }, perform: { _ in
            XCTFail("Started a writer for retained Setup")
            return true
        })
        XCTAssertEqual(outcome, .retainedUnsupported)
        XCTAssertEqual(try SetupRunWire.Outcome.decode(outcome.bytes), .retainedUnsupported)
    }

    func testOrdinarySetupUsesReconciledOrderAndSkipsCompletedPhases() throws {
        var pending: [Phase] = [.prepareServiceAccounts, .prepareRuntimeFiles, .startServices]
        var performed = [Phase]()
        let outcome = try SetupOrdinaryRun.execute(ordinary: true, next: { pending.first }, phase: { $0 }) { step in
            performed.append(step)
            XCTAssertEqual(pending.removeFirst(), step)
            return true
        }
        XCTAssertEqual(outcome, .completed)
        XCTAssertEqual(performed, [.prepareServiceAccounts, .prepareRuntimeFiles, .startServices])
    }

    func testIncompleteOrdinaryPhaseDoesNotAdvanceOrReplay() throws {
        var performed = [Phase]()
        let outcome = try SetupOrdinaryRun.execute(ordinary: true, next: { Phase.prepareRuntimeFiles }, phase: { $0 }) { step in
            performed.append(step)
            return false
        }
        XCTAssertEqual(outcome, .incomplete)
        XCTAssertEqual(performed, [.prepareRuntimeFiles])
    }

    func testReconciledProgressMustAdvanceBeforeAnotherWriterRuns() throws {
        var performed = [Phase]()
        XCTAssertThrowsError(try SetupOrdinaryRun.execute(ordinary: true,
            next: { Phase.prepareServiceAccounts }, phase: { $0 }) { step in
                performed.append(step)
                return true
            }) { XCTAssertEqual($0 as? AdministrativeSetupError, .staleProgress) }
        XCTAssertEqual(performed, [.prepareServiceAccounts])
    }

    func testOwnedFirstSetupRunsFromEmptyInventoryThroughActivation() throws {
        let f = try Fixture(), owner = try f.openOwner()
        defer { try? owner.close() }

        let binding = try f.binding(owner)
        XCTAssertNil(binding.enrollmentRevision)
        XCTAssertEqual(try owner.executeSetupRunOwned(binding), .completed)
        try assertCompleted(f, owner: owner, binding: binding)
        XCTAssertEqual(f.accountPrepares, 1)
        XCTAssertEqual(f.services.writes.count, 4)
        XCTAssertEqual(f.runtimePublications, 1)
        XCTAssertEqual(f.inventoryAtAccountPreparation, binding.inventoryRevision)
    }

    func testOwnedSetupContinuesFromProtectedProgressAfterRevocation() throws {
        try assertOwnedSetupContinuesFromProtectedProgress(after: .cancelled)
    }

    func testOwnedSetupContinuesFromProtectedProgressAfterExpiry() throws {
        try assertOwnedSetupContinuesFromProtectedProgress(after: .expired)
    }

    private func assertOwnedSetupContinuesFromProtectedProgress(after revocation: SetupRunAdmission.Revocation) throws {
        let f = try Fixture(), owner = try f.openOwner()
        defer { try? owner.close() }

        let first = try f.binding(owner)
        f.beforeRuntime = {
            owner.revokeSetupRun(incarnation: first.incarnation, reason: revocation)
            XCTAssertThrowsError(try f.installer.acquireExclusive()) {
                XCTAssertEqual($0 as? ReleaseActivityError, .busy)
            }
        }
        XCTAssertEqual(try owner.executeSetupRunOwned(first), .revoked)
        f.beforeRuntime = nil
        let failed = try XCTUnwrap(owner.setupPhaseObservation(authenticatedPeer: first.peer))
        XCTAssertEqual(failed.phase, .prepareRuntimeFiles)
        XCTAssertEqual(failed.state, .failed)
        let account = try XCTUnwrap(f.read { try $0.accountPreparation(ownerUID: first.owner.uid) })
        XCTAssertTrue(account.storagePrepared)
        let services = try f.read { try $0.serviceAccountPlan(accountID: account.accountID) }
        XCTAssertTrue(services.complete)
        XCTAssertEqual(f.accountPrepares, 1)
        let priorWrites = f.services.writes
        XCTAssertEqual(priorWrites.count, 4)
        XCTAssertEqual(f.runtimePublications, 0)
        XCTAssertTrue(f.registrations.isEmpty)
        XCTAssertNil(try f.read { try $0.runtimePreparation(accountID: account.accountID).reference })

        let second = try f.binding(owner)
        XCTAssertEqual(second.enrollmentRevision, account.revision)
        XCTAssertEqual(second.inventoryRevision, first.inventoryRevision)
        XCTAssertEqual(try owner.executeSetupRunOwned(second), .completed)
        try assertCompleted(f, owner: owner, binding: second)
        XCTAssertEqual(try f.read { try $0.accountPreparation(ownerUID: account.ownerUID) }, account)
        XCTAssertEqual(try f.read { try $0.serviceAccountPlan(accountID: account.accountID).plan }, services.plan)
        XCTAssertEqual(f.accountPrepares, 1)
        XCTAssertEqual(f.services.writes, priorWrites)
        XCTAssertEqual(f.runtimePublications, 1)
    }

    private func assertCompleted(_ f: Fixture, owner: SetupAccountOwner, binding: SetupRunAdmission.Binding) throws {
        let phase = try XCTUnwrap(owner.setupPhaseObservation(authenticatedPeer: binding.peer))
        XCTAssertEqual(phase.phase, .startServices)
        XCTAssertEqual(phase.state, .completed)
        let account = try XCTUnwrap(f.read { try $0.accountPreparation(ownerUID: binding.owner.uid) })
        try f.read { machine in
            XCTAssertTrue(try machine.runtimePreparation(accountID: account.accountID).configurationPublished)
            XCTAssertTrue(try machine.runtimeActivation(accountID: account.accountID).jobsRegistered)
            let inventory = try XCTUnwrap(machine.inventory())
            XCTAssertEqual(inventory.accounts.map(\.accountID), [account.accountID])
            XCTAssertNotEqual(inventory.revision, binding.inventoryRevision)
            XCTAssertEqual(f.registrations, [.authority, .transport])
        }
        try owner.verifyCurrent()
        try f.installer.acquireExclusive().close()
    }

    // MARK: Host checks by phase

    func testEveryWriteInTheFirstTwoPhasesFollowsAFullHostCheck() throws {
        let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
        defer { try? owner.close() }
        XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)

        // Fixtures skip the Root-only entry points: four full checks for the account folders and one light check of the service step.
        let expected: [(span: String, full: Int, light: Int)] = [("after_phase_0", 0, 2), ("phase_1", 6, 4), ("after_phase_1", 0, 2),
            ("phase_2", 7, 10), ("after_phase_2", 0, 2), ("after_phase_3", 0, 2), ("after_phase_4", 0, 2)]
        for row in expected {
            let checks = host.checks.filter { $0.span == row.span }
            XCTAssertEqual(checks.filter(\.full).count, row.full, row.span)
            XCTAssertEqual(checks.filter { !$0.full }.count, row.light, row.span)
        }
        XCTAssertEqual(assertWritesFollowFullChecks(host), ["phase_1": 5, "phase_2": 6])
        XCTAssertEqual(host.checks.last { $0.span == "phase_1" }?.full, true)
        XCTAssertEqual(host.checks.last { $0.span == "phase_2" }?.full, true)
    }

    func testEveryWriteInTheLastPhaseHasItsOwnFullHostCheck() throws {
        let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
        defer { try? owner.close() }
        XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)

        // The fixture skips the Root-only jobs folder and its full check, so a signed build counts ten.
        let checks = host.checks.filter { $0.span == "phase_4" }
        XCTAssertEqual(checks.filter(\.full).count, 9)
        XCTAssertEqual(checks.first?.full, false)
        XCTAssertEqual(checks.last?.full, false)
        // The plan, three files, the enrollment, two registrations and the completion.
        XCTAssertEqual(assertEachWriteInTheLastPhaseHasItsOwnFullCheck(host), 8)
    }

    // Each check needs its own setup run. Three groups together cover every check, and no group is a slow test.
    func testAChangedReleaseStopsTheLastPhaseAtTheNextCheckBeforeAnotherWriteGroup1() throws { try changeReleaseInTheLastPhase(from: 1) }
    func testAChangedReleaseStopsTheLastPhaseAtTheNextCheckBeforeAnotherWriteGroup2() throws { try changeReleaseInTheLastPhase(from: 2) }
    func testAChangedReleaseStopsTheLastPhaseAtTheNextCheckBeforeAnotherWriteGroup3() throws { try changeReleaseInTheLastPhase(from: 3) }

    private func changeReleaseInTheLastPhase(from first: Int) throws {
        let total: Int
        do {
            let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
            defer { try? owner.close() }
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)
            total = host.checks.count { $0.span == "phase_4" }
        }
        XCTAssertGreaterThan(total, 9)
        for index in stride(from: first, through: total, by: 3) {
            let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
            defer { try? owner.close() }
            var changed: HostRecorder.State?, position = 0
            host.beforeCheck = { _ in
                guard SetupRunTimings.current?.samples().last?.span.label == "phase_4" else { return }
                position += 1
                guard position == index else { return }
                changed = try host.state()
                try Data("changed".utf8).write(to: host.bundle.appendingPathComponent("Contents/added"))
            }
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .failed, "check \(index)")
            XCTAssertEqual(try host.state(), try XCTUnwrap(changed), "check \(index)")
            XCTAssertEqual(position, index)
        }
    }

    private func assertWritesFollowFullChecks(_ host: HostRecorder, _ message: String = "") -> [String: Int] {
        var writes: [String: Int] = [:]
        for (check, next) in zip(host.checks, host.checks.dropFirst()) where check.state != next.state && HostRecorder.covered.contains(check.span) {
            XCTAssertTrue(check.full, "A write followed a light check in \(check.span) \(message)")
            writes[check.span, default: 0] += 1
        }
        return writes
    }

    /// Registration reads its files again with light checks after its full check. So a full check must have seen the state
    /// that each write starts from: one full check never covers two writes.
    private func assertEachWriteInTheLastPhaseHasItsOwnFullCheck(_ host: HostRecorder, _ message: String = "") -> Int {
        var writes = 0, checked: HostRecorder.State?
        for (check, next) in zip(host.checks, host.checks.dropFirst()) {
            guard check.span == "phase_4" else { checked = nil; continue }
            if check.full { checked = check.state }
            guard check.state != next.state else { continue }
            XCTAssertEqual(checked, check.state, "A write had no full check of its own \(message)")
            writes += 1
        }
        return writes
    }

    func testSetupInterruptedAtAnyStageKeepsFullChecksBeforeTheRemainingWrites() throws {
        let stages: [String]
        do {
            let f = try Fixture(), owner = try f.openOwner()
            defer { try? owner.close() }
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)
            stages = f.stages
        }
        // Five account stages. The service stages are the plan, two groups, two users, two validated roles and the completion.
        // Six activation stages.
        XCTAssertEqual(stages.count, 19)
        XCTAssertEqual(Set(stages).count, stages.count)
        for stage in stages {
            let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
            defer { try? owner.close() }
            f.stoppedAt = stage
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .failed, stage)
            XCTAssertNil(f.stoppedAt, stage)
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed, stage)
            // No write is lost or repeated across the two runs.
            XCTAssertEqual(assertWritesFollowFullChecks(host, stage).values.reduce(0, +), 11, stage)
            XCTAssertEqual(assertEachWriteInTheLastPhaseHasItsOwnFullCheck(host, stage), 8, stage)
            XCTAssertEqual(f.services.writes.count, 4, stage)
        }
    }

    func testAChangedReleaseStopsSetupAtTheNextCheckBeforeAnotherWrite() throws {
        let total: Int
        do {
            let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
            defer { try? owner.close() }
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)
            total = host.checks.count { HostRecorder.covered.contains($0.span) }
        }
        XCTAssertEqual(total, 33)
        for index in 1...total {
            let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
            defer { try? owner.close() }
            var changed: HostRecorder.State?
            host.beforeCheck = { position in
                guard position == index else { return }
                changed = try host.state()
                try Data("changed".utf8).write(to: host.bundle.appendingPathComponent("Contents/added"))
            }
            XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .failed, "check \(index)")
            XCTAssertEqual(try host.state(), try XCTUnwrap(changed), "check \(index)")
            XCTAssertEqual(host.checks.count, index)
            XCTAssertTrue(f.registrations.isEmpty)
        }
    }

    func testARootAttributeChangeBetweenPhasesRunsAFullCheckAndContinues() throws {
        let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
        defer { try? owner.close() }
        var touched = false
        host.beforeCheck = { _ in
            guard !touched, SetupRunTimings.current?.samples().last?.span.label == "after_phase_1" else { return }
            touched = true
            guard chmod(host.bundle.path, 0o755) == 0 else { throw JournalLeaseError.system(errno) }
        }
        XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .completed)
        XCTAssertEqual(host.checks.filter { $0.span == "after_phase_1" }.map(\.full), [true, false])
    }

    func testAFailedLightCheckStopsSetup() throws {
        let f = try Fixture(), host = try HostRecorder(f), owner = try f.openOwner(makeHostCheck: host.make)
        defer { try? owner.close() }
        host.verifyExecutable = {
            if SetupRunTimings.current?.samples().last?.span.label == "phase_2" { throw AdministrativeSetupServiceError.wrongRelease }
        }
        XCTAssertEqual(try owner.executeSetupRunOwned(f.binding(owner)), .failed)
        XCTAssertEqual(f.accountPrepares, 1)
        XCTAssertTrue(f.services.writes.isEmpty)
    }

    /// The pause before this activation uses a light check, so the activation needs a full check of its own.
    /// The rest of the activation reads fixed Root paths, so this test stops at the check.
    func testImportedAccountActivationStartsWithAFullHostCheckBeforeItReadsTheAccount() throws {
        enum Failure: Error { case changedRelease }
        let f = try Fixture()
        var opened = false, full = 0
        let owner = try f.openOwner(verifyHost: { _ in
            guard opened else { return }
            full += 1
            throw Failure.changedRelease
        }, makeHostCheck: { { _, _ in XCTFail("Used the setup run check") } })
        defer { try? owner.close() }
        opened = true
        let hash = Data(repeating: 1, count: 20)
        let release = try SignedReleaseEvidence(manifest: .init(release: "1", build: "1", components: [
            .init(role: .app, identifier: "dev.sebastiano.remozio.macos", generation: 1, relativePath: "Contents/MacOS/Remozio",
                codeDirectoryHash: nil, build: "1", teamID: "ABCDEFGHIJ", formats: [])]), codeDirectoryHashes: [.app: hash])
        let policy = try XPCPeerPolicy(teamID: "ABCDEFGHIJ", componentIdentifier: "dev.sebastiano.remozio.macos",
            approvedCodeDirectoryHashes: [hash], expectedUserID: getuid())
        XCTAssertThrowsError(try owner.retainedActivationFrame(peer: .init(processID: getpid(), userID: getuid(), auditSessionID: 1),
            incarnation: UUID(), policy: policy, candidate: release, verify: {})) { XCTAssertEqual($0 as? Failure, .changedRelease) }
        XCTAssertEqual(full, 1)
    }

    func testAccountAndServiceStepsOutsideASetupRunKeepFullChecks() throws {
        let f = try Fixture()
        var full = 0
        let owner = try f.openOwner(verifyHost: { _ in full += 1 }, makeHostCheck: { { _, _ in XCTFail("Used the setup run check") } })
        defer { try? owner.close() }
        full = 0
        let begun = try owner.beginEnrollment(callerUID: getuid(), allowedTargetUIDs: [0], disclosureAccepted: true)
        XCTAssertTrue(try owner.resumeEnrollment(callerUID: getuid(), setupID: begun.setupID, expectedRevision: begun.revision).storagePrepared)
        XCTAssertEqual(full, 10)
        let services = try XCTUnwrap(owner.serviceAccountsProgress(callerUID: getuid()))
        full = 0
        XCTAssertTrue(try owner.resumeServiceAccounts(callerUID: getuid(), expected: services).complete)
        XCTAssertEqual(full, 17)
    }

    /// Runs the production host check on an owned release tree. It records each check of the worker with the stored state at that moment.
    private final class HostRecorder {
        struct State: Equatable { let seconds: Int, nanoseconds: Int, directoryWrites: Int, activationFiles: [String], registrations: Int }
        struct Check { let span: String, full: Bool, state: State }
        static let covered: Set<String> = ["after_phase_0", "phase_1", "after_phase_1", "phase_2", "after_phase_2"]
        let bundle: URL
        private(set) var checks = [Check]()
        var beforeCheck: (Int) throws -> Void = { _ in }
        var verifyExecutable: () throws -> Void = {}
        private let fixture: Fixture
        private let lease: ReleaseDestinationLease

        init(_ fixture: Fixture) throws {
            self.fixture = fixture
            bundle = fixture.account.root.appendingPathComponent("release/Fixture.app")
            try FileManager.default.createDirectory(at: bundle.appendingPathComponent("Contents"), withIntermediateDirectories: true)
            lease = try ReleaseDestinationLease(anchor: fixture.account.root.path, relativeDirectory: "release", owner: getuid())
        }
        deinit { lease.close() }

        /// `lstat` opens no descriptor. Closing one would drop the SQLite locks of this process.
        func state() throws -> State {
            var info = stat()
            guard lstat(fixture.account.root.path + "/machine/installation.sqlite", &info) == 0 else { throw JournalLeaseError.system(errno) }
            return .init(seconds: info.st_mtimespec.tv_sec, nanoseconds: info.st_mtimespec.tv_nsec, directoryWrites: fixture.services.writes.count,
                activationFiles: try fixture.activationFiles(), registrations: fixture.registrations.count)
        }

        /// Each setup run gets its own check, as in production.
        func make() -> SetupAccountOwner.RuntimeHostCheck {
            let host = RuntimePublicationController.HostCheck()
            return { inventory, kind in
                // Admission runs before the timings exist. The periodic monitor is not part of a phase.
                let span = SetupRunTimings.current?.samples().last?.span.label
                let recorded = span != nil && span != "monitor"
                var full = false
                if recorded { try self.beforeCheck(self.checks.count + 1) }
                let state = try self.state()
                defer { if recorded, let span { self.checks.append(.init(span: span, full: full, state: state)) } }
                try host.verify(inventory: inventory, kind: kind,
                    snapshot: { try self.lease.snapshotInstalledApplication(name: "Fixture.app") },
                    verifySigned: { full = true }, verifyExecutable: self.verifyExecutable)
            }
        }
    }

    /// Uses real protected stores and file publication, with owned keys and simulated system account and job registration.
    private final class Fixture {
        let account: AccountPreparationFixture
        let services = ServiceAccountDirectoryFixture()
        let activity: ReleaseActivityFixture
        let installer: ReleaseActivityBarrier
        let runtime: ProtectedSetupDirectory
        let state: ProtectedSetupDirectory
        let jobs: ProtectedSetupDirectory
        var accountPrepares = 0
        var inventoryAtAccountPreparation: Data?
        var runtimePublications = 0
        var registrations = [AuthorityCodeRole]()
        var beforeRuntime: (() throws -> Void)?
        private(set) var stages = [String]()
        var stoppedAt: String?

        private func stop(at stage: String) throws {
            stages.append(stage)
            if stage == stoppedAt { stoppedAt = nil; throw CancellationError() }
        }

        init() throws {
            guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned setup stores and simulated native effects") }
            account = try .init(policy: RuntimeActivationFixture.codePolicy())
            try account.open(initialize: true).close()
            activity = try .init()
            installer = try activity.open()
            let anchor = account.root.path
            guard chmod(anchor, 0o755) == 0 else { throw JournalLeaseError.system(errno) }
            runtime = try .init(anchor: anchor, relativePath: "runtime", owner: getuid())
            state = try .init(anchor: anchor, relativePath: "activation", owner: getuid())
            jobs = try .init(anchor: anchor, relativePath: "jobs", owner: getuid(), visibility: .sharedMetadata)
        }

        /// Final names only. A temporary file is not a published one.
        func activationFiles() throws -> [String] {
            try [state, jobs].flatMap { try FileManager.default.contentsOfDirectory(atPath: $0.path) }
                .filter { !$0.hasPrefix(".remozio-setup-") }.sorted()
        }

        func read<Value>(_ body: (PreparationIntentStore) throws -> Value) throws -> Value {
            let machine = try account.open()
            defer { try? machine.close() }
            return try body(machine)
        }

        func binding(_ owner: SetupAccountOwner) throws -> SetupRunAdmission.Binding {
            let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)
            let request = try SetupRunWire.Request(targetUID: peer.userID,
                enrollment: .init(allowedTargetUIDs: [0], independentPolicyDisclosureAccepted: true), fileCustodyAccepted: true)
            return try owner.setupRunBinding(request, peer: peer, incarnation: UUID(), retainedTarget: nil)
        }

        func openOwner(verifyHost: @escaping (InstallationInventory) throws -> Void = { _ in },
                       makeHostCheck: (() -> SetupAccountOwner.RuntimeHostCheck)? = nil) throws -> SetupAccountOwner {
            try .init(openMachine: { try self.account.open() }, expectedReleaseDigest: account.release,
                resume: { try self.account.resumeStores($0, $1) }, verifyHost: verifyHost, accountCodePolicy: account.policy,
                lookupAccount: { uid in
                    guard uid == self.account.identity.uid else { throw AdministrativeSetupError.wrongAccount }
                    return self.account.identity
                }, prepareAccount: { machine, expected, verify, boundary in
                    self.accountPrepares += 1
                    self.inventoryAtAccountPreparation = try machine.inventory()?.revision
                    return try withoutActuallyEscaping(boundary) { try self.account.resume(machine, expected, verify: verify, verifyBoundary: $0, stage: { try self.stop(at: "account-\($0)") }) }
                }, prepareServices: { machine, account, verify, boundary in
                    let storage = try ServiceAccountPlanStorage(machine: machine, account: account)
                    var candidate: UInt32 = 19999
                    _ = try ServiceAccountPreparation.resume(account: account, storage: storage, directory: self.services,
                        makePlan: { try ServiceAccountAllocator.plan(account: account, reserved: machine.reservedServiceAccountNumbers(),
                            candidate: { candidate += 1; return candidate }, available: { _ in true }) }, verifyCurrent: verify, verifyBoundary: boundary,
                        didStage: { try self.stop(at: "service-\($0)") })
                    return try storage.load()
                }, prepareRuntime: { machine, account, expected, custody, verify in
                    XCTAssertTrue(custody)
                    try self.beforeRuntime?()
                    return try withoutActuallyEscaping(verify) { scoped in
                        try self.prepareRuntime(machine, account: account, expected: expected, verify: scoped)
                    }
                }, activationOperations: activation, releaseActivity: activity.open(), makeRuntimeHostCheck: makeHostCheck)
        }

        private func prepareRuntime(_ machine: PreparationIntentStore, account: AccountPreparationIntent,
            expected: RuntimePreparationState, verify: @escaping () throws -> Void) throws -> RuntimePreparationState {
            try RuntimePublicationController.prepare(machine: machine, account: account, expected: expected, verifyCurrent: verify,
                verifyServices: { plan in
                    for claim in plan.claims {
                        try self.services.validateGroup(claim)
                        try self.services.validateUser(claim, ownerUID: account.ownerUID)
                    }
                }, verifyAuthority: { XCTAssertEqual($0.authorityPublicKey, self.account.key) }, restoreMaterial: { plan, reference, check in
                    try RuntimeMaterialPreparation.restoreOrCreate(directory: self.runtime, owner: getuid(), account: account,
                        services: plan, expected: reference, verifyCurrent: check, make: {
                            let now = Date()
                            return try .create(services: plan, notValidBefore: now.addingTimeInterval(-60),
                                notValidAfter: now.addingTimeInterval(600))
                        })
                }, publish: { bundle, _, check in
                    _ = try AdministrativeSetupPublication.publish(bundle.command.canonicalBytes, file: .commandConfiguration,
                        directory: self.runtime, owner: getuid(), verify: check)
                    self.runtimePublications += 1
                })
        }

        private var activation: RuntimeActivationOperations {
            .init(prepare: { plan, _, _, _, verify, boundary in
                try RuntimeActivationFiles.publish(plan: plan, privateState: self.state, jobs: self.jobs,
                    owner: getuid(), verifyCurrent: verify, verifyBoundary: boundary)
            }, validate: { plan, _, _, _, verify, _ in
                try AdministrativeSetupPublication.validateRetained(plan.host.canonicalBytes, file: .commandHost,
                    directory: self.state, owner: getuid(), verify: verify)
                for job in [plan.authorityJob, plan.transportJob] {
                    try AdministrativeSetupPublication.validateRetained(job.bytes,
                        file: .accountJob(accountID: plan.accountID, role: job.declaration.role), directory: self.jobs,
                        owner: getuid(), verify: verify)
                }
            }, register: { job, verify, boundary in
                if self.registrations.contains(job.declaration.role) { try verify(); return }
                try boundary()
                try self.read { machine in
                    XCTAssertTrue(try XCTUnwrap(machine.inventory()).services.contains(job.declaration))
                }
                self.registrations.append(job.declaration.role)
                try verify()
            }, didStage: { try self.stop(at: "activation-\($0)") })
        }
    }
}
