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

        func openOwner() throws -> SetupAccountOwner {
            try .init(openMachine: { try self.account.open() }, expectedReleaseDigest: account.release,
                resume: { try self.account.resumeStores($0, $1) }, accountCodePolicy: account.policy,
                lookupAccount: { uid in
                    guard uid == self.account.identity.uid else { throw AdministrativeSetupError.wrongAccount }
                    return self.account.identity
                }, prepareAccount: { machine, expected, verify in
                    self.accountPrepares += 1
                    self.inventoryAtAccountPreparation = try machine.inventory()?.revision
                    return try self.account.resume(machine, expected, verify: verify)
                }, prepareServices: { machine, account, verify in
                    let storage = try ServiceAccountPlanStorage(machine: machine, account: account)
                    var candidate: UInt32 = 19999
                    _ = try ServiceAccountPreparation.resume(account: account, storage: storage, directory: self.services,
                        makePlan: { try ServiceAccountAllocator.plan(account: account, reserved: machine.reservedServiceAccountNumbers(),
                            candidate: { candidate += 1; return candidate }, available: { _ in true }) }, verifyCurrent: verify)
                    return try storage.load()
                }, prepareRuntime: { machine, account, expected, custody, verify in
                    XCTAssertTrue(custody)
                    try self.beforeRuntime?()
                    return try withoutActuallyEscaping(verify) { scoped in
                        try self.prepareRuntime(machine, account: account, expected: expected, verify: scoped)
                    }
                }, activationOperations: activation, releaseActivity: activity.open())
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
                try boundary()
                try self.read { machine in
                    XCTAssertTrue(try XCTUnwrap(machine.inventory()).services.contains(job.declaration))
                }
                self.registrations.append(job.declaration.role)
                try verify()
            }, didStage: { _ in })
        }
    }
}
