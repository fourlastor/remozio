import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class RuntimeJobRegistrationTests: XCTestCase {
    private struct LostReply: Error {}
    private func job() throws -> InstalledAccountJobManifest {
        try .init(accountID: Data(repeating: 1, count: 16), role: .authority, executionUID: 0,
            userName: "root", bundlePath: MachineBootstrap.bundlePath)
    }
    private func output(_ job: InstalledAccountJobManifest) -> String {
        // Separate parts keep the expression within the type checker's time limit on slower Macs.
        let arguments: String = job.arguments.map { "\t\t\($0)\n" }.joined()
        let endpoints: String = job.machServices.sorted()
            .map { "\t\t\"\($0)\" = {\n\t\t\tmanaged = 1\n\t\t\treset = 0\n\t\t\thide = 0\n\t\t}\n" }.joined()
        return "system/\(job.declaration.label) = {\n\tpath = \(job.path)\n\ttype = LaunchDaemon\n\tstate = waiting\n\tprogram = \(job.executablePath)\n\targuments = {\n"
            + "\(arguments)\t}\n\tusername = \(job.userName)\n\tgroup = \(job.groupName)\n\tproperties = runatload | keepalive | inferred program\n\tendpoints = {\n"
            + "\(endpoints)\t}\n\tenvironment = {\n\t\tEXAMPLE => synthetic\n\t}\n}\n"
    }
    func testOperationalObservationMatchesOnlyTheExactLoadedProgramArgumentsAndSourcePath() throws {
        let job = try job(), original = output(job), target = "system/" + job.declaration.label
        XCTAssertTrue(try LaunchdJobObservation.decode(Data(original.utf8), target: target).matches(job))
        for changed in [original.replacingOccurrences(of: "\tpath = " + job.path, with: "\tpath = /private/other.plist"),
                        original.replacingOccurrences(of: "\tprogram = " + job.executablePath, with: "\tprogram = /usr/bin/true"),
                        original.replacingOccurrences(of: "\t\t--command-configuration", with: "\t\t--configuration"),
                        original.replacingOccurrences(of: "\ttype = LaunchDaemon", with: "\ttype = LaunchAgent")] {
            XCTAssertFalse(try LaunchdJobObservation.decode(Data(changed.utf8), target: target).matches(job))
        }
    }
    func testUnknownTruncatedDuplicateAndMisScopedOutputNeverLooksAbsentOrMatching() throws {
        let job = try job(), original = output(job), target = "system/" + job.declaration.label
        for changed in [original.replacingOccurrences(of: target, with: "system/dev.remozio.other"), String(original.dropLast(2)),
                        original.replacingOccurrences(of: "\tpath = ", with: "\tother-path = "),
                        original.replacingOccurrences(of: "\tstate = waiting", with: "\tprogram = /usr/bin/true"),
                        original.replacingOccurrences(of: "\targuments = {", with: "\tunknown-arguments = {")] {
            XCTAssertThrowsError(try LaunchdJobObservation.decode(Data(changed.utf8), target: target))
        }
        XCTAssertThrowsError(try LaunchdJobObservation.decode(Data(repeating: 65, count: 65537), target: target))
        XCTAssertThrowsError(try LaunchdJobObservation.decode(Data([0xff]), target: target))
    }
    func testRetainedJobRejectsDifferentLoadedCredentialsEndpointsAndLaunchProperties() throws {
        let job = try job(), original = output(job), target = "system/" + job.declaration.label
        for changed in [original.replacingOccurrences(of: "username = root", with: "username = nobody"),
                        original.replacingOccurrences(of: "group = wheel", with: "group = staff"),
                        original.replacingOccurrences(of: "\t\t\"" + job.machServices.sorted()[0] + "\" = {", with: "\t\t\"dev.remozio.wrong\" = {"),
                        original.replacingOccurrences(of: "runatload | keepalive", with: "runatload"),
                        original.replacingOccurrences(of: "runatload | keepalive", with: "keepalive")] {
            XCTAssertFalse(try LaunchdJobObservation.decode(Data(changed.utf8), target: target).matches(job))
        }
        for changed in [original.replacingOccurrences(of: "managed = 1", with: "managed = 0"),
                        original.replacingOccurrences(of: "reset = 0", with: "reset = 1"),
                        original.replacingOccurrences(of: "hide = 0", with: "hide = 1"),
                        original.replacingOccurrences(of: "\tendpoints = {", with: "\tunknown-endpoints = {"),
                        original.replacingOccurrences(of: "\tgroup = wheel", with: "\tusername = nobody")] {
            XCTAssertThrowsError(try LaunchdJobObservation.decode(Data(changed.utf8), target: target))
        }
        let defaults = original.replacingOccurrences(of: "\tusername = root\n", with: "").replacingOccurrences(of: "\tgroup = wheel\n", with: "")
        XCTAssertTrue(try LaunchdJobObservation.decode(Data(defaults.utf8), target: target).matches(job))
    }
    func testTransportRequiresItsExplicitLoadedUserAndGroup() throws {
        let account = Data(repeating: 2, count: 16)
        let job = try InstalledAccountJobManifest(accountID: account, role: .transport, executionUID: 450,
            userName: ServiceAccountClaim.recordName(accountID: account, role: .transport), bundlePath: MachineBootstrap.bundlePath)
        let original = output(job), target = "system/" + job.declaration.label
        XCTAssertTrue(try LaunchdJobObservation.decode(Data(original.utf8), target: target).matches(job))
        for changed in [original.replacingOccurrences(of: "\tusername = " + job.userName + "\n", with: ""),
                        original.replacingOccurrences(of: "\tgroup = " + job.groupName + "\n", with: ""),
                        original.replacingOccurrences(of: "username = " + job.userName, with: "username = root")] {
            XCTAssertFalse(try LaunchdJobObservation.decode(Data(changed.utf8), target: target).matches(job))
        }
    }
    func testProcessPIDIsOptionalCanonicalAndNeverConfersExitEvidence() throws {
        let job = try job(), original = output(job), target = "system/" + job.declaration.label
        XCTAssertNil(try LaunchdJobObservation.decode(Data(original.utf8), target: target).processID)
        let withPID = original.replacingOccurrences(of: "\tstate = waiting", with: "\tstate = running\n\tpid = 123")
        let observed = try LaunchdJobObservation.decode(Data(withPID.utf8), target: target)
        XCTAssertEqual(observed.processID, 123); XCTAssertTrue(observed.matches(job))
        XCTAssertEqual(try RuntimeJobStopSession.classify(.init(exitCode: 0, output: Data(withPID.utf8), errorOutput: Data()), job: job), .matching(123))
        XCTAssertEqual(try RuntimeJobStopSession.classify(.init(exitCode: 0, output: Data(original.utf8), errorOutput: Data()), job: job), .matching(nil))
        let conflicting = withPID.replacingOccurrences(of: "program = " + job.executablePath, with: "program = /usr/bin/true")
        XCTAssertEqual(try RuntimeJobStopSession.classify(.init(exitCode: 0, output: Data(conflicting.utf8), errorOutput: Data()), job: job), .conflicting)
        for value in ["0", "1", "-1", "+123", "0123", "2147483648", "not-a-pid"] {
            XCTAssertThrowsError(try LaunchdJobObservation.decode(Data(withPID.replacingOccurrences(of: "pid = 123", with: "pid = " + value).utf8), target: target))
        }
        XCTAssertThrowsError(try LaunchdJobObservation.decode(Data(withPID.replacingOccurrences(of: "\tpid = 123", with: "\tpid = 123\n\tpid = 456").utf8), target: target))
    }
    func testMatchingRegistrationDoesNotBootstrapOrMutateTheExistingJob() throws {
        var checks = 0
        try RuntimeJobRegistration.reconcile(verifyCurrent: { checks += 1 }, inspect: { .matching },
            bootstrap: { XCTFail("A matching job must be retained") })
        XCTAssertEqual(checks, 2)
    }
    func testConflictingOrUnknownRegistrationCannotBeReplaced() throws {
        XCTAssertThrowsError(try RuntimeJobRegistration.reconcile(verifyCurrent: {}, inspect: { .conflicting },
            bootstrap: { XCTFail("Never replace an unclaimed job") })) { XCTAssertEqual($0 as? RuntimeActivationError, .conflictingPlan) }
        XCTAssertThrowsError(try RuntimeJobRegistration.reconcile(verifyCurrent: {}, inspect: { throw LostReply() },
            bootstrap: { XCTFail("Unknown is not absent") }))
    }
    func testBootstrapKeepsItsFullCheckAndOnlyAnExplicitChoiceDropsTheOneAfterIt() throws {
        for after in [RuntimeJobRegistration.CheckAfterBootstrap.boundary, .current] {
            var events = [String](), registered = false
            try RuntimeJobRegistration.reconcile(verifyCurrent: { events.append("current") },
                inspect: { registered ? .matching : .absent },
                bootstrap: { registered = true; events.append("bootstrap") }, verifyBoundary: { events.append("full") },
                afterBootstrap: after)
            XCTAssertEqual(events, ["current", "full", "current", "bootstrap"] + (after == .boundary ? ["full"] : []) + ["current", "current"])
        }
    }
    func testLostBootstrapAcknowledgmentReconcilesTheExactJobWithoutASecondMutation() throws {
        var reads = 0, starts = 0
        try RuntimeJobRegistration.reconcile(verifyCurrent: {}, inspect: { reads += 1; return reads == 1 ? .absent : .matching }, bootstrap: {
            starts += 1; throw LostReply()
        })
        XCTAssertEqual(reads, 2); XCTAssertEqual(starts, 1)
    }
    func testResumedStartupKeepsTheExactJobThatAppearsBetweenInspections() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.restoring)
            let window = try XCTUnwrap(harness.frame().window)
            let scope = RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: true)
            XCTAssertEqual(harness.inspected, .absent)
            var checks = 0
            try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: window, verifyCurrent: { checks += 1 },
                inspect: { .matching }, bootstrap: { XCTFail("The exact loaded job needs no bootstrap") })
            XCTAssertEqual(checks, 2)
            XCTAssertEqual(try harness.frame().window, window)
        }
    }

    func testResumedStartupRefusesAConflictingJobAtTheSecondInspection() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.restoring)
            let window = try XCTUnwrap(harness.frame().window)
            let scope = RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: true)
            XCTAssertEqual(harness.inspected, .absent)
            XCTAssertThrowsError(try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: window,
                verifyCurrent: {}, inspect: { .conflicting }, bootstrap: { XCTFail("Never replace a different job") })) {
                XCTAssertEqual($0 as? RuntimeActivationError, .conflictingPlan)
            }
            XCTAssertEqual(try harness.frame().window, window)
        }
    }

    func testFreshRestoringRowDoesNotAuthorizeRetainingAMatchingJob() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.workSettled)
            let opened = try XCTUnwrap(harness.frame().window)
            let scope = RuntimeJobRegistration.StartupScope(openedWindow: opened, automatic: true)
            let fresh = try RuntimeMaintenanceStartupPolicy.row(opened, phase: .restoring, service: .restartPending)
            let drain = try harness.barrier.beginDrain()
            defer { drain.close() }
            _ = try harness.write(fresh, previous: opened, drain: drain)
            XCTAssertEqual(try harness.frame().window, fresh)
            XCTAssertThrowsError(try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: fresh,
                verifyCurrent: {}, inspect: { .matching }, bootstrap: { XCTFail("Do not bootstrap a live job") })) {
                XCTAssertEqual($0 as? RuntimeActivationError, .conflictingPlan)
            }
        }
    }

    func testExplicitOrDifferentRestoringWindowCannotRetainAMatchingJob() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.restoring)
            let window = try XCTUnwrap(harness.frame().window)
            let differentRevision = try RuntimeMaintenanceWindowRecord(id: window.id,
                revision: Data(repeating: 99, count: 16), purpose: window.purpose, scope: window.scope, phase: window.phase,
                operation: window.operation, service: window.service, failure: window.failure,
                shutdownBinding: window.shutdownBinding, unboundRelease: window.unboundRelease)
            XCTAssertNotEqual(differentRevision, window)
            for (scope, expected) in [
                (RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: false), window),
                (RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: true), differentRevision)
            ] {
                XCTAssertThrowsError(try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: expected,
                    verifyCurrent: {}, inspect: { .matching }, bootstrap: { XCTFail("No bootstrap outside the opened row") })) {
                    XCTAssertEqual($0 as? RuntimeActivationError, .conflictingPlan)
                }
            }
        }
    }

    func testResumedStartupRejectsAMatchWhenTheRestoringScopeChanges() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.restoring)
            let window = try XCTUnwrap(harness.frame().window)
            let scope = RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: true)
            var observed = false
            XCTAssertThrowsError(try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: window,
                verifyCurrent: {
                    if observed { throw PreparationStoreError.staleRevision }
                }, inspect: {
                    observed = true
                    return .matching
                }, bootstrap: { XCTFail("A stale row never authorizes bootstrap") })) {
                XCTAssertEqual($0 as? PreparationStoreError, .staleRevision)
            }
            XCTAssertTrue(observed)
            XCTAssertEqual(try harness.frame().window, window)
        }
    }

    func testResumedStartupReconcilesALostBootstrapAcknowledgment() throws {
        try MachineUpdateReplacementTests.withMaintenanceWriterFixture { fixture in
            let harness = try StartupHarness(fixture)
            try harness.seed(.restoring)
            let window = try XCTUnwrap(harness.frame().window)
            let scope = RuntimeJobRegistration.StartupScope(openedWindow: window, automatic: true)
            var reads = 0, bootstraps = 0
            try RuntimeJobRegistration.reconcileStartupRestoration(scope, window: window, verifyCurrent: {}, inspect: {
                reads += 1
                return reads == 3 ? .matching : .absent
            }, bootstrap: {
                bootstraps += 1
                throw LostReply()
            })
            XCTAssertEqual(reads, 3)
            XCTAssertEqual(bootstraps, 1)
        }
    }

    func testFailedAndConflictingBootstrapOutcomesRemainRecoverableWithoutDeletion() throws {
        for conflict in [false, true] {
            var reads = 0, starts = 0
            XCTAssertThrowsError(try RuntimeJobRegistration.reconcile(verifyCurrent: {}, inspect: {
                reads += 1; return reads == 1 || !conflict ? .absent : .conflicting
            }, bootstrap: { starts += 1 })) {
                XCTAssertEqual($0 as? RuntimeActivationError, conflict ? .conflictingPlan : .unavailable)
            }
            XCTAssertEqual(starts, 1)
        }
    }
    func testAChangedScopeStopsBeforeAnyNativeMutation() throws {
        var checks = 0
        XCTAssertThrowsError(try RuntimeJobRegistration.reconcile(verifyCurrent: { checks += 1; if checks == 2 { throw LostReply() } },
            inspect: { .absent }, bootstrap: { XCTFail("Scope changed before bootstrap") }))
    }
    func testNativeSystemRegistrationRefusesOrdinaryUsersBeforeValidationOrLaunchctl() throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Ordinary-owner Root guard") }
        XCTAssertThrowsError(try RuntimeJobRegistration.ensure(job(), verifyCurrent: { XCTFail("Root guard must run first") })) {
            XCTAssertEqual($0 as? JournalLeaseError, .rootRequired)
        }
    }
}
