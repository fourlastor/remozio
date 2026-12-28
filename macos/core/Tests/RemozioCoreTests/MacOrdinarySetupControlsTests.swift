import Darwin
import Foundation
import Security
import Synchronization
import XCTest
@testable import RemozioCore

@MainActor
final class MacOrdinarySetupControlsTests: XCTestCase {
    private enum Failure: Error { case lostReply }

    private struct Readback: Sendable {
        let account: SetupAccountEnrollmentProgress
        let services: SetupServiceAccountProgress
        let runtime: SetupRuntimeProgress
        let activation: SetupActivationProgress
        init(jobsRegistered: Bool = true) throws {
            let f = try RuntimeActivationFixture()
            let services = ServiceAccountPlanStorage.State(plan: f.services, complete: true)
            let runtime = try f.machine.runtimePreparation(accountID: f.account.accountID)
            account = try .init(f.account)
            self.services = try .init(account: f.account, state: services)
            self.runtime = try .init(account: f.account, services: services, state: runtime)
            activation = try .init(account: f.account, runtime: runtime, state: .init(plan: f.plan, jobsRegistered: jobsRegistered))
        }
    }

    private actor Driver: MacOrdinarySetupDriver, MacAccountSetupDriver {
        let supported: Bool
        let failsCapabilityCheck: Bool
        let completion: Readback?
        let loseResult: Bool
        let losesProgressAfterRun: Bool
        private var results: [SetupRunWire.Outcome]
        private var samples: [SetupPhaseStatus.Observation]
        private var phaseFailure: (any Error)?
        private var progressFailure: (any Error)?
        private var progressFailureCount: Int
        private var retained: Readback?
        private var events = [String]()
        init(supported: Bool = true, results: [SetupRunWire.Outcome] = [], samples: [SetupPhaseStatus.Observation] = [],
             completion: Readback? = nil, loseResult: Bool = false, failsCapabilityCheck: Bool = false,
             phaseFailure: (any Error)? = nil, progressFailure: (any Error)? = nil, progressFailureCount: Int = 1,
             losesProgressAfterRun: Bool = false, saved: Readback? = nil) {
            retained = saved
            self.losesProgressAfterRun = losesProgressAfterRun
            self.progressFailureCount = progressFailureCount
            self.progressFailure = progressFailure
            self.supported = supported
            self.failsCapabilityCheck = failsCapabilityCheck
            self.results = results
            self.samples = samples
            self.completion = completion
            self.loseResult = loseResult
            self.phaseFailure = phaseFailure
        }
        func supportsRun() throws -> Bool {
            events.append("capability")
            if failsCapabilityCheck { throw Failure.lostReply }
            return supported
        }
        func phase() throws -> SetupPhaseStatus.Observation? {
            events.append("phase")
            if let failure = phaseFailure { phaseFailure = nil; throw failure }
            return samples.count > 1 ? samples.removeFirst() : samples.first
        }
        func admit(_ request: AccountEnrollmentRequest, custodyAccepted: Bool) {
            XCTAssertTrue(custodyAccepted)
            events.append("authorize")
        }
        func cancel() { events.append("cancel") }
        func close() { events.append("close") }
        func result() throws -> SetupRunWire.Outcome {
            events.append("result")
            if let completion { retained = completion }
            if losesProgressAfterRun { progressFailure = Failure.lostReply; progressFailureCount = 1 }
            if loseResult { throw Failure.lostReply }
            return results.isEmpty ? .failed : results.removeFirst()
        }
        func recorded() -> [String] { events }
        func loseProgress() { progressFailure = Failure.lostReply; progressFailureCount = 1 }
        func progress() throws -> SetupAccountEnrollmentProgress? {
            events.append("protected")
            if let failure = progressFailure, progressFailureCount > 0 { progressFailureCount -= 1; throw failure }
            return retained?.account
        }
        func serviceAccountsProgress() -> SetupServiceAccountProgress? { retained?.services }
        func runtimeProgress() -> SetupRuntimeProgress? { retained?.runtime }
        func activationProgress() -> SetupActivationProgress? { retained?.activation }
        func prepare(_ request: AccountEnrollmentRequest) throws -> SetupAccountEnrollmentProgress { throw Failure.lostReply }
        func prepareServiceAccounts(_ expected: SetupServiceAccountProgress) throws -> SetupServiceAccountProgress { throw Failure.lostReply }
        func prepareRuntime(_ expected: SetupRuntimeProgress, fileCustodyAccepted: Bool) throws -> SetupRuntimeProgress { throw Failure.lostReply }
        func activateRuntime(_ expected: SetupActivationProgress) throws -> SetupActivationProgress { throw Failure.lostReply }
    }

    private func controls(_ driver: Driver, pause: @escaping @Sendable () async throws -> Void = {}) -> MacOrdinarySetupControls {
        .init(driver: driver, progress: MacAccountSetupControls(driver: driver), pause: pause)
    }

    private func request() throws -> AccountEnrollmentRequest {
        try .init(allowedTargetUIDs: [0], independentPolicyDisclosureAccepted: true)
    }

    func testOnlyTheTwoSignedRunFormatsEnableCompoundSetup() throws {
        let policy = try RuntimeActivationFixture.codePolicy()
        func release(admission: Bool, execution: Bool, setupWriter: Bool = true) throws -> SignedReleaseEvidence {
            try NativeHostReleaseFixture.make(policy: policy) { component in
                guard [.app, .setupController].contains(component.role) else { return component }
                var formats = component.formats
                if admission { formats.append(try .init(name: SetupRunWire.name, readers: [1], writers: [1])) }
                if execution {
                    formats.append(try .init(name: "setup.run-execution", readers: [1],
                        writers: component.role == .setupController && !setupWriter ? [] : [1]))
                }
                return try .init(role: component.role, identifier: component.identifier, generation: component.generation,
                    relativePath: component.relativePath, codeDirectoryHash: component.codeDirectoryHash, build: component.build,
                    teamID: component.teamID, formats: formats, requests: component.requests)
            }
        }
        XCTAssertFalse(try MacOrdinarySetupTransport.supports(release(admission: false, execution: true)))
        XCTAssertFalse(try MacOrdinarySetupTransport.supports(release(admission: true, execution: false)))
        XCTAssertFalse(try MacOrdinarySetupTransport.supports(release(admission: true, execution: true, setupWriter: false)))
        XCTAssertTrue(try MacOrdinarySetupTransport.supports(release(admission: true, execution: true)))
    }

    func testLegacySetupLeavesTheCompoundLaneIdle() async throws {
        let driver = Driver(supported: false), model = controls(driver)
        await model.refresh()
        XCTAssertEqual(model.mode, .legacy)
        try await model.start(request(), custodyAccepted: true)
        let events = await driver.recorded()
        XCTAssertEqual(events, ["capability"])
    }

    func testStartRequirementExplainsMissingConsentOrInvalidTargets() async {
        let model = controls(Driver())
        XCTAssertNil(model.missingStartRequirement(policyAccepted: false, custodyAccepted: false, requestIsValid: false))
        await model.refresh()
        XCTAssertTrue(model.canStart)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: false, custodyAccepted: false, requestIsValid: false),
            .commandPolicyAndFileCustody)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: false, custodyAccepted: true, requestIsValid: false),
            .commandPolicy)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: false, requestIsValid: true),
            .fileCustody)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: false),
            .validTargetUIDs)
        XCTAssertNil(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true))
    }

    func testUnavailableSetupDoesNotExplainStartInTermsOfConsent() async {
        let model = controls(Driver(failsCapabilityCheck: true))
        await model.refresh()
        XCTAssertEqual(model.mode, .unavailable)
        XCTAssertNil(model.missingStartRequirement(policyAccepted: false, custodyAccepted: false, requestIsValid: false))
    }

    func testUnavailableProgressExplainsStartUntilARefreshSucceeds() async {
        let failure = AdministrativeSetupChannelError.closed
        for driver in [Driver(progressFailure: failure), Driver(phaseFailure: failure), Driver(phaseFailure: CancellationError())] {
            let model = controls(driver)
            await model.refresh()
            XCTAssertFalse(model.canStart)
            // Both boxes are ticked, so no missing choice can explain the disabled button.
            XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true),
                .availableProgress)
            XCTAssertEqual(model.missingStartRequirement(policyAccepted: false, custodyAccepted: false, requestIsValid: false),
                .availableProgress)
            // A finished setup must not look like one that never ran.
            XCTAssertEqual(model.rows.map(\.state), Array(repeating: .unknown, count: 4))

            await model.refresh()
            XCTAssertTrue(model.canStart)
            XCTAssertEqual(model.rows.map(\.state), Array(repeating: .pending, count: 4))
            XCTAssertNil(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true))
        }
    }

    func testAFinishedRunKeepsItsStepsDoneWhenProgressCannotBeRead() async {
        let finished = SetupPhaseStatus.Observation(phase: .startServices, state: .completed, elapsedMilliseconds: 400)
        let model = controls(Driver(samples: [finished], progressFailure: AdministrativeSetupChannelError.closed))
        await model.refresh()
        XCTAssertEqual(model.notice, .unavailable)
        XCTAssertEqual(model.rows.map(\.state), [.done, .done, .done, .done])
    }

    private func loading(_ driver: Driver, wait: @escaping @Sendable (Duration) async throws -> Void) -> MacOrdinarySetupControls {
        .init(driver: driver, progress: MacAccountSetupControls(driver: driver), pause: {}, retryWait: wait)
    }

    func testLoadReadsAgainUntilTheServiceAcceptsTheConnection() async {
        let waits = Mutex([Duration]())
        let driver = Driver(progressFailure: AdministrativeSetupChannelError.closed, progressFailureCount: 3)
        let model = loading(driver) { delay in waits.withLock { $0.append(delay) } }
        await model.load()
        XCTAssertTrue(model.canStart)
        XCTAssertFalse(model.retrying)
        XCTAssertNil(model.notice)
        XCTAssertEqual(waits.withLock { $0 }, Array(MacOrdinarySetupControls.retryDelays.prefix(3)))
        let events = await driver.recorded()
        XCTAssertEqual(events.filter { $0 == "protected" }.count, 4)
        XCTAssertFalse(events.contains("authorize"))
    }

    func testLoadReadsAgainAfterTheStatusConnectionCloses() async {
        let model = loading(Driver(phaseFailure: AdministrativeSetupChannelError.closed)) { _ in }
        await model.load()
        XCTAssertTrue(model.canStart)
    }

    func testLoadStopsAfterTheLastDelayAndLeavesRefresh() async {
        let waits = Mutex([Duration]()), attempts = MacOrdinarySetupControls.retryDelays.count + 1
        let driver = Driver(progressFailure: AdministrativeSetupChannelError.closed, progressFailureCount: attempts)
        let model = loading(driver) { delay in waits.withLock { $0.append(delay) } }
        await model.load()
        XCTAssertEqual(waits.withLock { $0 }, MacOrdinarySetupControls.retryDelays)
        XCTAssertFalse(model.retrying)
        XCTAssertFalse(model.canStart)
        XCTAssertEqual(model.notice, .unavailable)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true),
            .availableProgress)
        await model.refresh()
        XCTAssertTrue(model.canStart)
    }

    func testLoadDoesNotRepeatOtherFailures() async {
        for failure in [AdministrativeSetupChannelError.unsupportedVersion, .timedOut, .invalidMessage] {
            let waits = Mutex(0)
            let model = loading(Driver(progressFailure: failure)) { _ in waits.withLock { $0 += 1 } }
            await model.load()
            XCTAssertEqual(waits.withLock { $0 }, 0)
            XCTAssertFalse(model.retrying)
            XCTAssertEqual(model.notice, .unavailable)
        }
    }

    func testClosingTheSheetDuringARetryWaitStopsLoading() async {
        let waiting = AsyncStream<Void>.makeStream()
        let driver = Driver(progressFailure: AdministrativeSetupChannelError.closed, progressFailureCount: 2)
        let model = loading(driver) { _ in
            waiting.continuation.yield()
            try await Task.sleep(for: .seconds(60))
        }
        let load = Task { await model.load() }
        var iterator = waiting.stream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertTrue(model.retrying)
        XCTAssertTrue(model.canClose)
        XCTAssertFalse(model.canStart)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true),
            .serviceReady)
        load.cancel()
        await load.value
        XCTAssertFalse(model.retrying)
        let events = await driver.recorded()
        XCTAssertEqual(events.filter { $0 == "protected" }.count, 1)
    }

    func testPhaseStatusFailureStopsBeforeAccountProgressAndCanRetry() async {
        let failures: [(any Error, MacOrdinarySetupControls.Notice?)] = [
            (AdministrativeSetupChannelError.timedOut, .unavailable), (CancellationError(), nil),
        ]
        for (error, notice) in failures {
            let driver = Driver(phaseFailure: error), model = controls(driver)
            await model.refresh()
            XCTAssertEqual(model.mode, .compound)
            XCTAssertEqual(model.notice, notice)
            XCTAssertFalse(model.progress.loaded)
            XCTAssertFalse(model.canStart)
            var events = await driver.recorded()
            XCTAssertEqual(events, ["capability", "phase"])

            await model.refresh()
            XCTAssertTrue(model.canStart)
            events = await driver.recorded()
            XCTAssertEqual(events, ["capability", "phase", "capability", "phase", "protected"])
        }
    }

    func testRefreshAndMissingCustodyNeverAuthorizeAndContinueIsExplicit() async throws {
        let sample = SetupPhaseStatus.Observation(phase: .prepareRuntimeFiles, state: .incomplete, elapsedMilliseconds: 30)
        let driver = Driver(results: [.incomplete, .revoked], samples: [sample]), model = controls(driver)
        try await model.start(request(), custodyAccepted: true)
        await model.refresh()
        XCTAssertEqual(model.mode, .compound)
        try await model.start(request(), custodyAccepted: false)
        var events = await driver.recorded()
        XCTAssertFalse(events.contains("authorize"))
        try await model.start(request(), custodyAccepted: true)
        XCTAssertEqual(model.notice, .incomplete)
        XCTAssertEqual(model.rows[2], .init(phase: .runtimeFiles, state: .incomplete, elapsedMilliseconds: 30))
        XCTAssertTrue(model.isContinuing)
        events = await driver.recorded()
        XCTAssertEqual(events.filter { $0 == "authorize" }.count, 1)
        try await model.start(request(), custodyAccepted: true)
        XCTAssertEqual(model.notice, .interrupted)
        events = await driver.recorded()
        XCTAssertEqual(events.filter { $0 == "authorize" }.count, 2)
    }

    func testReopenedSheetReadsTheRootPhaseWithoutPrompting() async {
        let samples: [SetupPhaseStatus.Observation] = [
            .init(phase: .prepareRuntimeFiles, state: .running, elapsedMilliseconds: 400),
            .init(phase: .prepareRuntimeFiles, state: .failed, elapsedMilliseconds: 700),
        ]
        let driver = Driver(samples: samples), model = controls(driver)
        await model.refresh()
        XCTAssertEqual(model.notice, .interrupted)
        XCTAssertEqual(model.rows[2], .init(phase: .runtimeFiles, state: .interrupted, elapsedMilliseconds: 700))
        let events = await driver.recorded()
        XCTAssertEqual(events, ["capability", "phase", "phase", "protected"])
    }

    func testCompletedRunAllowsDismissalWithoutAnotherProgressRead() async throws {
        let driver = Driver(results: [.completed]), model = controls(driver)
        await model.refresh()
        try await model.start(request(), custodyAccepted: true)

        XCTAssertTrue(model.completed)
        XCTAssertEqual(model.rows.map(\.state), [.done, .done, .done, .done])
        XCTAssertTrue(model.canClose)
        XCTAssertFalse(model.canCancel)
        XCTAssertFalse(model.canStart)
        XCTAssertNil(model.notice)
        let events = await driver.recorded()
        XCTAssertEqual(events, ["capability", "phase", "protected", "authorize", "result", "close"])
    }

    func testProtectedReadbackWinsOverFailedOrLostRunReply() async throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned setup stores") }
        let readback = try Readback()
        let failed = SetupPhaseStatus.Observation(phase: .startServices, state: .failed, elapsedMilliseconds: 400)
        for lost in [false, true] {
            let driver = Driver(results: [.failed], samples: [failed], completion: readback, loseResult: lost)
            let model = controls(driver)
            await model.refresh()
            XCTAssertFalse(model.completed)
            try await model.start(request(), custodyAccepted: true)
            XCTAssertTrue(model.completed)
            XCTAssertEqual(model.rows.map(\.state), [.done, .done, .done, .done])
            XCTAssertNil(model.notice)
            XCTAssertFalse(model.canStart)
            let events = await driver.recorded()
            XCTAssertEqual(events.filter { $0 == "authorize" }.count, 1)
        }
    }

    func testABrokenRunWithUnreadableProgressAsksForARefreshAndKeepsItsFinishedSteps() async throws {
        let failed = SetupPhaseStatus.Observation(phase: .prepareRuntimeFiles, state: .failed, elapsedMilliseconds: 400)
        let model = controls(Driver(results: [.failed], samples: [failed], losesProgressAfterRun: true))
        await model.refresh()
        try await model.start(request(), custodyAccepted: true)
        // Continue is disabled here, so the sheet must not say that Continue resumes.
        XCTAssertFalse(model.canStart)
        XCTAssertEqual(model.notice, .unavailable)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true),
            .availableProgress)
        // The run reached the third step, so the first two are finished.
        XCTAssertEqual(model.rows.map(\.state), [.done, .done, .interrupted, .pending])
        await model.refresh()
        XCTAssertEqual(model.notice, .interrupted)
        XCTAssertTrue(model.canStart)
    }

    func testOnlyASavedSetupThatStoppedHalfwayIsUnfinished() async throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned setup stores") }
        let halfway = try Readback(jobsRegistered: false)
        let cases: [(String, Driver, Bool)] = [
            ("stopped halfway", Driver(saved: halfway), true),
            ("never started", Driver(), false),
            ("completed", Driver(saved: try Readback()), false),
        ]
        for (name, driver, expected) in cases {
            let model = controls(driver)
            XCTAssertFalse(model.hasUnfinishedSetup, name)
            await model.refresh()
            XCTAssertEqual(model.hasUnfinishedSetup, expected, name)
            let events = await driver.recorded()
            XCTAssertFalse(events.contains("authorize"), name)
            // A setup that cannot be read may have finished, so nothing says that it did not.
            await driver.loseProgress()
            await model.refresh()
            XCTAssertFalse(model.hasUnfinishedSetup, name)
        }
    }

    /// The setup service answers one status request at a time, so it can refuse the read of the main window.
    func testTheMainWindowReadsAgainAfterARefusedRead() async throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned setup stores") }
        let driver = Driver(saved: try Readback(jobsRegistered: false))
        await driver.loseProgress()
        let waits = AsyncStream<Void>.makeStream(), next = AsyncStream<Void>.makeStream()
        let model = MacOrdinarySetupControls(driver: driver, progress: MacAccountSetupControls(driver: driver), retryWait: { _ in
            waits.continuation.yield()
            var iterator = next.stream.makeAsyncIterator()
            _ = await iterator.next()
            try Task.checkCancellation()
        })
        let watch = Task { await model.watchUnfinishedSetup(); waits.continuation.finish() }
        var iterator = waits.stream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertFalse(model.hasUnfinishedSetup)
        next.continuation.yield()
        _ = await iterator.next()
        XCTAssertTrue(model.hasUnfinishedSetup)
        watch.cancel()
        next.continuation.yield()
        await watch.value
    }

    func testASetupThatAnotherCopyOfTheAppRunsIsNotUnfinished() async throws {
        guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned setup stores") }
        let waiting = AsyncStream<Void>.makeStream(), next = AsyncStream<Void>.makeStream()
        let driver = Driver(samples: [
            .init(phase: .startServices, state: .failed, elapsedMilliseconds: 10),
            .init(phase: .startServices, state: .running, elapsedMilliseconds: 20),
            .init(phase: .startServices, state: .failed, elapsedMilliseconds: 30),
        ], saved: try Readback(jobsRegistered: false))
        let model = controls(driver) {
            waiting.continuation.yield()
            var iterator = next.stream.makeAsyncIterator()
            _ = await iterator.next()
        }
        await model.refresh()
        XCTAssertTrue(model.hasUnfinishedSetup)
        let refresh = Task { await model.refresh() }
        var iterator = waiting.stream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertFalse(model.hasUnfinishedSetup)
        next.continuation.yield()
        await refresh.value
        XCTAssertTrue(model.hasUnfinishedSetup)
    }

    func testARetainedSetupExplainsWhyStartIsDisabled() async throws {
        let model = controls(Driver(results: [.retainedUnsupported]))
        await model.refresh()
        try await model.start(request(), custodyAccepted: true)
        XCTAssertFalse(model.canStart)
        XCTAssertEqual(model.missingStartRequirement(policyAccepted: true, custodyAccepted: true, requestIsValid: true), .setupFile)
    }

    func testCancelWaitsForTheTerminalResultBeforeEnablingContinue() async throws {
        let entered = AsyncStream<Void>.makeStream(), resume = AsyncStream<Void>.makeStream()
        let driver = Driver(results: [.running, .revoked])
        let model = controls(driver) {
            entered.continuation.yield()
            var iterator = resume.stream.makeAsyncIterator()
            _ = await iterator.next()
        }
        await model.refresh()
        let offer = try request()
        let attempt = Task { await model.start(offer, custodyAccepted: true) }
        var iterator = entered.stream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertEqual(model.notice, .running)
        XCTAssertTrue(model.canCancel)
        XCTAssertFalse(model.canClose)
        model.cancel()
        XCTAssertTrue(model.working)
        XCTAssertFalse(model.canStart)
        XCTAssertFalse(model.canClose)
        XCTAssertEqual(model.notice, .stopping)
        resume.continuation.yield()
        await attempt.value
        XCTAssertEqual(model.notice, .interrupted)
        XCTAssertTrue(model.canStart)
        XCTAssertTrue(model.canClose)
        let events = await driver.recorded()
        XCTAssertEqual(events.filter { ["authorize", "result", "cancel", "close"].contains($0) },
            ["authorize", "result", "cancel", "result", "close"])
    }

    func testReopenedRunningSheetWaitsForSettlementBeforeOfferingClose() async {
        let waiting = AsyncStream<Void>.makeStream(), next = AsyncStream<Void>.makeStream()
        let driver = Driver(samples: [
            .init(phase: .prepareRuntimeFiles, state: .running, elapsedMilliseconds: 240_000),
            .init(phase: .prepareRuntimeFiles, state: .failed, elapsedMilliseconds: 241_000),
        ])
        let model = controls(driver) {
            waiting.continuation.yield()
            var iterator = next.stream.makeAsyncIterator()
            _ = await iterator.next()
        }
        let refresh = Task { await model.refresh() }
        var iterator = waiting.stream.makeAsyncIterator()
        _ = await iterator.next()
        XCTAssertEqual(model.rows[2], .init(phase: .runtimeFiles, state: .running, elapsedMilliseconds: 240_000))
        XCTAssertFalse(model.canClose)
        XCTAssertFalse(model.canCancel)
        next.continuation.yield()
        await refresh.value
        XCTAssertTrue(model.canClose)
        XCTAssertEqual(model.notice, .interrupted)
        let events = await driver.recorded()
        XCTAssertFalse(events.contains("authorize"))
    }

    private final class WireDriver: SetupClientDriver, Sendable {
        let events = Mutex([String]())
        let accepts: Bool
        init(accepts: Bool) { self.accepts = accepts }
        func start(closed: @escaping @Sendable () -> Void) { record("activate") }
        func close() {}
        func record(_ event: String) { events.withLock { $0.append(event) } }
        func invoke(_ call: SetupClientCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            switch call {
            case .setupRun(.hello): record("hello"); reply(.version(1))
            case .setupRun(.offer): record("offer"); reply(.accepted(accepts))
            case .setupRun(.admit): record("admit"); reply(.accepted(true))
            default: XCTFail("Unexpected setup call"); reply(.failed)
            }
        }
    }

    func testOneAuthorizationFollowsTheAuthenticatedOffer() async throws {
        guard getuid() > 0 else { throw XCTSkip("Ordinary caller") }
        let offer = try SetupRunWire.Request(targetUID: getuid(), enrollment: request(), fileCustodyAccepted: true)
        for accepted in [false, true] {
            let driver = WireDriver(accepts: accepted)
            let channel = AdministrativeSetupChannel(driver: driver, setupRun: true)
            do {
                try await NativeMacOrdinarySetupDriver.requestAdmission(channel, offer) { authenticated in
                    driver.record("prompt")
                    try await authenticated.admitSetupRun(Data(repeating: 0, count: MemoryLayout<AuthorizationExternalForm>.size))
                }
                XCTAssertTrue(accepted)
            } catch { XCTAssertFalse(accepted) }
            await channel.close()
            XCTAssertEqual(driver.events.withLock { $0 }, accepted ? ["activate", "hello", "offer", "prompt", "admit"] : ["activate", "hello", "offer"])
        }
    }
}
