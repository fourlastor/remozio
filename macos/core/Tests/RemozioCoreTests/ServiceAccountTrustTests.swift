import Dispatch
import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

/// Owned clocks, checks and hosts. The real account, directory and code checks need the installed service.
final class ServiceAccountTrustTests: XCTestCase, @unchecked Sendable {
    private struct Failed: Error {}
    private final class Counter: Sendable {
        let value = Mutex(0)
        func add() { value.withLock { $0 += 1 } }
        var count: Int { value.withLock { $0 } }
    }
    private final class Clock: Sendable {
        let value: Mutex<UInt64>
        init(_ start: UInt64 = 1_000_000_000) { value = Mutex(start) }
        var now: UInt64 { value.withLock { $0 } }
        func advance(milliseconds: UInt64) { value.withLock { $0 += milliseconds * 1_000_000 } }
    }
    private final class Flag: Sendable {
        let value = Mutex(false)
        var isSet: Bool { value.withLock { $0 } }
        func set() { value.withLock { $0 = true } }
    }
    private final class Activity: OwnedReleaseActivity, Sendable {
        let full = Counter(), polling = Counter(), closes = Counter()
        func validate() throws { full.add() }
        func validatePolling() throws { polling.add() }
        func close() { closes.add() }
    }
    private final class Listener: OwnedGatewaySettingsConsumerListener, Sendable {
        func start() throws {}
        func close() {}
        func closeAndWait() async {}
    }
    private final class Control: OwnedTransportSettingsControl, Sendable {
        func start() async throws {}
        func poll() async throws {}
        func close() async throws {}
    }
    /// Its poll waits until the host retires it, like a route that is stuck on the network.
    private final class StuckForeground: OwnedTransportSettingsForeground, Sendable {
        let polling = Flag(), retired = Flag()
        func start() async throws {}
        func poll() async throws {
            polling.set()
            while !retired.isSet { try? await Task.sleep(for: .milliseconds(2)) }
            throw Failed()
        }
        func retire() { retired.set() }
        func closeAndWait() async throws {}
    }
    private func until(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !predicate() {
            guard ContinuousClock.now < deadline else { throw Failed() }; try await Task.sleep(for: .milliseconds(2))
        }
    }

    func testLimitsLeaveTimeToCloseWithinTheMaximum() throws {
        XCTAssertEqual(ServiceAccountTrust.maximumNanoseconds, 5_000_000_000)
        XCTAssertLessThanOrEqual(ServiceAccountTrust.lifetimeNanoseconds + 1_000_000_000, ServiceAccountTrust.maximumNanoseconds)
        XCTAssertLessThan(ServiceAccountTrust.intervalNanoseconds, ServiceAccountTrust.lifetimeNanoseconds)
        let limits: [(UInt64, UInt64)] = [(0, 1), (2, 2), (3, 2), (1, ServiceAccountTrust.maximumNanoseconds)]
        for (interval, lifetime) in limits {
            XCTAssertThrowsError(try ServiceAccountTrust(intervalNanoseconds: interval, lifetimeNanoseconds: lifetime,
                check: { XCTFail("Invalid limits must not run a check") }, lost: {}))
        }
    }
    /// The account joins admin at every offset within a check cycle, with checks that take from no time to longer than
    /// the lifetime. A poll every 10 ms, also during a check, records when the service stops trusting the account.
    func testAnAdministratorIsNeverTrustedForFiveSeconds() throws {
        let step: UInt64 = 10, interval = ServiceAccountTrust.intervalNanoseconds / 1_000_000
        for duration: UInt64 in [0, 100, 1000, 2400, 2600, 6000] {
            for offset in stride(from: UInt64(0), through: interval + duration, by: 130) {
                let clock = Clock(), joined = Flag(), armed = Flag(), lost = Counter()
                let trust = Mutex<ServiceAccountTrust?>(nil), stopped = Mutex<UInt64?>(nil)
                let start = clock.now, change = start + offset * 1_000_000
                let tick: @Sendable () -> Void = {
                    clock.advance(milliseconds: step)
                    // macOS can show the change late. The limit still counts from the change itself.
                    if clock.now >= change + 800_000_000 { joined.set() }
                    guard let current = trust.withLock({ $0 }) else { return }
                    do { try current.require() } catch { stopped.withLock { if $0 == nil { $0 = clock.now } } }
                }
                let subject = try ServiceAccountTrust(now: { clock.now }, check: {
                    // The membership is read first, so a change during the rest of the check goes unseen until the next one.
                    let member = joined.isSet
                    if armed.isSet { for _ in 0..<(duration / step) { tick() } }
                    try DedicatedServiceAccount.rejectAdministrators(uid: 200) { _, name in name == "admin" && member }
                }, lost: { lost.add() })
                trust.withLock { $0 = subject }; armed.set()
                for _ in 0..<8 where stopped.withLock({ $0 }) == nil {
                    for _ in 0..<(interval / step) { tick() }
                    subject.refresh(); tick()
                }
                let end = try XCTUnwrap(stopped.withLock { $0 }, "duration \(duration), offset \(offset)")
                if end > change {
                    XCTAssertLessThan(end - change, ServiceAccountTrust.maximumNanoseconds, "duration \(duration), offset \(offset)")
                }
                XCTAssertEqual(lost.count, 1)
                XCTAssertThrowsError(try subject.require())
            }
        }
    }
    func testAFailedCheckEndsTrustAtOnceAndALaterSuccessCannotRestoreIt() throws {
        let clock = Clock(), fail = Mutex(false), checks = Counter(), lost = Counter()
        let trust = try ServiceAccountTrust(now: { clock.now }, check: {
            checks.add(); if fail.withLock({ $0 }) { throw Failed() }
        }, lost: { lost.add() })
        clock.advance(milliseconds: 2000); trust.refresh(); try trust.require()
        fail.withLock { $0 = true }; trust.refresh()
        XCTAssertThrowsError(try trust.require()); XCTAssertEqual(lost.count, 1)
        fail.withLock { $0 = false }; trust.refresh()
        XCTAssertThrowsError(try trust.require()); XCTAssertEqual(lost.count, 1); XCTAssertEqual(checks.count, 4)
    }
    func testASuccessfulCheckThatFinishesLateDoesNotExtendTrust() throws {
        let clock = Clock(), delay = Mutex<UInt64>(0), lost = Counter()
        let trust = try ServiceAccountTrust(now: { clock.now }, check: {
            clock.advance(milliseconds: delay.withLock { $0 })
        }, lost: { lost.add() })
        // Trust counts from the start of the check, so 1.5 s of checking uses 1.5 s of the next lifetime.
        clock.advance(milliseconds: 2000); delay.withLock { $0 = 1500 }; trust.refresh(); try trust.require()
        clock.advance(milliseconds: 2499); try trust.require()
        trust.refresh()
        XCTAssertThrowsError(try trust.require()); XCTAssertEqual(lost.count, 1)
    }
    func testAFailedOrLateFirstCheckNeverCreatesTrust() {
        let clock = Clock(), lost = Counter()
        XCTAssertThrowsError(try ServiceAccountTrust(now: { clock.now }, check: { throw Failed() }, lost: { lost.add() }))
        XCTAssertThrowsError(try ServiceAccountTrust(now: { clock.now }, check: { clock.advance(milliseconds: 4000) }, lost: { lost.add() }))
        XCTAssertEqual(lost.count, 0)
    }
    func testTheTimersKeepHealthyTrustAndExpireAHungCheck() async throws {
        let hang = Mutex(false), checks = Counter(), lost = Counter(), release = DispatchSemaphore(value: 0)
        let trust = try ServiceAccountTrust(intervalNanoseconds: 50_000_000, lifetimeNanoseconds: 2_000_000_000, check: {
            checks.add(); if hang.withLock({ $0 }) { release.wait() }
        }, lost: { lost.add() })
        defer { release.signal() }
        trust.start(); trust.start()
        try await until { checks.count >= 4 }
        try trust.require(); XCTAssertEqual(lost.count, 0)
        hang.withLock { $0 = true }
        // Nothing calls `require` here. Only the expiry timer can report the loss.
        try await until { lost.count == 1 }
        XCTAssertThrowsError(try trust.require()); XCTAssertEqual(lost.count, 1)
    }
    func testStopEndsTrustWithoutReportingALoss() throws {
        let lost = Counter(), trust = try ServiceAccountTrust(check: {}, lost: { lost.add() })
        trust.start(); trust.stop(); trust.stop(); trust.start(); trust.refresh()
        XCTAssertThrowsError(try trust.require()); XCTAssertEqual(lost.count, 0)
    }
    func testLostTrustClosesAHostWhosePollIsStuck() async throws {
        let foreground = StuckForeground(), lifetime = Activity(), fail = Mutex(false)
        let host = try TransportSettingsConsumerHost(control: Control(), lifetime: lifetime, makeForeground: { foreground })
        let trust = try ServiceAccountTrust(check: { if fail.withLock({ $0 }) { throw Failed() } },
            lost: { [weak host] in Task { try? await host?.close() } })
        try await host.start()
        let poll = Task { try await host.poll() }
        try await until { foreground.polling.isSet }
        fail.withLock { $0 = true }; trust.refresh()
        do { try await poll.value; XCTFail("The poll must fail") } catch {}
        try await until { lifetime.closes.count == 1 }
        do { try await host.poll(); XCTFail("A closed host cannot poll") } catch {}
    }
    func testAControlPollMakesNoCheckOnceTheForwarderRuns() async throws {
        let activity = Activity()
        let control = try TransportHostControl(listener: Listener(), activity: activity, makeForwarder: {
            try .init(verifyCurrent: {}, makeAttempt: { _ in
                .init(start: {}, poll: {}, close: {}, intervalMilliseconds: 10)
            })
        })
        try await control.start(); try await control.poll()
        let full = activity.full.count, polling = activity.polling.count
        for _ in 0..<5 { try await control.poll() }
        XCTAssertEqual(polling, 1); XCTAssertEqual(activity.full.count, full); XCTAssertEqual(activity.polling.count, polling)
        try await control.close()
    }
    func testForegroundRunsTheFullCheckToStartAndThePollingCheckToPoll() async throws {
        let full = Counter(), polling = Counter(), fail = Mutex(false)
        let runtime = TransportSettingsForegroundRuntime(operations: .init(startDirect: {}, startPairing: {},
            directState: { .noEligiblePhones }, updateRelay: { _ in }, retirePairing: {}, closePairing: {},
            closeRelay: {}, closeDirect: {}), verifyCurrent: { full.add() }, verifyPolling: {
                polling.add(); if fail.withLock({ $0 }) { throw Failed() }
            })
        try await runtime.start()
        let started = full.count; XCTAssertGreaterThan(started, 0); XCTAssertEqual(polling.count, 0)
        try await runtime.poll()
        XCTAssertEqual(full.count, started); XCTAssertGreaterThan(polling.count, 0)
        fail.withLock { $0 = true }
        do { try await runtime.poll(); XCTFail("Lost trust must stop the poll") } catch {}
        try await runtime.closeAndWait()
    }
    func testForwarderRunsTheFullCheckToConnectAndStopsWhenThePollingCheckFails() async throws {
        let full = Counter(), polls = Counter(), fail = Mutex(false)
        let runtime = try TransportPushRelayRuntime(verifyCurrent: { full.add() }, verifyPolling: {
            if fail.withLock({ $0 }) { throw Failed() }
        }, makeAttempt: { _ in .init(start: {}, poll: { polls.add() }, close: {}, intervalMilliseconds: 10) })
        try await runtime.start()
        let connected = full.count; XCTAssertGreaterThan(connected, 0)
        try await until { polls.count >= 3 }
        XCTAssertEqual(full.count, connected)
        fail.withLock { $0 = true }
        try await until { runtime.status == .failed }
        try await runtime.closeAndWait()
    }
}
