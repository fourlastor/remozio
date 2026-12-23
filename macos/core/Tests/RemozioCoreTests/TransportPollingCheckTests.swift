import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

/// Which polling checks a Transport turn makes, and what a failed one stops. The host, control, foreground and forwarder
/// are the real ones and share one role lock. The routes, the channels and the content of the check are owned here.
final class TransportPollingCheckTests: XCTestCase, @unchecked Sendable {
    private struct Failed: Error {}
    private final class Flag: Sendable { let value = Mutex(false) }
    /// Counts polling checks and can make one of them fail. After that, only the retired role lock fails the others.
    private final class Checks: OwnedReleaseActivity, @unchecked Sendable {
        struct State { var polling = 0; var failAt: Int? }
        private let value = Mutex(State())
        private let rejects: Flag
        /// Only keeps the lock file in place.
        private let files: ServiceReleaseActivityFixture
        private let token: ServiceReleaseActivityToken
        init() throws {
            let files = try ServiceReleaseActivityFixture(), rejects = Flag()
            token = try files.open(polling: { if rejects.value.withLock({ $0 }) { throw Failed() } }).acquireShared()
            self.files = files; self.rejects = rejects
        }
        func validate() throws { try token.validate() }
        func validatePolling() throws {
            let fails = value.withLock { $0.polling += 1; return $0.polling == $0.failAt }
            guard fails else { return try token.validatePolling() }
            rejects.value.withLock { $0 = true }; defer { rejects.value.withLock { $0 = false } }
            try token.validatePolling()
        }
        func close() {}
        var count: Int { value.withLock { $0.polling } }
        func fail(after calls: Int) { value.withLock { $0.failAt = $0.polling + calls } }
    }
    private final class Listener: OwnedGatewaySettingsConsumerListener, Sendable {
        func start() throws {}
        func close() {}
        func closeAndWait() async {}
    }
    private final class Routes: Sendable {
        struct State {
            var direct = DirectHostState.noEligiblePhones
            var stateReads = 0, relayUpdates = 0, closes = 0, sends = 0, holdSend = false
            var send: CheckedContinuation<Void, Never>?
        }
        let value = Mutex(State())
        func foreground(_ checks: Checks) -> TransportSettingsForegroundRuntime {
            .init(operations: .init(startDirect: {}, startPairing: {},
                directState: { [self] in value.withLock { $0.stateReads += 1; return $0.direct } },
                updateRelay: { [self] _ in value.withLock { $0.relayUpdates += 1 } }, retirePairing: {}, closePairing: {},
                closeRelay: {}, closeDirect: { [self] in value.withLock { $0.closes += 1 } }),
                verifyCurrent: { try checks.validate() }, verifyPolling: { try checks.validatePolling() })
        }
        /// `polling` is separate, so that a test can count the host's turn alone.
        func forwarder(_ checks: Checks, polling: @escaping @Sendable () throws -> Void) throws -> TransportPushRelayRuntime {
            try .init(verifyCurrent: { try checks.validate() }, verifyPolling: polling, makeAttempt: { [self] _ in
                .init(start: {}, poll: { [self] in
                    value.withLock { $0.sends += 1 }
                    guard value.withLock({ $0.holdSend }) else { return }
                    await withCheckedContinuation { c in value.withLock { $0.send = c } }
                }, close: {}, intervalMilliseconds: 10)
            })
        }
        func finishSend() {
            value.withLock { s in s.holdSend = false; let c = s.send; s.send = nil; return c }?.resume()
        }
    }
    private func until(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !predicate() {
            guard ContinuousClock.now < deadline else { throw Failed() }; try await Task.sleep(for: .milliseconds(2))
        }
    }
    /// Returns after the first turn, when the foreground and the forwarder both run.
    private func runningHost(_ checks: Checks, _ routes: Routes) async throws -> TransportSettingsConsumerHost {
        let control = try TransportHostControl(listener: Listener(), activity: checks, makeForwarder: { try routes.forwarder(checks, polling: {}) })
        let host = try TransportSettingsConsumerHost(control: control, lifetime: checks, makeForeground: { routes.foreground(checks) })
        try await host.start(); try await host.poll()
        try await until { routes.value.withLock { $0.sends > 0 } }
        return host
    }

    func testAnIdleTurnMakesOneCheckAtItsStartAndOneBeforeTheRelayUpdate() async throws {
        let checks = try Checks(), routes = Routes(), host = try await runningHost(checks, routes)
        let before = checks.count, updates = routes.value.withLock { $0.relayUpdates }
        for _ in 0..<5 { try await host.poll(); try await Task.sleep(for: .milliseconds(5)) }
        XCTAssertEqual(checks.count, before + 10); XCTAssertEqual(routes.value.withLock { $0.relayUpdates }, updates + 5)
        try await host.close()
    }
    func testAFailedCheckAtTheStartStopsTheTurnBeforeTheForeground() async throws {
        let checks = try Checks(), routes = Routes(), host = try await runningHost(checks, routes)
        let before = routes.value.withLock { $0 }; checks.fail(after: 1)
        do { try await host.poll(); XCTFail("The turn must fail") } catch { XCTAssertTrue(error is Failed) }
        XCTAssertEqual(routes.value.withLock { $0.stateReads }, before.stateReads)
        XCTAssertEqual(routes.value.withLock { $0.relayUpdates }, before.relayUpdates)
        try await host.close()
    }
    func testAFailedCheckBeforeTheRelayUpdateSkipsItAndStopsTheHostInTheSameTurn() async throws {
        let checks = try Checks(), routes = Routes(), host = try await runningHost(checks, routes)
        let before = routes.value.withLock { $0 }; checks.fail(after: 2)
        do { try await host.poll(); XCTFail("The turn must fail") } catch { XCTAssertEqual(error as? JournalLeaseError, .invalidated) }
        XCTAssertEqual(routes.value.withLock { $0.stateReads }, before.stateReads + 1)
        XCTAssertEqual(routes.value.withLock { $0.relayUpdates }, before.relayUpdates)
        XCTAssertEqual(routes.value.withLock { $0.closes }, 1)
        try await host.close()
    }
    func testAForegroundErrorEndsTheTurnWithACheck() async throws {
        let checks = try Checks(), routes = Routes(), host = try await runningHost(checks, routes)
        let before = checks.count; routes.value.withLock { $0.direct = .authorityUnavailable }
        try await host.poll()
        XCTAssertEqual(checks.count, before + 3); XCTAssertEqual(routes.value.withLock { $0.closes }, 1)
        try await host.close()
    }
    /// The forwarder can wait longer than a host turn. Both use one role lock, so a failure that the host notices stops it.
    func testAFailedHostCheckStopsTheForwarderBeforeItsNextRound() async throws {
        let checks = try Checks(), routes = Routes(); routes.value.withLock { $0.holdSend = true }
        defer { routes.finishSend() }
        let control = try TransportHostControl(listener: Listener(), activity: checks, makeForwarder: { throw Failed() })
        let host = try TransportSettingsConsumerHost(control: control, lifetime: checks, makeForeground: { routes.foreground(checks) })
        let forwarder = try routes.forwarder(checks, polling: { try checks.validatePolling() })
        try await host.start(); try await forwarder.start()
        try await until { routes.value.withLock { $0.send != nil } }
        checks.fail(after: 1)
        do { try await host.poll(); XCTFail("The turn must fail") } catch { XCTAssertTrue(error is Failed) }
        routes.finishSend(); try await until { forwarder.status == .failed }
        XCTAssertEqual(routes.value.withLock { $0.sends }, 1)
        try await forwarder.closeAndWait(); try await host.close()
    }
    func testControlChecksBeforeEachForwarderItMakesAndNotWhileItWaits() async throws {
        let checks = try Checks(), made = Mutex(0)
        let control = try TransportHostControl(listener: Listener(), activity: checks, retryMilliseconds: 200, makeForwarder: {
            made.withLock { $0 += 1 }; throw Failed()
        })
        try await control.start(); try await control.poll(); try await control.poll()
        XCTAssertEqual(checks.count, 1); XCTAssertEqual(made.withLock { $0 }, 1)
        try await Task.sleep(for: .milliseconds(250)); try await control.poll()
        XCTAssertEqual(checks.count, 2); XCTAssertEqual(made.withLock { $0 }, 2)
        checks.fail(after: 1); try await Task.sleep(for: .milliseconds(250))
        do { try await control.poll(); XCTFail("The poll must fail") } catch { XCTAssertTrue(error is Failed) }
        XCTAssertEqual(made.withLock { $0 }, 2)
        try await control.close()
    }
}
