import Foundation
import Synchronization
import XCTest
@testable import RemozioCore

/// Owned listeners, activities and forwarder attempts. Native account, code and peer admission are separate checks.
final class TransportHostControlTests: XCTestCase, @unchecked Sendable {
    private struct Failed: Error {}
    private final class Listener: OwnedGatewaySettingsConsumerListener, Sendable {
        struct State { var starts = 0, closes = 0, joins = 0, failStart = false }
        let value = Mutex(State())
        func start() throws {
            let fail = value.withLock { $0.starts += 1; return $0.failStart }
            if fail { throw Failed() }
        }
        func close() { value.withLock { $0.closes += 1 } }
        func closeAndWait() async { close(); value.withLock { $0.joins += 1 } }
    }
    private final class Activity: OwnedReleaseActivity, Sendable {
        struct State { var closes = 0, invalid = false }
        let value = Mutex(State())
        func validate() throws { if value.withLock({ $0.invalid }) { throw JournalLeaseError.invalidated } }
        func close() { value.withLock { $0.closes += 1 } }
    }
    private final class Forwarders: Sendable {
        struct State {
            var made = 0, starts = 0, closes = 0, failStarts = 0, failFactory = 0
            var start: CheckedContinuation<Void, Never>?
        }
        let value = Mutex(State())
        let holdStart: Bool
        init(holdStart: Bool = false) { self.holdStart = holdStart }
        func make() throws -> TransportPushRelayRuntime {
            let fail = value.withLock { s in
                if s.failFactory > 0 { s.failFactory -= 1; return true }
                s.made += 1; return false
            }
            if fail { throw Failed() }
            return try .init(verifyCurrent: {}, makeAttempt: { [self] _ in
                .init(start: { [self] in
                    value.withLock { $0.starts += 1 }
                    if holdStart { await withCheckedContinuation { c in value.withLock { $0.start = c } } }
                    if value.withLock({ s in if s.failStarts > 0 { s.failStarts -= 1; return true }; return false }) {
                        throw PushRelayForwarderError.closed
                    }
                }, poll: {}, close: { [self] in value.withLock { $0.closes += 1 } }, intervalMilliseconds: 10)
            })
        }
        func finishStart() { value.withLock { s in let c = s.start; s.start = nil; return c }?.resume() }
    }
    private func until(_ predicate: () -> Bool) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(4))
        while !predicate() {
            guard ContinuousClock.now < deadline else { throw Failed() }; try await Task.sleep(for: .milliseconds(2))
        }
    }

    func testStartOpensTheListenerAndPollStartsOneForwarderForTheProcess() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders()
        let control = try TransportHostControl(listener: listener, activity: activity, makeForwarder: forwarders.make)
        do { try await control.poll(); XCTFail("Poll needs a started control") } catch {}
        try await control.start(); XCTAssertEqual(listener.value.withLock { $0.starts }, 1)
        do { try await control.start(); XCTFail("A control starts once") } catch {}
        try await control.poll(); try await control.poll()
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 1); XCTAssertEqual(forwarders.value.withLock { $0.starts }, 1)
        try await control.close(); try await control.close()
        XCTAssertEqual(listener.value.withLock { $0.joins }, 1); XCTAssertEqual(forwarders.value.withLock { $0.closes }, 1)
        XCTAssertEqual(activity.value.withLock { $0.closes }, 1)
        do { try await control.poll(); XCTFail("A closed control cannot poll") } catch {}
    }
    func testFailedHandshakeClosesTheForwarderAndStartsAFreshOneOnlyAfterTheDelay() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders()
        forwarders.value.withLock { $0.failStarts = 1 }
        let control = try TransportHostControl(listener: listener, activity: activity, retryMilliseconds: 100, makeForwarder: forwarders.make)
        try await control.start(); try await control.poll()
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 1); XCTAssertEqual(forwarders.value.withLock { $0.closes }, 1)
        try await control.poll(); XCTAssertEqual(forwarders.value.withLock { $0.made }, 1)
        try await Task.sleep(for: .milliseconds(150)); try await control.poll()
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 2); XCTAssertEqual(forwarders.value.withLock { $0.starts }, 2)
        XCTAssertEqual(listener.value.withLock { $0.closes }, 0)
        try await control.close(); XCTAssertEqual(forwarders.value.withLock { $0.closes }, 2)
    }
    func testFactoryFailureKeepsTheListenerAndRetries() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders()
        forwarders.value.withLock { $0.failFactory = 1 }
        let control = try TransportHostControl(listener: listener, activity: activity, retryMilliseconds: 100, makeForwarder: forwarders.make)
        try await control.start(); try await control.poll()
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 0); XCTAssertEqual(listener.value.withLock { $0.closes }, 0)
        try await Task.sleep(for: .milliseconds(150)); try await control.poll()
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 1)
        try await control.close()
    }
    func testListenerFailureClosesItAndStopsTheControl() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders()
        listener.value.withLock { $0.failStart = true }
        let control = try TransportHostControl(listener: listener, activity: activity, makeForwarder: forwarders.make)
        do { try await control.start(); XCTFail() } catch { XCTAssertTrue(error is Failed) }
        XCTAssertEqual(listener.value.withLock { $0.closes }, 1)
        do { try await control.poll(); XCTFail() } catch {}
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 0)
        try await control.close(); XCTAssertEqual(activity.value.withLock { $0.closes }, 1)
    }
    func testChangedReleaseStopsPollingBeforeAForwarderStarts() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders()
        let control = try TransportHostControl(listener: listener, activity: activity, makeForwarder: forwarders.make)
        try await control.start(); activity.value.withLock { $0.invalid = true }
        do { try await control.poll(); XCTFail() } catch { XCTAssertEqual(error as? JournalLeaseError, .invalidated) }
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 0)
        try await control.close()
    }
    func testCloseDuringHandshakeJoinsTheForwarderBeforeReleasingActivity() async throws {
        let listener = Listener(), activity = Activity(), forwarders = Forwarders(holdStart: true)
        let control = try TransportHostControl(listener: listener, activity: activity, makeForwarder: forwarders.make)
        try await control.start()
        let poll = Task { try await control.poll() }
        try await until { forwarders.value.withLock { $0.start != nil } }
        let closing = Task { try await control.close() }
        try await Task.sleep(for: .milliseconds(30))
        XCTAssertEqual(activity.value.withLock { $0.closes }, 0)
        forwarders.finishStart()
        try await closing.value
        do { try await poll.value; XCTFail("A retired handshake cannot report a started forwarder") } catch {}
        XCTAssertEqual(forwarders.value.withLock { $0.closes }, 1); XCTAssertEqual(activity.value.withLock { $0.closes }, 1)
        XCTAssertEqual(forwarders.value.withLock { $0.made }, 1)
    }
    func testInvalidRetryDelayIsRefused() throws {
        for n in [99, 60001] {
            XCTAssertThrowsError(try TransportHostControl(listener: Listener(), activity: Activity(), retryMilliseconds: n,
                makeForwarder: { XCTFail(); throw Failed() }))
        }
    }

    // MARK: Hello listener

    private final class HelloBuilder: GatewaySettingsConsumerEndpointBuilding, @unchecked Sendable {
        let binding: GatewaySettingsConsumerBinding
        init(binding: GatewaySettingsConsumerBinding) { self.binding = binding }
        func make(connection: NSXPCConnection, budget: AuthorityXPCWorkBudget,
                  onHandshake: @escaping @Sendable () -> Void,
                  onClose: @escaping @Sendable () -> Void) throws -> GatewaySettingsConsumerXPCEndpoint {
            let endpoint = GatewaySettingsConsumerXPCEndpoint(binding: binding, verify: {}, verifyCurrent: {}, budget: budget,
                onHandshake: onHandshake, invalidate: { [weak connection] in connection?.invalidate(); onClose() },
                execute: GatewaySettingsConsumerXPCEndpoint.refuseControl)
            connection.exportedInterface = NSXPCInterface(with: GatewaySettingsConsumerXPCProtocol.self)
            connection.exportedObject = endpoint
            connection.invalidationHandler = { [weak endpoint] in endpoint?.close() }
            return endpoint
        }
    }
    private func client(_ listener: NSXPCListener) -> NSXPCConnection {
        let connection = NSXPCConnection(listenerEndpoint: listener.endpoint)
        connection.remoteObjectInterface = NSXPCInterface(with: GatewaySettingsConsumerXPCProtocol.self)
        connection.activate(); return connection
    }
    private func hello(_ connection: NSXPCConnection) async -> (UInt64, Data?)? {
        await withCheckedContinuation { continuation in
            let once = Mutex(false)
            let finish: @Sendable ((UInt64, Data?)?) -> Void = { value in
                guard once.withLock({ let first = !$0; $0 = true; return first }) else { return }
                continuation.resume(returning: value)
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in finish(nil) }) as? GatewaySettingsConsumerXPCProtocol else {
                return finish(nil)
            }
            proxy.hello { version, bytes in finish((version, bytes)) }
        }
    }
    private func control(_ connection: NSXPCConnection, _ payload: Data) async -> Data? {
        await withCheckedContinuation { continuation in
            let once = Mutex(false)
            let finish: @Sendable (Data?) -> Void = { value in
                guard once.withLock({ let first = !$0; $0 = true; return first }) else { return }
                continuation.resume(returning: value)
            }
            guard let proxy = connection.remoteObjectProxyWithErrorHandler({ _ in finish(nil) }) as? GatewaySettingsConsumerXPCProtocol else {
                return finish(nil)
            }
            proxy.control(payload) { finish($0) }
        }
    }

    func testHelloReportsTheTransportBindingAndEveryControlRequestFails() async throws {
        let f = try GatewaySettingsConsumerControlFixture(), binding = try f.binding(role: .transport)
        let native = NSXPCListener.anonymous()
        let listener = try GatewaySettingsConsumerXPCListener(listener: native, builder: HelloBuilder(binding: binding), verifyCurrent: {})
        try listener.start()
        let connection = client(native); defer { connection.invalidate() }
        let answer = await hello(connection), reply = try XCTUnwrap(answer)
        XCTAssertEqual(reply.0, GatewaySettingsConsumerInterface.version)
        XCTAssertEqual(try GatewaySettingsConsumerBinding.decode(XCTUnwrap(reply.1)), binding)
        let request = try GatewaySettingsConsumerRequest(binding: binding, fence: f.fence, action: .quiesce,
            challenge: Data(repeating: 3, count: 32))
        let refused = await control(connection, try request.encoded)
        XCTAssertNil(refused)
        do {
            _ = try await GatewaySettingsConsumerXPCEndpoint.refuseControl(request)
            XCTFail("Transport has no control requests")
        } catch {
            XCTAssertEqual(error as? GatewaySettingsConsumerXPCEndpoint.TransportControlError, .refused,
                "A control request is refused as unsupported, not as a changed scope")
        }
        await listener.closeAndWait()
    }
    func testHelloListenerRefusesAPeerThatIsNotTheRootSetupController() async throws {
        let f = try GatewaySettingsConsumerControlFixture(), binding = try f.binding(role: .transport)
        let setup = try AuthorityCodeEntry(role: .setupController, teamID: "ABCDEFGHIJ", identifier: "dev.remozio.setup",
            installedGeneration: 4, minimumGeneration: 4, codeDirectoryHash: Data(repeating: 1, count: 20), active: true)
        let native = NSXPCListener.anonymous()
        let listener = try GatewaySettingsConsumerXPCListener(listener: native, builder: TransportHostHelloEndpointBuilder(
            setupCode: setup, binding: binding, requireNativeProcess: {}, verifyCurrent: {}), verifyCurrent: {})
        try listener.start()
        let connection = client(native); defer { connection.invalidate() }
        let reply = await hello(connection)
        XCTAssertTrue(reply == nil || reply?.1 == nil, "Only the signed setup controller running as root can see the binding")
        await listener.closeAndWait()
    }
}
