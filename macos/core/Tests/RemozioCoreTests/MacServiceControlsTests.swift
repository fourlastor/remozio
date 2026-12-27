import Foundation
import XCTest
@testable import RemozioCore

@MainActor
final class MacServiceControlsTests: XCTestCase {
    private struct Failure: Error {}
    private typealias State = SetupServiceStatus.State

    private actor Driver: MacServiceDriver {
        var readings: [SetupServiceStatus.Observation]? = []
        var unreachable = false
        var off: Set<SetupServiceStatus.Service> = []
        var startResult: Result<Void, any Error> = .success(())
        func set(authority: State = .running(milliseconds: 3_600_000, lastExit: nil),
                 transport: State = .running(milliseconds: 3_600_000, lastExit: nil), gateway: State? = nil) {
            readings = [.init(service: .authority, state: authority), .init(service: .transport, state: transport)]
                + (gateway.map { [.init(service: .gateway, state: $0)] } ?? [])
        }
        func setBusy() { readings = nil }
        func setUnreachable() { unreachable = true }
        func turnOff(_ service: SetupServiceStatus.Service) { off = [service] }
        func failStart(_ error: any Error) { startResult = .failure(error) }
        private var holding = false
        private(set) var held = false
        /// The next reading gets no answer. It ends only when its task is cancelled.
        func holdNextReading() { holding = true; held = false }
        func services() async throws -> [SetupServiceStatus.Observation]? {
            if holding { holding = false; held = true; try await Task.sleep(for: .seconds(3600)) }
            if unreachable { throw Failure() }
            return readings
        }
        func turnedOff(_ service: SetupServiceStatus.Service) -> Bool { off.contains(service) }
        /// Like Setup, this loads what is missing and leaves the rest alone.
        func start() throws {
            try startResult.get()
            readings = readings?.map { $0.state == .notLoaded ? .init(service: $0.service, state: .starting) : $0 }
        }
    }

    private final class Clock { var now = ContinuousClock.now }
    private let clock = Clock()
    private let driver = Driver()
    private lazy var controls = MacServiceControls(driver: driver, now: { [clock] in clock.now })
    private let recent = State.running(milliseconds: 2000, lastExit: nil)

    /// Reads at least every 30 seconds, like the window while it is active.
    private func problem(after wait: Duration = .zero, answers: Bool = false) async -> MacServiceProblem? {
        var left = wait
        while left > .seconds(30) {
            clock.now += .seconds(30); left -= .seconds(30)
            await controls.refresh(authorityAnswers: answers)
        }
        clock.now += left
        await controls.refresh(authorityAnswers: answers)
        return controls.problem
    }
    /// A reading that waits for its answer.
    private func heldReading(answers: Bool) async -> Task<Void, Never> {
        await driver.holdNextReading()
        let reading = Task { await controls.refresh(authorityAnswers: answers) }
        while await !driver.held { await Task.yield() }
        return reading
    }

    func testAMissingServiceCanBeStartedUntilTheAuthorityAnswersAndTransportRuns() async {
        await driver.set(authority: .notLoaded, transport: .notLoaded)
        var found = await problem(); XCTAssertEqual(found, .notLoaded(startFailed: false))
        await controls.start()
        XCTAssertEqual(controls.problem, .starting)
        // The authority answers first. The start has not worked until transport runs too.
        found = await problem(answers: true); XCTAssertEqual(found, .starting)
        await driver.set(authority: recent, transport: recent)
        found = await problem(answers: true); XCTAssertNil(found)
    }

    func testACancelledPasswordChangesNothingAndAFailedStartSaysSo() async {
        await driver.set(transport: .notLoaded)
        _ = await problem()
        await driver.failStart(SetupAdministratorAuthorizationError.cancelled)
        await controls.start()
        XCTAssertEqual(controls.problem, .notLoaded(startFailed: false))
        await driver.failStart(Failure())
        await controls.start()
        var found = await problem(); XCTAssertEqual(found, .notLoaded(startFailed: true))
        // The reply was lost, but the services run.
        await driver.set()
        found = await problem(answers: true); XCTAssertNil(found)
        await driver.set(transport: .notLoaded)
        found = await problem(answers: true); XCTAssertEqual(found, .notLoaded(startFailed: false))
    }

    func testASlowStartIsNotAFailureBeforeTheLimit() async {
        let limit = MacServiceControls.startLimit
        for slow in [State.starting, recent, .running(milliseconds: 2000, lastExit: .code(75)), .stopped(lastExit: .code(75))] {
            controls = MacServiceControls(driver: driver, now: { [clock] in clock.now })
            await driver.set(authority: slow)
            var found = await problem(); XCTAssertEqual(found, .starting, "\(slow)")
            found = await problem(after: limit - .seconds(1)); XCTAssertEqual(found, .starting, "\(slow)")
        }
    }

    func testAServiceThatKeepsStoppingIsReportedWithItsLastExit() async {
        for service in [SetupServiceStatus.Service.authority, .transport] {
            controls = MacServiceControls(driver: driver, now: { [clock] in clock.now })
            // macOS starts it again between two readings.
            let states = [State.running(milliseconds: 900, lastExit: .code(78)), .stopped(lastExit: .code(78))]
            var found: MacServiceProblem?
            for (index, state) in (states + states + states + states).enumerated() {
                if service == .authority { await driver.set(authority: state) } else { await driver.set(transport: state) }
                found = await problem(after: index == 0 ? .zero : .seconds(10), answers: service == .transport)
            }
            XCTAssertEqual(found, .keepsStopping(.code(78)), "\(service)")
        }
    }

    func testAnAuthorityThatRunsWithoutAnsweringIsReportedAfterTheLimit() async {
        await driver.set()
        var found = await problem(); XCTAssertEqual(found, .starting, "A short disconnect is not a failure")
        found = await problem(after: MacServiceControls.startLimit); XCTAssertEqual(found, .notAnswering)
        found = await problem(answers: true); XCTAssertNil(found)
        found = await problem(); XCTAssertEqual(found, .starting, "An answer starts the time again")
    }

    func testTimeWithoutReadingsDoesNotCount() async {
        await driver.set()
        var found = await problem(); XCTAssertEqual(found, .starting)
        // The window was in the background, or the Mac slept.
        clock.now += .seconds(600)
        found = await problem(); XCTAssertEqual(found, .starting, "Nobody saw what happened in that time")
        found = await problem(after: MacServiceControls.startLimit); XCTAssertEqual(found, .notAnswering)
    }

    func testACancelledReadingChangesNothing() async {
        await driver.set(transport: .notLoaded)
        _ = await problem(answers: true)
        let reading = await heldReading(answers: true)
        reading.cancel(); await reading.value
        XCTAssertEqual(controls.problem, .notLoaded(startFailed: false))
    }

    func testAReadingThatFollowsACancelledOneIsNotSkipped() async {
        await driver.set(transport: .notLoaded)
        let old = await heldReading(answers: false)
        old.cancel()
        let found = await problem(answers: true); XCTAssertEqual(found, .notLoaded(startFailed: false))
    }

    func testAStartCannotFixAServiceThatIsTurnedOffOrBlocked() async {
        await driver.turnOff(.transport)
        await driver.set(transport: .notLoaded)
        var found = await problem(answers: true); XCTAssertEqual(found, .turnedOff)
        await controls.start()
        XCTAssertEqual(controls.problem, .turnedOff)
        await driver.set(authority: .notLoaded, transport: .conflicting)
        found = await problem(); XCTAssertEqual(found, .conflicting)
    }

    func testOnlyAKnownProblemIsReported() async {
        // The gateway has its own restore action.
        await driver.set(gateway: .notLoaded)
        var found = await problem(answers: true); XCTAssertNil(found)
        await driver.set(authority: .unknown, transport: .notLoaded)
        found = await problem(); XCTAssertEqual(found, .notLoaded(startFailed: false))
        // A busy Setup says nothing new. An unreachable one leaves nothing to rely on.
        await driver.setBusy()
        found = await problem(); XCTAssertEqual(found, .notLoaded(startFailed: false))
        found = await problem(answers: true); XCTAssertNil(found)
        await driver.set(authority: .notLoaded)
        _ = await problem()
        await driver.setUnreachable()
        found = await problem(); XCTAssertNil(found)
    }
}
