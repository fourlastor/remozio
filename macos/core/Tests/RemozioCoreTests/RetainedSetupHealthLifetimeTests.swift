import Synchronization
import XCTest
@testable import RemozioCore

final class RetainedSetupHealthLifetimeTests: XCTestCase {
    func testIdleRetiresFiveMinutesAfterTheListenerIsReady() {
        let start = ContinuousClock.now
        let ready = start.advanced(by: .seconds(2))
        let clock = Mutex(ready)
        let lifetime = RetainedSetupHealthLifetime(processStarted: start, now: { clock.withLock { $0 } })
        XCTAssertFalse(lifetime.shouldRetire())
        lifetime.listenerReady()
        clock.withLock { $0 = ready.advanced(by: .seconds(299)) }
        XCTAssertFalse(lifetime.shouldRetire())
        lifetime.listenerReady()
        clock.withLock { $0 = ready.advanced(by: .seconds(300)) }
        XCTAssertTrue(lifetime.shouldRetire())
    }

    func testCompletedAndDrainedSessionWaitsForTheMinimumProcessLifetime() {
        let start = ContinuousClock.now
        let clock = Mutex(start)
        let lifetime = RetainedSetupHealthLifetime(processStarted: start, now: { clock.withLock { $0 } })
        lifetime.listenerReady()
        lifetime.retireAfterCompletedSession()
        clock.withLock { $0 = start.advanced(by: .seconds(14)) }
        XCTAssertFalse(lifetime.shouldRetire())
        clock.withLock { $0 = start.advanced(by: .seconds(15)) }
        XCTAssertTrue(lifetime.shouldRetire())
    }
}
