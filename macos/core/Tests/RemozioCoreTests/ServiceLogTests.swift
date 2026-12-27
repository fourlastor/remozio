import OSLog
import XCTest
@testable import RemozioCore

final class ServiceLogTests: XCTestCase {
    /// Reads the messages back from the system log. A private message would come back as "<private>" for another process,
    /// so this also checks the text format.
    func testEachServiceMessageReachesTheSystemLogInItsOwnCategory() throws {
        let store = try OSLogStore(scope: .currentProcessIdentifier), start = store.position(date: Date().addingTimeInterval(-1))
        let mark = UUID().uuidString
        for service in ServiceLog.Service.allCases {
            ServiceLog(service).notice("\(mark) started")
            ServiceLog(service).failure("\(mark) stopped")
        }
        let entries = try store.getEntries(at: start, matching: NSPredicate(format: "subsystem == %@", ServiceLog.subsystem))
            .compactMap { $0 as? OSLogEntryLog }.filter { $0.composedMessage.hasPrefix(mark) }
        for service in ServiceLog.Service.allCases {
            let own = entries.filter { $0.category == "service-\(service.rawValue)" }
            XCTAssertEqual(own.map(\.composedMessage), ["\(mark) started", "\(mark) stopped"])
            XCTAssertEqual(own.map(\.level), [.notice, .error])
            XCTAssertTrue(own.allSatisfy { $0.formatString.contains("public") })
        }
        XCTAssertEqual(entries.count, ServiceLog.Service.allCases.count * 2)
    }
}
