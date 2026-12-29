import AppKit
import RemozioCore
@testable import SetupPreviewSnapshots
import SwiftUI
import XCTest

@MainActor
final class SettingsTests: XCTestCase {
    private let address = "https://push-relay.example.com"
    private func relay(_ status: PushRelayControlReply.Status, unanswered: Bool = false) -> PushRelayDisplay {
        .init(reply: SampleModel.relayReply(status, endpoint: status == .notConfigured ? nil : address), unanswered: unanswered)
    }

    func testTheRelayRowNamesAWorkingRelayAndMarksOnlyProblems() {
        XCTAssertEqual(relay(.ready).summary, "push-relay.example.com")
        let calm: [PushRelayControlReply.Status] = [.notConfigured, .checking, .ready]
        let problems: [PushRelayControlReply.Status] = [.macNotAllowed, .relayMisconfigured, .clockRejected, .unreachable, .invalidURL, .requestRefused, .accessRefused]
        for status in calm { XCTAssertFalse(relay(status).needsAttention, "\(status)") }
        for status in problems {
            XCTAssertTrue(relay(status).needsAttention, "\(status)")
            XCTAssertNotNil(relay(status).status, "\(status)")
            XCTAssertFalse(relay(status).summary.isEmpty, "\(status)")
        }
        XCTAssertTrue(relay(.checking, unanswered: true).needsAttention)
        XCTAssertFalse(PushRelayDisplay(notSetUp: true).needsAttention)
    }

    func testTheSheetSaysProtectedOnlyWhenTheRelayConfirmsIt() {
        func display(_ status: PushRelayControlReply.Status, token: Bool = true, allowsPhones: Bool = false) -> PushRelayDisplay {
            .init(reply: SampleModel.relayReply(status, endpoint: address, token: token, allowsPhones: allowsPhones))
        }
        let ready = display(.ready, allowsPhones: true), waiting = display(.ready)
        XCTAssertNotEqual(ready.accessStatus, waiting.accessStatus)
        XCTAssertFalse(ready.waitsForAccess)
        XCTAssertTrue(waiting.waitsForAccess)
        XCTAssertTrue(display(.accessRefused).waitsForAccess)
        XCTAssertFalse(display(.ready, token: false).waitsForAccess, "Push alone needs no Access")
        XCTAssertNotEqual(display(.accessRefused).status, display(.accessRefused, token: false).status)
    }

    func testTheSheetShowsTheCommandWhileTheRelayDoesNotAllowThisMac() {
        XCTAssertNotNil(relay(.macNotAllowed).allowCommand)
        XCTAssertNotNil(relay(.checking, unanswered: true).allowCommand)
        XCTAssertNil(relay(.checking).allowCommand)
        XCTAssertNil(relay(.ready).allowCommand)
        XCTAssertNil(PushRelayDisplay(notSetUp: true).allowCommand)
    }

    func testOpenAtLoginSaysOnlyWhatTheSwitchCannotSay() {
        for state in [MacLoginItemState.enabled, .notRegistered] { XCTAssertNil(LoginItemDisplay(state: state).problem) }
        for state in [MacLoginItemState.requiresApproval, .notFound] { XCTAssertNotNil(LoginItemDisplay(state: state).problem) }
        XCTAssertNotNil(LoginItemDisplay(state: .notRegistered, failed: true).problem)
    }

    func testTheWholeWindowFitsWithoutScrollingInItsTallestState() {
        let window = Form {
            GeneralSettingsSection(showsMenuBarItem: .constant(true), login: .init(state: .requiresApproval), setLogin: { _ in }, openLoginItems: {})
            PresenceSettingsSection(display: .init(mode: .automatic, detail: "Remozio cannot tell if you are at this Mac. You can choose where requests go."), setMode: { _ in })
            PushRelaySettingsRow(display: relay(.unreachable), open: {})
            UninstallSettingsSection(terminate: { _ in })
        }.settingsWindow()
        let size = NSHostingView(rootView: window).fittingSize
        XCTAssertEqual(size.width, 480)
        XCTAssertGreaterThan(size.height, 300)
        // The smallest MacBook screen setting leaves about 600 points for a window.
        XCTAssertLessThan(size.height, 600)
    }
}
