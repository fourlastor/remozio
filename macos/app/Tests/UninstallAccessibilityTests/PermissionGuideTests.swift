import SwiftUI
@testable import SetupPreviewSnapshots
import XCTest

@MainActor
final class PermissionGuideTests: XCTestCase {
    private let screen = CGRect(x: 0, y: 0, width: 1500, height: 900)
    private let card = CGSize(width: 344, height: 300)

    func testThePanelStandsBesideSystemSettings() {
        let left = CGRect(x: 100, y: 200, width: 720, height: 600)
        XCTAssertEqual(PermissionGuide.frame(card, beside: left, in: screen), CGRect(x: 820, y: 350, width: 344, height: 300))
        let right = CGRect(x: 700, y: 200, width: 720, height: 600)
        XCTAssertEqual(PermissionGuide.frame(card, beside: right, in: screen).maxX, right.minX)
    }

    func testThePanelStaysOnTheScreen() {
        // Almost as wide as the screen: only the sidebar is covered.
        let wide = CGRect(x: 100, y: 0, width: 1300, height: 900)
        XCTAssertEqual(PermissionGuide.frame(card, beside: wide, in: screen).minX, wide.minX)
        for y in [-500.0, 0, 800] {
            let frame = PermissionGuide.frame(card, beside: CGRect(x: 100, y: y, width: 720, height: 600), in: screen)
            XCTAssertTrue(screen.contains(frame), "\(y)")
        }
        // A second screen can be left of the first one.
        let second = CGRect(x: -1500, y: 0, width: 1500, height: 900)
        XCTAssertTrue(second.contains(PermissionGuide.frame(card, beside: CGRect(x: -800, y: 100, width: 720, height: 600), in: second)))
    }

    func testEveryGuideFitsBesideTheWindow() {
        for permission in MacPermission.allCases {
            let size = NSHostingView(rootView: PermissionGuideCard(permission: permission, allowed: false, close: {})).fittingSize
            XCTAssertEqual(size.width, 344)
            XCTAssertLessThan(size.height, 480, "\(permission)")
        }
    }
}
