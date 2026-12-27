import AppKit
import ApplicationServices
import Security
import SwiftUI
import Synchronization
import XCTest
@testable import RemozioCore
@testable import SetupPreviewSnapshots

final class UninstallAccessibilityTests: XCTestCase {
    private final class FakeSetup: MacSetupRecoveryChannelDriver, Sendable {
        enum Call: Equatable { case status, begin, advance }

        private let calls = Mutex<[Call]>([])
        private let inactive: Data
        private let unavailable: Data
        static let authorization = Data(repeating: 3, count: MemoryLayout<AuthorizationExternalForm>.size)

        init() throws {
            inactive = try SetupUninstallWire.status(.inactive)
            unavailable = SetupUninstallWire.failure(.unavailable)
        }

        var observed: [Call] { calls.withLock { $0 } }

        func activate(onClose: @escaping @Sendable () -> Void) {}
        func peer() throws -> XPCPeerCredentials { .init(processID: 45, userID: 0, auditSessionID: 55) }
        func close() {}

        func send(_ call: MacSetupRecoveryCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            guard case .uninstall(let operation) = call else { reply(.failed); return }
            switch operation {
            case .status:
                calls.withLock { $0.append(.status) }
                reply(.progress(inactive))
            case .begin(let authorization):
                XCTAssertEqual(authorization, Self.authorization)
                calls.withLock { $0.append(.begin) }
                reply(.progress(unavailable))
            case .advance:
                calls.withLock { $0.append(.advance) }
                reply(.failed)
            }
        }
    }

    @MainActor func testSettingsPressChecksStatusAndOnlySheetPressSendsBegin() async throws {
        NSApplication.shared.finishLaunching()
        let setup = try FakeSetup()
        let view = Form {
            UninstallSettingsSection(makeControls: {
                MacUninstallControls(openChannel: { MacSetupRecoveryChannel(lane: .uninstall, driver: setup) },
                    makeAuthorization: { .init(prepare: {}, readForm: { FakeSetup.authorization }, close: {}) })
            }, terminate: { _ in XCTFail("The fixture must never complete removal") })
        }.formStyle(.grouped).frame(width: 500, height: 300)
        let window = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 500, height: 300),
            styleMask: [.titled], backing: .buffered, defer: false)
        window.title = Self.windowTitle
        window.isReleasedWhenClosed = false
        let host = NSHostingView(rootView: view)
        host.frame = NSRect(x: 0, y: 0, width: 500, height: 300)
        window.contentView = host
        window.makeKeyAndOrderFront(nil)
        host.layoutSubtreeIfNeeded()
        host.displayIfNeeded()
        defer {
            if let sheet = window.attachedSheet { window.endSheet(sheet) }
            window.close()
        }

        try await Self.press("uninstall.settings.open", inSheet: false)
        _ = try await eventually("initial Status request") {
            setup.observed.isEmpty ? nil : setup.observed
        }
        let initialCalls = setup.observed
        XCTAssertTrue(initialCalls.allSatisfy { $0 == .status })

        try await Self.press("uninstall.sheet.confirm", inSheet: true)
        let observed = try await eventually("Begin request") {
            setup.observed.contains(.begin) ? setup.observed : nil
        }
        XCTAssertEqual(observed, initialCalls + [.status, .status, .begin])
    }

    private static let windowTitle = "Remozio Uninstall Fixture"

    private enum AccessibilityFailure: Error {
        case missingButton(String)
        case pressFailed(String, Int32)
    }

    @MainActor private static func press(_ identifier: String, inSheet: Bool) async throws {
        let application = AXUIElementCreateApplication(getpid())
        AXUIElementSetMessagingTimeout(application, 2)
        let deadline = ContinuousClock.now + .seconds(5)
        repeat {
            let windows = attribute(kAXWindowsAttribute, of: application) as? [AXUIElement] ?? []
            if let window = windows.first(where: { attribute(kAXTitleAttribute, of: $0) as? String == windowTitle }),
               let button = button(identifier, in: window, requireSheet: inSheet, depth: 0),
               attribute(kAXEnabledAttribute, of: button) as? Bool == true {
                let result = AXUIElementPerformAction(button, kAXPressAction as CFString)
                guard result == .success else { throw AccessibilityFailure.pressFailed(identifier, result.rawValue) }
                return
            }
            try await Task.sleep(for: .milliseconds(20))
        } while ContinuousClock.now < deadline
        throw AccessibilityFailure.missingButton(identifier)
    }

    private static func attribute(_ name: String, of element: AXUIElement) -> CFTypeRef? {
        var value: CFTypeRef?
        guard AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success else { return nil }
        return value
    }

    private static func button(_ identifier: String, in element: AXUIElement, requireSheet: Bool, depth: Int) -> AXUIElement? {
        guard depth < 16 else { return nil }
        let role = attribute(kAXRoleAttribute, of: element) as? String
        if !requireSheet, role == kAXButtonRole, attribute(kAXIdentifierAttribute, of: element) as? String == identifier {
            return element
        }
        let children = attribute(kAXChildrenAttribute, of: element) as? [AXUIElement] ?? []
        for child in children {
            if let found = button(identifier, in: child, requireSheet: requireSheet && role != kAXSheetRole, depth: depth + 1) {
                return found
            }
        }
        return nil
    }

    @MainActor private func eventually<T>(_ description: String, _ read: () -> T?) async throws -> T {
        let deadline = ContinuousClock.now + .seconds(5)
        repeat {
            if let value = read() { return value }
            try await Task.sleep(for: .milliseconds(20))
        } while ContinuousClock.now < deadline
        return try XCTUnwrap(read(), "Timed out waiting for \(description)")
    }
}
