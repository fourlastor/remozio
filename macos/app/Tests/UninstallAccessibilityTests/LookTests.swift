import AppKit
import RemozioCore
@testable import SetupPreviewSnapshots
import XCTest

@MainActor
final class LookTests: XCTestCase {
    private let states: [MainWindowState] = [.checking, .needsInstallation, .needsReinstallation, .needsSetup, .settingUp, .setupFailed, .setupUnfinished,
        .needsSystemApproval, .setupUnavailable, .notRunning,
        .services(.conflicting), .services(.turnedOff), .services(.notLoaded(startFailed: false)), .services(.notLoaded(startFailed: true)),
        .services(.keepsStopping(.code(78))), .services(.keepsStopping(nil)), .services(.notAnswering), .services(.starting),
        .checkingPhones, .phonesUnavailable, .noPhone, .needsNewPairing,
        .ready(phones: 1, name: "Pixel 11 Pro"), .ready(phones: 1), .ready(phones: 2), .readyOnThisMac]

    func testOnlyAWorkingMacSaysReady() {
        for state in states {
            let ready = switch state { case .ready, .readyOnThisMac: true; default: false }
            XCTAssertEqual(state.title == "Ready", ready, state.title)
        }
    }

    func testEveryStateSaysWhatItMeansUnlessItIsStillWorking() {
        for state in states { XCTAssertEqual(state.detail == nil, state.working, state.title) }
    }

    func testTheMenuBarShowsAndSaysThatRemozioDoesNotRun() throws {
        let running = Look.menuBarImage(available: true), stopped = Look.menuBarImage(available: false)
        XCTAssertTrue(running.isTemplate && stopped.isTemplate)
        XCTAssertNotEqual(running.accessibilityDescription, stopped.accessibilityDescription)
        XCTAssertLessThan(try ink(stopped), try ink(running) * 0.8)
        XCTAssertGreaterThan(try ink(stopped), 0)
    }

    func testTheMainButtonIsReadableInBothAppearances() throws {
        for name in [NSAppearance.Name.aqua, .darkAqua] {
            let appearance = try XCTUnwrap(NSAppearance(named: name))
            var ratio = 0.0
            appearance.performAsCurrentDrawingAppearance {
                let pair = [Look.accent, Look.onAccent].map { luminance(NSColor($0).usingColorSpace(.sRGB)!) }.sorted()
                ratio = (pair[1] + 0.05) / (pair[0] + 0.05)
            }
            XCTAssertGreaterThanOrEqual(ratio, 4.5, name.rawValue)
        }
    }

    private func luminance(_ color: NSColor) -> Double {
        let parts = [color.redComponent, color.greenComponent, color.blueComponent].map { value -> Double in
            value <= 0.04045 ? value / 12.92 : pow((value + 0.055) / 1.055, 2.4)
        }
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]
    }

    private func ink(_ image: NSImage) throws -> Double {
        let bitmap = try XCTUnwrap(NSBitmapImageRep(data: XCTUnwrap(image.tiffRepresentation)))
        var total = 0.0
        for x in 0..<bitmap.pixelsWide { for y in 0..<bitmap.pixelsHigh { total += Double(bitmap.colorAt(x: x, y: y)?.alphaComponent ?? 0) } }
        return total / Double(bitmap.pixelsWide * bitmap.pixelsHigh)
    }
}
