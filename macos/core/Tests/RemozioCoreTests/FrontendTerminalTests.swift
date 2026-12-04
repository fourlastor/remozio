import Darwin
import Foundation
import XCTest

final class FrontendTerminalTests: XCTestCase {
    private var directory: URL!, driver: URL!
    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent("remozio-frontend-terminal-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        driver = directory.appendingPathComponent("driver")
        let core = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let native = core.appendingPathComponent("Sources/RemozioMach")
        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "frontend-terminal", withExtension: "c", subdirectory: "Fixtures/command-process"))
        let wrapper = directory.appendingPathComponent("terminal-wrapper.c")
        try """
        #include <unistd.h>
        #include <termios.h>
        extern int fixture_fake_foreground;
        static pid_t checked_foreground(int descriptor) {
            return fixture_fake_foreground ? getpgrp() : tcgetpgrp(descriptor);
        }
        #define tcgetpgrp checked_foreground
        #include "\(native.appendingPathComponent("FrontendTerminal.c").path)"
        """.write(to: wrapper, atomically: false, encoding: .utf8)
        let compiler = Process(); compiler.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        compiler.arguments = ["clang", "-target", "arm64-apple-macos26.0", "-Wall", "-Wextra", "-Werror",
            "-I", native.appendingPathComponent("include").path, wrapper.path, fixture.path, native.appendingPathComponent("CommandStreamSource.c").path, "-o", driver.path]
        try compiler.run(); compiler.waitUntilExit()
        XCTAssertEqual(compiler.terminationStatus, 0)
        guard compiler.terminationStatus == 0 else { throw CocoaError(.executableNotLoadable) }
    }
    override func tearDownWithError() throws {
        if let directory { try FileManager.default.removeItem(at: directory) }
    }
    private func run(_ mode: String, injectSecondStopTimeout: Bool = false) throws {
        let process = Process(); process.executableURL = driver
        process.arguments = injectSecondStopTimeout ? [mode, "--inject-second-stop-timeout"] : [mode]
        let output = Pipe(); process.standardOutput = output
        try process.run(); process.waitUntilExit()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        let details = String(decoding: data, as: UTF8.self)
        let expectedFailure: Int32 = injectSecondStopTimeout ? 66 : 0
        XCTAssertEqual(process.terminationStatus, expectedFailure, details)
        let record = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(record["failure"] as? Int, Int(expectedFailure), details)
        XCTAssertEqual(record["phase"] as? String, injectSecondStopTimeout ? "secondStop" : "complete", details)
        XCTAssertEqual(record["errno"] as? Int, injectSecondStopTimeout ? Int(ETIMEDOUT) : 0, details)
        XCTAssertEqual(record["sessionOwnerReaped"] as? Bool, true, details)
        XCTAssertEqual(record["targetReaped"] as? Bool, true, details)
    }
    func testIndependentOwnerRestoresFreshSettingsAndPreservesUnreadInput() throws { try run("lifecycle") }
    func testDynamicTerminalAliasUsesAnIndependentPhysicalTerminalOwner() throws { try run("terminal-alias") }
    func testSecondStopTimeoutReportsPhaseAndReapsTarget() throws {
        try run("terminal-alias", injectSecondStopTimeout: true)
    }
    func testBackgroundResumeWaitsWithoutTakingForeground() throws { try run("background") }
    func testKernelRejectsForegroundLossDuringRawActivation() throws { try run("kernel-race") }
    func testIgnoredBlockedDefaultAndRestartingSignalsPreventRawMode() throws { try run("signal-guards") }
    func testReusedSourceDescriptorsCannotRedirectTheRetainedTerminal() throws { try run("source-reuse") }
    func testForkedCopyCannotChangeTheOriginalTerminal() throws { try run("fork-owner") }
}
