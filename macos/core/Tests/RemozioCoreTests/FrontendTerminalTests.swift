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
    private struct TargetSetupFailure: Decodable, Equatable {
        let status: Int32
        let phase: String
        let errno: Int32
    }

    private struct FixtureReport: Decodable {
        let failure: Int32
        let phase: String
        let errno: Int32
        let sessionOwnerReaped: Bool
        let targetReaped: Bool
        let targetSetupFailure: TargetSetupFailure?
    }

    private func run(_ mode: String, injection: String? = nil, expectedStatus: Int32 = 0,
                     expectedPhase: String = "complete", expectedErrno: Int32 = 0,
                     expectedTargetFailure: TargetSetupFailure? = nil) throws {
        let process = Process(); process.executableURL = driver
        process.arguments = [mode] + (injection.map { [$0] } ?? [])
        let output = Pipe(); process.standardOutput = output
        try process.run(); process.waitUntilExit()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        let details = String(decoding: data, as: UTF8.self)
        let expectedFailure: Int32 = expectedTargetFailure?.status ?? expectedStatus
        XCTAssertEqual(process.terminationStatus, expectedFailure, details)
        let report = try JSONDecoder().decode(FixtureReport.self, from: data)
        XCTAssertEqual(report.failure, expectedFailure, details)
        XCTAssertEqual(report.phase, expectedPhase, details)
        XCTAssertEqual(report.errno, expectedErrno, details)
        XCTAssertTrue(report.sessionOwnerReaped, details)
        XCTAssertTrue(report.targetReaped, details)
        XCTAssertEqual(report.targetSetupFailure, expectedTargetFailure, details)
    }
    func testIndependentOwnerRestoresFreshSettingsAndPreservesUnreadInput() throws { try run("lifecycle") }
    func testDynamicTerminalAliasUsesAnIndependentPhysicalTerminalOwner() throws { try run("terminal-alias") }
    func testSecondStopTimeoutReportsPhaseAndReapsTarget() throws {
        try run("terminal-alias", injection: "--inject-second-stop-timeout", expectedStatus: 66,
                expectedPhase: "secondStop", expectedErrno: ETIMEDOUT)
    }
    func testTargetSetpgidFailureReportsStatusPhaseAndErrno() throws {
        try run("terminal-alias", injection: "--fail-target-setpgid", expectedPhase: "firstStop",
                expectedTargetFailure: TargetSetupFailure(status: 30, phase: "targetSetpgid", errno: EPERM))
    }
    func testTargetSigactionFailureReportsStatusPhaseAndErrno() throws {
        try run("terminal-alias", injection: "--fail-target-sigaction", expectedPhase: "firstStop",
                expectedTargetFailure: TargetSetupFailure(status: 29, phase: "targetSigaction", errno: EINVAL))
    }
    func testBackgroundResumeWaitsWithoutTakingForeground() throws { try run("background") }
    func testKernelRejectsForegroundLossDuringRawActivation() throws { try run("kernel-race") }
    func testIgnoredBlockedDefaultAndRestartingSignalsPreventRawMode() throws { try run("signal-guards") }
    func testReusedSourceDescriptorsCannotRedirectTheRetainedTerminal() throws { try run("source-reuse") }
    func testForkedCopyCannotChangeTheOriginalTerminal() throws { try run("fork-owner") }
}
