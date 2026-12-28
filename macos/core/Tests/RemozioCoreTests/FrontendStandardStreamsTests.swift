import Foundation
import XCTest

final class FrontendStandardStreamsTests: XCTestCase {
    /// Only a process with its own session can have a calling terminal, so a small program asks for each case.
    func testOnlyThreeStreamsOnTheCallingTerminalSelectTerminalMode() throws {
        XCTAssertEqual(try report([]), [
            "no-calling-terminal pipes", "all-terminal terminal", "input-from-nothing pipes", "output-to-file pipes",
            "output-to-pipe pipes", "errors-to-pipe pipes", "closed-output pipes", "all-pipes pipes", "another-terminal pipes"])
    }

    /// Without this, a private descriptor of the command line takes the free number and the command reads or writes it.
    func testClosedStreamsAreEmptyAndOpenOnesStay() throws {
        XCTAssertEqual(try report(["closed"]), ["closed-input empty", "closed-output discarded"])
        XCTAssertEqual(try report(["open"]), ["open-input unchanged"])
    }

    private func report(_ arguments: [String]) throws -> [String] {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("remozio-frontend-streams-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let core = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let native = core.appendingPathComponent("Sources/RemozioMach")
        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "frontend-standard-streams", withExtension: "c",
            subdirectory: "Fixtures/command-process"))
        let driver = directory.appendingPathComponent("driver")
        let compiler = Process(); compiler.executableURL = URL(fileURLWithPath: "/usr/bin/xcrun")
        compiler.arguments = ["clang", "-target", "arm64-apple-macos26.0", "-Wall", "-Wextra", "-Werror",
            "-I", native.appendingPathComponent("include").path, native.appendingPathComponent("FrontendTerminal.c").path,
            fixture.path, native.appendingPathComponent("CommandStreamSource.c").path, "-o", driver.path]
        try compiler.run(); compiler.waitUntilExit()
        guard compiler.terminationStatus == 0 else { throw CocoaError(.executableNotLoadable) }
        let process = Process(); process.executableURL = driver; process.arguments = arguments
        let output = Pipe(); process.standardOutput = output
        try process.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        XCTAssertEqual(process.terminationStatus, 0)
        return String(decoding: data, as: UTF8.self).split(separator: "\n").map(String.init)
    }
}
