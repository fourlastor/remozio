import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UninstallFinalizerJobAbsenceTests: XCTestCase {
    private let setup = AdministrativeSetupConfiguration.serviceName
    private let gateway = "dev.remozio.account.0123456789abcdef0123456789abcdef.gateway"
    private let otherGateway = "dev.remozio.account.abcdef0123456789abcdef0123456789.gateway"

    func testCompleteSystemAndDirectoryObservationsAcceptAbsentScope() throws {
        try verify(snapshot(["com.apple.fixture.one", "com.apple.fixture.two"]), entries: ["com.apple.fixture.plist"])
    }

    func testSealedSetupRegistrationBlocksRetirement() throws {
        XCTAssertThrowsError(try verify(snapshot([setup]))) {
            XCTAssertEqual($0 as? JournalLeaseError, .busy)
        }
    }

    func testSealedAccountJobAndGatewaySetupJobWithoutPlistsBlockRetirement() throws {
        let journalSetup = try GatewayJournalSetupAddress.serviceName(accountID: Data(repeating: 1, count: 16),
            intentID: Data(repeating: 2, count: 16))
        for label in [gateway, journalSetup] {
            XCTAssertThrowsError(try verify(snapshot([label]), entries: [], sealedLabels: [gateway, journalSetup])) {
                XCTAssertEqual($0 as? JournalLeaseError, .busy)
            }
        }
    }

    func testUnsealedNamespaceJobWithoutPlistBlocksRetirement() throws {
        XCTAssertThrowsError(try verify(snapshot([otherGateway]), entries: [])) {
            XCTAssertEqual($0 as? JournalLeaseError, .busy)
        }
    }

    func testSealedAndUnsealedPlistsBlockEvenWithNoLoadedJobs() throws {
        for filename in [setup + ".plist", gateway + ".plist", otherGateway + ".plist", otherGateway.uppercased() + ".PLIST"] {
            XCTAssertThrowsError(try verify(snapshot([]), entries: [filename])) {
                XCTAssertEqual($0 as? UninstallPreviewError, .unrecognizedJob)
            }
        }
    }

    func testPartialOrMalformedSystemObservationCannotProveAbsence() throws {
        let valid = snapshot(["com.apple.fixture"])
        for malformed in [String(valid.dropLast(2)), snapshot([], count: 1), snapshot(["same", "same"]),
                          valid.replacingOccurrences(of: "\tservices", with: "\tother"),
                          valid.replacingOccurrences(of: "system = {", with: "user/501 = {"),
                          valid.replacingOccurrences(of: "\t\t0", with: "\t\t?"), valid + "trailing\n"] {
            XCTAssertThrowsError(try verify(malformed))
        }
    }

    func testStatusMarkersAreAcceptedAndDoNotHideAJob() throws {
        for status in ["(pe)", "(jt)", "-9", "78"] {
            let marked = { (label: String) in
                self.snapshot([label]).replacingOccurrences(of: "\t\t0\t-\t", with: "\t\t       0   \(status) \t")
            }
            try verify(marked("com.apple.fixture"))
            XCTAssertThrowsError(try verify(marked(gateway))) {
                XCTAssertEqual($0 as? JournalLeaseError, .busy)
            }
        }
    }

    func testUnknownStatusTextCannotProveAbsence() throws {
        for status in ["pe", "(pe", "(p)", "(PE)", "(p1)", "()", "(pending)"] {
            let output = snapshot(["com.apple.fixture"]).replacingOccurrences(of: "\t-\t", with: "\t\(status)\t")
            XCTAssertThrowsError(try verify(output), status)
        }
    }

    /// The fixtures above are invented. This reads the list that the current macOS version prints.
    func testTheListFromThisMacIsReadable() throws {
        do {
            try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: [], system: {
                try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", "system"],
                    maximumOutputBytes: BoundedNativeCommand.maximumLaunchdSystemBytes)
            }, directoryEntries: { [] })
        } catch JournalLeaseError.busy {
            // Remozio is installed on this Mac. The list was read.
        }
    }

    func testCommandAndDirectoryObservationFailuresCannotProveAbsence() throws {
        XCTAssertThrowsError(try verify(snapshot([]), exitCode: 1))
        XCTAssertThrowsError(try verify(snapshot([]), stderr: "unexpected output\n"))
        XCTAssertThrowsError(try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: [setup], system: {
            throw BoundedNativeCommand.Failure.outputLimit
        }, directoryEntries: {
            XCTFail("The directory must not substitute for the system observation")
            return []
        }))
        XCTAssertThrowsError(try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: [setup], system: {
            .init(exitCode: 0, output: Data(snapshot([]).utf8), errorOutput: Data())
        }, directoryEntries: {
            throw JournalLeaseError.identityChanged
        }))
    }

    func testDirectoryObservationUsesAFreshStreamEachTime() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let descriptor = open(directory.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(descriptor, 0)
        guard descriptor >= 0 else { return }
        defer { close(descriptor) }
        let first = gateway + ".plist"
        let second = otherGateway + ".plist"
        try Data().write(to: directory.appendingPathComponent(first))
        XCTAssertEqual(try UninstallFinalizerJobAbsence.readDirectory(descriptor), [first])
        try Data().write(to: directory.appendingPathComponent(second))
        XCTAssertEqual(Set(try UninstallFinalizerJobAbsence.readDirectory(descriptor)), [first, second])
    }

    private func snapshot(_ labels: [String], count: Int? = nil) -> String {
        let rows = labels.map { "\t\t0\t-\t\($0)\n" }.joined()
        return "system = {\n\tservice count = \(count ?? labels.count)\n\tservices = {\n" + rows + "\t}\n}\n"
    }

    private func verify(_ output: String, entries: [String] = [], sealedLabels: Set<String>? = nil,
                        exitCode: Int32 = 0, stderr: String = "") throws {
        try UninstallFinalizerJobAbsence.requireAbsent(sealedLabels: sealedLabels ?? [setup, gateway], system: {
            .init(exitCode: exitCode, output: Data(output.utf8), errorOutput: Data(stderr.utf8))
        }, directoryEntries: { entries })
    }
}
