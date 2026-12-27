import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class SetupServiceStatusTests: XCTestCase {
    private struct Interrupted: Error {}

    /// A completed setup in real owned storage, with a synthetic launchd.
    private final class Harness {
        let f: RuntimeActivationFixture
        var onRegister: (() -> Void)?
        private(set) var inspections = 0
        private(set) var starts: [String] = []
        var unreadable: String?
        var loaded: [String: SetupServiceStatus.State] = [:]
        var identities: [uid_t: LocalAccountIdentity]
        private(set) var owner: SetupAccountOwner!
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)

        init() throws {
            guard getuid() > 0, getuid() == geteuid() else { throw XCTSkip("Owned SQLite and synthetic launchd only") }
            f = try .init(); try f.machine.close()
            identities = [f.f.identity.uid: f.f.identity]
            owner = try .init(openMachine: { [f] in try f.f.open() }, expectedReleaseDigest: f.f.release,
                resume: { _, _ in throw Interrupted() }, accountCodePolicy: f.f.policy,
                lookupAccount: { [unowned self] uid in
                    guard let identity = identities[uid] else { throw AdministrativeSetupError.wrongAccount }
                    return identity
                },
                activationOperations: .init(prepare: { _, _, _, _, _, _ in }, validate: { _, _, _, _, _, _ in },
                    register: { [unowned self] job, verifyCurrent, verifyBoundary in
                        let label = job.declaration.label
                        try RuntimeJobRegistration.reconcile(verifyCurrent: verifyCurrent,
                            inspect: { self.loaded[label] == nil ? .absent : .matching },
                            bootstrap: {
                                self.starts.append(label)
                                self.loaded[label] = .running(milliseconds: 5000, lastExit: nil)
                            }, verifyBoundary: verifyBoundary)
                        onRegister?()
                    }, didStage: { _ in }),
                inspectService: { [unowned self] job in
                    inspections += 1
                    if job.declaration.label == unreadable { throw Interrupted() }
                    // Setup work must be able to take the writer while launchd answers.
                    try f.f.open().close()
                    return loaded[job.declaration.label] ?? .notLoaded
                })
        }
        deinit { try? owner?.close() }

        func completeSetup() throws {
            let before = try XCTUnwrap(owner.activationProgress(callerUID: getuid()))
            XCTAssertTrue(try owner.resumeActivation(callerUID: getuid(), expected: before).jobsRegistered)
        }
    }

    func testAServiceMissingAfterCompletedSetupIsReportedAsNotLoaded() throws {
        let h = try Harness()
        try h.completeSetup()
        h.loaded[h.f.plan.transportJob.declaration.label] = nil
        XCTAssertEqual(h.owner.serviceStatus(authenticatedPeer: h.peer), [
            .init(service: .authority, state: .running(milliseconds: 5000, lastExit: nil)),
            .init(service: .transport, state: .notLoaded),
        ])
    }

    func testRestoreAfterCompletedSetupLoadsOnlyTheMissingService() throws {
        let h = try Harness()
        try h.completeSetup()
        let transport = h.f.plan.transportJob.declaration.label
        XCTAssertEqual(h.starts, [h.f.plan.authorityJob.declaration.label, transport])
        h.loaded[transport] = nil
        try h.completeSetup()
        XCTAssertEqual(h.starts.dropFirst(2), [transport])
    }

    func testAServiceThatCannotBeReadDoesNotHideTheOthers() throws {
        let h = try Harness()
        try h.completeSetup()
        h.unreadable = h.f.plan.authorityJob.declaration.label
        h.loaded[h.f.plan.transportJob.declaration.label] = nil
        XCTAssertEqual(h.owner.serviceStatus(authenticatedPeer: h.peer), [
            .init(service: .authority, state: .unknown), .init(service: .transport, state: .notLoaded),
        ])
    }

    func testAnotherAccountReceivesNothingAboutThisAccountsServices() throws {
        let h = try Harness()
        XCTAssertNil(h.owner.serviceStatus(authenticatedPeer: h.peer), "Setup has not finished")
        try h.completeSetup()
        // The other account exists, so only ownership can refuse it.
        let other = getuid() + 1
        h.identities[other] = .init(uid: other, primaryGroupID: getgid(), directoryID: UUID())
        XCTAssertNil(h.owner.serviceStatus(authenticatedPeer: .init(processID: getpid(), userID: other, auditSessionID: 1)))
        // A new account that reuses the same user ID is also another account.
        let original = h.identities[getuid()]
        h.identities[getuid()] = .init(uid: getuid(), primaryGroupID: getgid(), directoryID: UUID())
        XCTAssertNil(h.owner.serviceStatus(authenticatedPeer: h.peer))
        XCTAssertEqual(h.inspections, 0)
        h.identities[getuid()] = original
        XCTAssertEqual(h.owner.serviceStatus(authenticatedPeer: h.peer)?.map(\.service), [.authority, .transport])
    }

    func testStatusAnswersNothingInsteadOfWaitingForSetupWork() throws {
        let h = try Harness(), answered = DispatchSemaphore(value: 0)
        var reads = 0
        h.onRegister = {
            nonisolated(unsafe) let owner = h.owner!, peer = h.peer
            Thread.detachNewThread {
                XCTAssertNil(owner.serviceStatus(authenticatedPeer: peer))
                answered.signal()
            }
            XCTAssertEqual(answered.wait(timeout: .now() + 10), .success)
            reads += 1
        }
        try h.completeSetup()
        XCTAssertEqual(reads, 2)
    }

    func testTheGatewayIsReportedOnlyOnceItIsRegistered() async throws {
        let h = try GatewayActivationAsyncOwnerTests.Harness(inspectService: { _ in .starting })
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)
        XCTAssertEqual(h.owner.serviceStatus(authenticatedPeer: peer)?.map(\.service), [.authority, .transport])
        _ = try await h.owner.resumeGatewayActivation(callerUID: getuid(), expected: h.read(), settings: h.settings)
        XCTAssertEqual(h.owner.serviceStatus(authenticatedPeer: peer)?.map(\.service), [.authority, .transport, .gateway])
    }

    func testLaunchdOutputSeparatesStartingRunningStoppedAbsentAndConflictingJobs() throws {
        let job = try InstalledAccountJobManifest(accountID: Data(repeating: 1, count: 16), role: .authority,
            executionUID: 0, userName: "root", bundlePath: MachineBootstrap.bundlePath)
        let label = job.declaration.label
        func state(_ fields: String, program: String? = nil) throws -> SetupServiceStatus.State {
            let arguments = job.arguments.map { "\t\t\($0)\n" }.joined()
            let endpoints = job.machServices.sorted()
                .map { "\t\t\"\($0)\" = {\n\t\t\tmanaged = 1\n\t\t\treset = 0\n\t\t\thide = 0\n\t\t}\n" }.joined()
            let head = "system/\(label) = {\n\tpath = \(job.path)\n\ttype = LaunchDaemon\n\tprogram = \(program ?? job.executablePath)\n"
            let text = head + "\targuments = {\n" + arguments + "\t}\n" + fields
                + "\tproperties = runatload | keepalive\n\tendpoints = {\n" + endpoints + "\t}\n}\n"
            return try SetupServiceStatus.classify(.init(exitCode: 0, output: Data(text.utf8), errorOutput: Data()), job: job,
                processAge: { $0 == 123 ? 4200 : 0 })
        }
        XCTAssertEqual(try state("\tstate = not running\n\tlast exit code = (never exited)\n"), .starting)
        XCTAssertEqual(try state("\tstate = running\n\tpid = 123\n\tlast exit code = (never exited)\n"),
            .running(milliseconds: 4200, lastExit: nil))
        XCTAssertEqual(try state("\tstate = running\n\tpid = 123\n\tlast exit code = 78\n"),
            .running(milliseconds: 4200, lastExit: .code(78)))
        XCTAssertEqual(try state("\tstate = not running\n\tlast exit code = 78: EX_CONFIG\n"), .stopped(lastExit: .code(78)))
        XCTAssertEqual(try state("\tstate = not running\n\tlast terminating signal = Abort trap: 6\n"), .stopped(lastExit: .signal(6)))
        XCTAssertEqual(try state("\tstate = not running\n"), .stopped(lastExit: nil))
        XCTAssertEqual(try state("\tstate = running\n\tpid = 123\n", program: "/usr/bin/true"), .conflicting)
        let absent = "Bad request.\nCould not find service \"\(label)\" in domain for system\n"
        XCTAssertEqual(try SetupServiceStatus.classify(.init(exitCode: 113, output: Data(), errorOutput: Data(absent.utf8)),
            job: job, processAge: { _ in 0 }), .notLoaded)
        XCTAssertThrowsError(try SetupServiceStatus.classify(.init(exitCode: 1, output: Data(), errorOutput: Data()),
            job: job, processAge: { _ in 0 }), "Unknown is not absent")
    }

    func testRunningTimeIsMeasuredInMilliseconds() throws {
        let before = try SetupServiceStatus.processAge(getpid())
        Thread.sleep(forTimeInterval: 0.5)
        let elapsed = try SetupServiceStatus.processAge(getpid()) - before
        XCTAssertGreaterThanOrEqual(elapsed, 450); XCTAssertLessThan(elapsed, 30_000)
    }

    /// Connects the app's channel to the service's connection object without a native XPC connection.
    private final class Connection: MacSetupRecoveryChannelDriver, @unchecked Sendable {
        let facade: AdministrativeSetupConnectionFacade
        init(_ facade: AdministrativeSetupConnectionFacade) { self.facade = facade }
        func activate(onClose: @escaping @Sendable () -> Void) {}
        func peer() throws -> XPCPeerCredentials { .init(processID: 20, userID: 0, auditSessionID: 1) }
        func close() {}
        func send(_ call: MacSetupRecoveryCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            guard case .status(let bytes) = call else { reply(.failed); return }
            facade.retainedInvocationStatus(bytes) { reply(.progress($0)) }
        }
    }

    private func facade(peer: XPCPeerCredentials, services: ((XPCPeerCredentials) -> [SetupServiceStatus.Observation]?)?)
        -> AdministrativeSetupConnectionFacade {
        .init(verify: { peer }, select: { $0 == .statusOnly }, openNormal: { _ in throw Interrupted() },
            status: { _ in .unavailable }, serviceStatus: services, invalidate: {})
    }

    func testTheAppReadsEveryStateForItsAuthenticatedAccount() async throws {
        let caller = XPCPeerCredentials(processID: 30, userID: 501, auditSessionID: 1)
        let readings: [[SetupServiceStatus.Observation]?] = [
            [.init(service: .authority, state: .running(milliseconds: 61_000, lastExit: .code(75))),
             .init(service: .transport, state: .starting), .init(service: .gateway, state: .conflicting)],
            [.init(service: .authority, state: .stopped(lastExit: .signal(9))), .init(service: .transport, state: .notLoaded)],
            [.init(service: .authority, state: .unknown), .init(service: .transport, state: .running(milliseconds: 0, lastExit: nil))],
            [.init(service: .authority, state: .stopped(lastExit: nil)), .init(service: .transport, state: .stopped(lastExit: .code(78)))],
            nil,
        ]
        for reading in readings {
            let service = facade(peer: caller) { $0 == caller ? reading : nil }
            let channel = MacSetupRecoveryChannel(lane: .status, driver: Connection(service), supportsServiceStatus: true)
            let value = try await channel.readServiceStatus()
            XCTAssertEqual(value, reading)
        }
    }

    func testAReleaseWithoutTheFormatRefusesTheMessage() async throws {
        let caller = XPCPeerCredentials(processID: 30, userID: 501, auditSessionID: 1)
        for (service, supported) in [(facade(peer: caller) { _ in [] }, false), (facade(peer: caller, services: nil), true)] {
            let channel = MacSetupRecoveryChannel(lane: .status, driver: Connection(service), supportsServiceStatus: supported)
            do { _ = try await channel.readServiceStatus(); XCTFail("Expected refusal") }
            catch { XCTAssertEqual(error as? AdministrativeSetupChannelError, supported ? .invalidMessage : .unsupportedVersion) }
        }
    }

    func testRepliesForAnotherRequestOrWithUnknownRepeatedOrUnusedValuesAreRefused() throws {
        let request = try SetupServiceStatusWire.Request(requestID: Data(repeating: 1, count: 16))
        let other = try SetupServiceStatusWire.Request(requestID: Data(repeating: 2, count: 16))
        let bytes = try SetupServiceStatusWire.reply(request, [.init(service: .authority, state: .notLoaded)])
        XCTAssertThrowsError(try SetupServiceStatusWire.decodeReply(bytes, matching: other))
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 3, maxItems: 48)
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits) else { return XCTFail("Missing status map") }
        let valid: [UInt64] = [1, 1, 0, 0, 0]
        for (rows, accepted) in [([valid], true), ([valid, valid], false), ([[9, 1, 0, 0, 0]], false), ([[1, 9, 0, 0, 0]], false),
                                 ([[1, 4, 0, 9, 1]], false), ([[1, 1, 5, 0, 0]], false), ([[1, 4, 0, 0, 7]], false)] {
            var changed = fields
            changed[3] = .array(rows.map { .array($0.map { .unsigned($0) }) })
            let reply = try DeterministicCBOR.encode(.map(changed), limits: limits)
            XCTAssertEqual((try? SetupServiceStatusWire.decodeReply(reply, matching: request)) != nil, accepted, "\(rows)")
        }
    }
}
