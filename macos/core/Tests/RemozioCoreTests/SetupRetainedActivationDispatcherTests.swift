import Darwin
import Foundation
import RemozioProtocol
import Security
import Synchronization
import XCTest
@testable import RemozioCore

final class SetupRetainedActivationDispatcherTests: XCTestCase {
    private typealias Wire = SetupRetainedActivationContract
    private typealias Dispatcher = SetupRetainedActivationDispatcher
    private typealias Facade = AdministrativeSetupConnectionFacade

    private final class Reply<Value: Sendable>: Sendable {
        let values = Mutex<[Value]>([])
        func record(_ value: Value) { values.withLock { $0.append(value) } }
        func only() throws -> Value {
            let all = values.withLock { $0 }
            XCTAssertEqual(all.count, 1)
            return try XCTUnwrap(all.first)
        }
    }

    private final class Recovery: SetupRecoveryEndpoint, @unchecked Sendable {
        func start(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) { reply(nil) }
        func progress(_ request: Data) -> Data? { nil }
        func close() {}
    }

    private final class Client: SetupClientDriver, Sendable {
        let calls = Mutex<[String]>([])
        let version: UInt64
        let progress: Data?
        let result: Data?

        init(version: UInt64 = 14, progress: Data? = nil, result: Data? = nil) {
            self.version = version; self.progress = progress; self.result = result
        }

        func start(closed: @escaping @Sendable () -> Void) {}
        func close() {}
        func invoke(_ call: SetupClientCall, reply: @escaping @Sendable (SetupClientReply) -> Void) {
            switch call {
            case .retainedActivation(.hello): calls.withLock { $0.append("hello") }; reply(.version(version))
            case .retainedActivation(.progress): calls.withLock { $0.append("progress") }; reply(.progress(progress))
            case .retainedActivation(.perform): calls.withLock { $0.append("perform") }; reply(.progress(result))
            default: XCTFail("Wrong command on the v14 client"); reply(.failed)
            }
        }
    }

    private var form: Data { Data(repeating: 9, count: MemoryLayout<AuthorizationExternalForm>.size) }

    private func progress(phase: Wire.Phase = .plan, state: Wire.State = .waiting, token: UInt8 = 3) throws -> Wire.Progress {
        try .init(requestID: Data(repeating: 2, count: 16), token: Data(repeating: token, count: 32), phase: phase, state: state)
    }

    private func request(_ bytes: Data, through facade: Facade, authorization: Data? = nil) throws -> Data? {
        let reply = Reply<Data?>()
        facade.performRetainedActivation(bytes, authorization: authorization ?? form, reply: reply.record)
        return try reply.only()
    }

    private func hello(_ facade: Facade) throws -> UInt64 {
        let reply = Reply<UInt64>()
        facade.retainedActivationHello(reply: reply.record)
        return try reply.only()
    }

    private func readProgress(_ facade: Facade) throws -> Data? {
        let reply = Reply<Data?>()
        facade.retainedActivationProgress(reply: reply.record)
        return try reply.only()
    }

    private func fixture(_ body: (SetupAccountOwner, Dispatcher.Frame) throws -> Void) throws {
        try MachineUpdateReplacementTests.withRetainedDispatcherFixture(body)
    }

    private func facade(owner: SetupAccountOwner, frame: Dispatcher.Frame, verified: Bool = true,
        capture: (() throws -> Dispatcher.Frame?)? = nil, opened: @escaping () -> Void = {},
        work: @escaping () -> Void = { XCTFail("Unexpected authorization import") },
        activationWork: ((Wire.Request) throws -> SetupRetainedActivationEndpointOperations.Work)? = nil) -> Facade {
        Facade(verify: {
            guard verified else { throw XPCPeerPolicyError.wrongPeer }
            return frame.binding.peer
        }, select: { _ in true }, openNormal: { close in
            opened()
            return AdministrativeSetupXPCEndpoint(owner: owner, verify: { frame.binding.peer.userID },
                authorize: { _ in XCTFail("Legacy authorization") }, invalidate: close,
                retainedActivation: .init(requireRelease: {}, capture: capture ?? { frame }, open: { request, _, _ in
                    if let activationWork { return try activationWork(request) }
                    work()
                    throw AdministrativeSetupError.unavailable
                }))
        }, status: { _ in .unavailable }, openRecovery: { _ in Recovery() }, recoveryAllowed: { true }, invalidate: {})
    }

    func testVersionFourteenRoundTripsRequestProgressAndResult() throws {
        let value = try progress(phase: .promotionPublishing, state: .recoveryRequired)
        let prepared = try progress(phase: .promotionPrepared)
        XCTAssertEqual(try Wire.Progress.decode(prepared.bytes), prepared)
        XCTAssertNotEqual(prepared.phase, value.phase)
        let request = try Wire.Request(action: .resume, expected: value)
        let result = try Wire.Result(progress: value, refusal: .unavailable, expired: true)
        XCTAssertEqual(Wire.version, 14)
        XCTAssertEqual(try Wire.Progress.decode(value.bytes), value)
        XCTAssertEqual(try Wire.Request.decode(request.bytes), request)
        XCTAssertEqual(try Wire.Result.decode(result.bytes), result)
    }

    func testVersionFourteenRoundTripsOrdinaryAvailabilityAsTerminalResults() throws {
        for state in [Wire.State.ordinaryProcessMissing, .ordinaryNotResponding] {
            let value = try progress(phase: .ordinary, state: state)
            let result = try Wire.Result(progress: value, refusal: .unavailable)
            XCTAssertEqual(try Wire.Result.decode(result.bytes), result)
            XCTAssertThrowsError(try progress(phase: .promotion, state: state))
            XCTAssertThrowsError(try Wire.Request(action: .start, expected: value))
        }
        XCTAssertEqual(Wire.State.ordinaryProcessMissing.rawValue, 7)
        XCTAssertEqual(Wire.State.ordinaryNotResponding.rawValue, 8)
    }

    func testVersionFourteenRepairOnlyAcceptsUnavailableOrdinaryOffers() throws {
        XCTAssertEqual(Wire.Action.repairOrdinary.rawValue, 3)
        for state in [Wire.State.ordinaryProcessMissing, .ordinaryNotResponding] {
            let request = try Wire.Request(action: .repairOrdinary, expected: progress(phase: .ordinary, state: state))
            XCTAssertEqual(try Wire.Request.decode(request.bytes), request)
        }
        for state in [Wire.State.completed, .waiting, .recoveryRequired] {
            XCTAssertThrowsError(try Wire.Request(action: .repairOrdinary, expected: progress(phase: .ordinary, state: state)))
        }
        XCTAssertThrowsError(try Wire.Request(action: .repairOrdinary, expected: progress()))
    }

    private func workerResult(_ request: Wire.Request, through facade: Facade) throws -> Wire.Result {
        let done = expectation(description: "Retained activation worker reply")
        let response = Reply<Data?>()
        facade.performRetainedActivation(try request.bytes, authorization: form) { bytes in
            response.record(bytes)
            done.fulfill()
        }
        wait(for: [done], timeout: 5)
        let result = try Wire.Result.decode(XCTUnwrap(response.only()))
        try result.requireReply(to: request)
        return result
    }

    func testRetainedRepairOfferNeedsFreshTokenOnTheObservingConnection() throws {
        try MachineUpdateReplacementTests.withOrdinaryRetainedDispatcherFixture { owner, frame in
            var actions: [Wire.Action] = []
            let observing = facade(owner: owner, frame: frame, activationWork: { request in
                actions.append(request.action)
                return .init(cancel: {}, run: {
                    let state: Wire.State = request.action == .repairOrdinary ? .completed : .ordinaryNotResponding
                    let progress = try? Wire.Progress(requestID: request.expected.requestID, token: request.expected.token,
                        phase: .ordinary, state: state)
                    return progress.flatMap { try? Wire.Result(progress: $0) }
                })
            })
            defer { observing.close() }
            XCTAssertEqual(try hello(observing), 14)
            let initial = try Wire.Progress.decode(XCTUnwrap(readProgress(observing)))
            let observed = try workerResult(Wire.Request(action: .start, expected: initial), through: observing)
            XCTAssertEqual(observed.progress.state, .ordinaryNotResponding)
            let consumed = try Wire.Request(action: .repairOrdinary, expected: observed.progress)
            XCTAssertEqual(try workerResult(consumed, through: observing).refusal, .stale)
            let offered = try Wire.Progress.decode(XCTUnwrap(readProgress(observing)))
            XCTAssertEqual(offered.state, .ordinaryNotResponding)
            XCTAssertNotEqual(offered.token, initial.token)
            let repair = try Wire.Request(action: .repairOrdinary, expected: offered)

            let reconnected = facade(owner: owner, frame: frame)
            defer { reconnected.close() }
            XCTAssertEqual(try hello(reconnected), 14)
            XCTAssertEqual(try Wire.Progress.decode(XCTUnwrap(readProgress(reconnected))).state, .waiting)
            XCTAssertEqual(try workerResult(repair, through: reconnected).refusal, .stale)

            XCTAssertEqual(try workerResult(repair, through: observing).progress.state, .completed)
            XCTAssertEqual(try workerResult(repair, through: observing).refusal, .stale)
            XCTAssertEqual(actions, [.start, .repairOrdinary])
        }
    }

    func testRetainedRepairOnCompletedOfferRefusesBeforeImport() throws {
        try MachineUpdateReplacementTests.withOrdinaryRetainedDispatcherFixture { owner, frame in
            let server = facade(owner: owner, frame: frame)
            defer { server.close() }
            XCTAssertEqual(try hello(server), 14)
            let offered = try Wire.Progress.decode(XCTUnwrap(readProgress(server)))
            let completed = try Wire.Progress(requestID: offered.requestID, token: offered.token, phase: .ordinary, state: .completed)
            let limits = try CBORLimits(maxBytes: Wire.maximumBytes, maxDepth: 1, maxItems: 13)
            let bytes = try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .text(Wire.Request.formatName),
                2: .unsigned(Wire.Action.repairOrdinary.rawValue), 3: .bytes(completed.bytes)]), limits: limits)
            XCTAssertNil(try request(bytes, through: server))
        }
    }

    func testRequestRejectsAnExtraTargetField() throws {
        let request = try Wire.Request(action: .start, expected: progress())
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 1, maxItems: 16)
        guard case .map(var fields) = try DeterministicCBOR.decode(request.bytes, limits: limits) else { return XCTFail("Request map") }
        fields[4] = .unsigned(501)
        XCTAssertThrowsError(try Wire.Request.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
    }

    func testReservedVersionTwelveCannotDecodeAsActivationRequest() throws {
        let request = try Wire.Request(action: .start, expected: progress())
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 1, maxItems: 16)
        guard case .map(var fields) = try DeterministicCBOR.decode(request.bytes, limits: limits) else { return XCTFail("Request map") }
        fields[0] = .unsigned(12)
        XCTAssertThrowsError(try Wire.Request.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
    }

    func testDecodeRejectsOversizedAndTrailingRequestBytes() throws {
        let request = try Wire.Request(action: .start, expected: progress())
        XCTAssertThrowsError(try Wire.Request.decode(Data(repeating: 0, count: Wire.maximumBytes + 1)))
        XCTAssertThrowsError(try Wire.Request.decode(request.bytes + Data([0])))
    }

    func testProgressRejectsWrongIdentityWidthsAndPrematureCompletion() throws {
        XCTAssertThrowsError(try Wire.Progress(requestID: Data(count: 15), token: Data(count: 32), phase: .plan, state: .waiting))
        XCTAssertThrowsError(try Wire.Progress(requestID: Data(count: 16), token: Data(count: 31), phase: .plan, state: .waiting))
        XCTAssertThrowsError(try progress(phase: .promotion, state: .completed))
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 1, maxItems: 16)
        guard case .map(var fields) = try DeterministicCBOR.decode(progress().bytes, limits: limits) else {
            return XCTFail("Progress map")
        }
        fields[5] = .unsigned(255)
        XCTAssertThrowsError(try Wire.Progress.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
    }

    func testNonActionableProgressCannotBecomeARequest() throws {
        for value in [try progress(state: .ineligible), try progress(state: .inProgress), try progress(phase: .ordinary, state: .completed)] {
            XCTAssertThrowsError(try Wire.Request(action: .resume, expected: value))
        }
    }

    func testResultCannotSubstituteAnotherOfferToken() throws {
        let request = try Wire.Request(action: .resume, expected: progress())
        let result = try Wire.Result(progress: progress(token: 4), refusal: .stale)
        XCTAssertThrowsError(try result.requireReply(to: request))
    }

    func testResultKeepsCancellationAndExpiryIndependent() throws {
        let value = try progress(phase: .completionRecovery, state: .recoveryRequired)
        let cancelled = try Wire.Result.decode(Wire.Result(progress: value, cancelled: true).bytes)
        let expired = try Wire.Result.decode(Wire.Result(progress: value, expired: true).bytes)
        XCTAssertTrue(cancelled.cancelled)
        XCTAssertFalse(cancelled.expired)
        XCTAssertTrue(expired.expired)
        XCTAssertFalse(expired.cancelled)
    }

    func testWireDescriptionRedactsRequestMaterial() throws {
        let value = try progress()
        let request = try Wire.Request(action: .start, expected: value)
        let result = try Wire.Result(progress: value)
        for text in [String(describing: value), String(describing: request), String(describing: result)] {
            XCTAssertTrue(text.contains("redacted"))
            XCTAssertFalse(text.contains("bytes"))
        }
    }

    func testMissingPlanResumeThroughNormalFacadeReadsAndRefusesBeforeImport() throws {
        try fixture { owner, frame in
            var reads = 0
            let facade = facade(owner: owner, frame: frame, capture: { reads += 1; return frame })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let offered = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            XCTAssertEqual(offered.phase, .plan)
            let request = try Wire.Request(action: .resume, expected: offered)
            let result = try Wire.Result.decode(XCTUnwrap(self.request(request.bytes, through: facade)))
            XCTAssertEqual(result.refusal, .incomplete)
            XCTAssertEqual(result.progress, offered)
            XCTAssertEqual(reads, 2)
            XCTAssertNil(frame.activation.state.plan)
        }
    }

    func testFreshStartUsesTheOneCurrentOfferOnce() throws {
        try fixture { owner, frame in
            var imports = 0
            let facade = facade(owner: owner, frame: frame, work: { imports += 1 })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let offered = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            let request = try Wire.Request(action: .start, expected: offered)
            XCTAssertEqual(try Wire.Result.decode(XCTUnwrap(self.request(request.bytes, through: facade))).refusal, .unavailable)
            XCTAssertEqual(try Wire.Result.decode(XCTUnwrap(self.request(request.bytes, through: facade))).refusal, .stale)
            XCTAssertEqual(imports, 1)
        }
    }

    func testRemovedTargetInvalidatesTheOfferBeforeImport() throws {
        try fixture { owner, frame in
            var selected = true
            let facade = facade(owner: owner, frame: frame, capture: { selected ? frame : nil })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let offered = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            selected = false
            let request = try Wire.Request(action: .start, expected: offered)
            XCTAssertEqual(try Wire.Result.decode(XCTUnwrap(self.request(request.bytes, through: facade))).refusal, .stale)
        }
    }

    func testNewProgressReadReplacesThePreviousOffer() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame)
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let first = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            let second = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            XCTAssertNotEqual(first.requestID, second.requestID)
            let old = try Wire.Request(action: .start, expected: first)
            XCTAssertEqual(try Wire.Result.decode(XCTUnwrap(self.request(old.bytes, through: facade))).refusal, .stale)
        }
    }

    func testNoTargetProjectsIneligibleThroughTheFacade() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame, capture: { nil })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            XCTAssertEqual(try Wire.Progress.decode(XCTUnwrap(readProgress(facade))).state, .ineligible)
        }
    }

    func testAmbiguousTargetsReturnTypedUnusableProgress() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame, capture: {
                throw SetupRetainedCallerBinding.ActivationTargetError.ambiguous
            })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let progress = try Wire.Progress.decode(XCTUnwrap(readProgress(facade)))
            XCTAssertEqual(progress.state, .ambiguousTarget)
            XCTAssertThrowsError(try Wire.Request(action: .resume, expected: progress))
        }
    }

    func testCommandsBeforeV14HelloCannotOpenTheNormalOwner() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame, opened: { XCTFail("Unexpected owner") })
            defer { facade.close() }
            let request = try Wire.Request(action: .start, expected: progress())
            XCTAssertNil(try self.request(request.bytes, through: facade))
            XCTAssertNil(try readProgress(facade))
        }
    }

    func testWrongPeerCannotOpenTheNormalOwner() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame, verified: false, opened: { XCTFail("Unexpected owner") })
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 0)
        }
    }

    func testV13RecoveryLaneCannotOpenTheDispatcher() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame, opened: { XCTFail("Unexpected owner") })
            defer { facade.close() }
            let reply = Reply<UInt64>()
            facade.recoveryHello(reply: reply.record)
            XCTAssertEqual(try reply.only(), 13)
            XCTAssertEqual(try hello(facade), 0)
            XCTAssertNil(try readProgress(facade))
        }
    }

    func testV14NormalLaneCannotOpenTheV13RecoveryOwner() throws {
        try fixture { owner, frame in
            let facade = facade(owner: owner, frame: frame)
            defer { facade.close() }
            XCTAssertEqual(try hello(facade), 14)
            let reply = Reply<UInt64>()
            facade.recoveryHello(reply: reply.record)
            XCTAssertEqual(try reply.only(), 0)
        }
    }

    func testClientAcceptsAuthenticatedV14AndDecodesTheBoundReply() async throws {
        let offered = try progress(phase: .registration)
        let done = try Wire.Progress(requestID: offered.requestID, token: offered.token, phase: .ordinary, state: .completed)
        let result = try Wire.Result(progress: done)
        let driver = Client(progress: try offered.bytes, result: try result.bytes)
        let channel = AdministrativeSetupChannel(driver: driver, retainedActivation: true)
        try await channel.start()
        let actual = try await channel.retainedActivationProgress()
        let request = try Wire.Request(action: .resume, expected: actual)
        let reply = try await channel.performRetainedActivation(request, authorization: form)
        XCTAssertEqual(reply, result)
        XCTAssertEqual(driver.calls.withLock { $0 }, ["hello", "progress", "perform"])
        await channel.close()
    }

    func testClientRefusesV13BeforeSendingAnAuthorization() async throws {
        let driver = Client(version: 13)
        let channel = AdministrativeSetupChannel(driver: driver, retainedActivation: true)
        do {
            try await channel.start()
            XCTFail("Accepted orphan recovery version")
        } catch {
            XCTAssertEqual(error as? AdministrativeSetupChannelError, .unsupportedVersion)
        }
        XCTAssertEqual(driver.calls.withLock { $0 }, ["hello"])
    }

    func testClientRejectsWrongResultScopeWithoutRetry() async throws {
        let expected = try progress(phase: .registration)
        let wrong = try Wire.Result(progress: progress(phase: .registration, token: 4))
        let driver = Client(result: try wrong.bytes)
        let channel = AdministrativeSetupChannel(driver: driver, retainedActivation: true)
        try await channel.start()
        do {
            _ = try await channel.performRetainedActivation(.init(action: .resume, expected: expected), authorization: form)
            XCTFail("Accepted an unrelated reply")
        } catch {
            XCTAssertEqual(error as? AdministrativeSetupChannelError, .invalidMessage)
        }
        XCTAssertEqual(driver.calls.withLock { $0 }, ["hello", "perform"])
    }

    func testPublishedTargetIsDistinctFromTheAdministrativeCaller() throws {
        try fixture { _, frame in
            let peer = frame.binding.peer
            let target = try XCTUnwrap(frame.activation.runtime.setup.account)
            XCTAssertNotEqual(target.ownerUID, peer.userID)
            XCTAssertNotEqual(target.accountID, frame.binding.authorityAccountID)
            XCTAssertEqual(frame.binding.targetOwner.uid, target.ownerUID)
        }
    }

    func testAmbiguousPublishedTargetsAreRefusedByProtectedSelection() throws {
        try MachineUpdateReplacementTests.withRetainedMaterialWriterFixture(hasReference: true, additionalRetainedAccount: true) { fixture in
            let state = try fixture.machine().retainedSetupCallerState(candidate: fixture.candidate)
            let caller = try XCTUnwrap(state.source.actual.inventory.accounts.first)
            let targets = Set(state.source.accounts.filter { !$0.inInventory && $0.origin == .retained }.map(\.accountID))
            XCTAssertEqual(targets.count, 2)
            let runtimes = state.runtimes.map { value in
                SetupRetainedCallerBinding.Runtime(accountID: value.accountID,
                    state: .init(reference: value.state.reference, configurationPublished: targets.contains(value.accountID)),
                    activationRecord: value.activationRecord, jobsRegistered: value.jobsRegistered)
            }
            let selected = SetupRetainedCallerBinding.State(source: state.source, runtimes: runtimes, sharedImport: state.sharedImport)
            XCTAssertThrowsError(try selected.activationTarget(peerUID: caller.ownerUID)) {
                XCTAssertEqual($0 as? SetupRetainedCallerBinding.ActivationTargetError, .ambiguous)
            }
        }
    }
}
