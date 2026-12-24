import Darwin
import Foundation
import ObjectiveC
import RemozioProtocol
import Synchronization
import XCTest
@testable import RemozioCore

final class AdministrativeSetupStatusLaneTests: XCTestCase, @unchecked Sendable {
    private typealias Facade = AdministrativeSetupConnectionFacade
    private typealias Status = SetupRetainedInvocationStatus
    private typealias Wire = SetupRetainedStatusWire

    /// Records every forwarded selector. Hellos answer 1 and data selectors answer one byte, so a forward is visible.
    private final class Recorder: NSObject, SetupNormalEndpoint, RetainedActivationSetupXPCProtocol, SetupRunExecutionXPCProtocol, @unchecked Sendable {
        let calls = Mutex<[String]>([]), closes = Mutex(0)
        private func record(_ name: String) { calls.withLock { $0.append(name) } }
        func close() { closes.withLock { $0 += 1 } }
        func setupRunHello(reply: @escaping @Sendable (UInt64) -> Void) { record("setupRunHelloWithReply:"); reply(1) }
        func offerSetupRun(_ request: Data, reply: @escaping @Sendable (Bool) -> Void) {
            record("offerSetupRun:reply:"); reply(true)
        }
        func admitSetupRun(_ authorization: Data, reply: @escaping @Sendable (Bool) -> Void) {
            record("admitSetupRun:reply:"); reply(true)
        }
        func setupRunResult(reply: @escaping @Sendable (Data?) -> Void) {
            record("setupRunResultWithReply:"); reply(Data([1]))
        }
        func cancelSetupRun(reply: @escaping @Sendable (Bool) -> Void) { record("cancelSetupRunWithReply:"); reply(true) }
        func retainedActivationHello(reply: @escaping @Sendable (UInt64) -> Void) {
            record("retainedActivationHelloWithReply:")
            reply(AdministrativeSetupInterface.retainedActivationVersion)
        }
        func retainedActivationProgress(reply: @escaping @Sendable (Data?) -> Void) {
            record("retainedActivationProgressWithReply:")
            reply(Data([1]))
        }
        func performRetainedActivation(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("performRetainedActivation:authorization:reply:")
            reply(Data([1]))
        }
        func auditUpgradeHello(reply: @escaping @Sendable (UInt64) -> Void) { record("auditUpgradeHelloWithReply:"); reply(1) }
        func auditUpgradeProgress(reply: @escaping @Sendable (Data?) -> Void) { record("auditUpgradeProgressWithReply:"); reply(Data([1])) }
        func performAuditUpgrade(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("performAuditUpgrade:authorization:reply:"); reply(Data([1]))
        }
        func portableImportRecoveryHello(reply: @escaping @Sendable (UInt64) -> Void) { record("portableImportRecoveryHelloWithReply:"); reply(1) }
        func portableImportRecovery(reply: @escaping @Sendable (Data?) -> Void) { record("portableImportRecoveryWithReply:"); reply(Data([1])) }
        func portableImportHello(reply: @escaping @Sendable (UInt64) -> Void) { record("portableImportHelloWithReply:"); reply(1) }
        func portableImportProgress(reply: @escaping @Sendable (Data?) -> Void) { record("portableImportProgressWithReply:"); reply(Data([1])) }
        func performPortableImport(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("performPortableImport:authorization:reply:"); reply(Data([1]))
        }
        func gatewaySettingsHello(reply: @escaping @Sendable (UInt64) -> Void) { record("gatewaySettingsHelloWithReply:"); reply(1) }
        func gatewaySettingsProgress(reply: @escaping @Sendable (Data?) -> Void) { record("gatewaySettingsProgressWithReply:"); reply(Data([1])) }
        func retainGatewaySettings(_ expected: Data, selection: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("retainGatewaySettings:selection:authorization:reply:"); reply(Data([1]))
        }
        func resumeGatewaySettings(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("resumeGatewaySettings:authorization:reply:"); reply(Data([1]))
        }
        func gatewayActivationHello(reply: @escaping @Sendable (UInt64) -> Void) { record("gatewayActivationHelloWithReply:"); reply(1) }
        func gatewayActivationProgress(reply: @escaping @Sendable (Data?) -> Void) { record("gatewayActivationProgressWithReply:"); reply(Data([1])) }
        func activateGateway(_ expected: Data, settings: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("activateGateway:settings:authorization:reply:"); reply(Data([1]))
        }
        func gatewayHello(reply: @escaping @Sendable (UInt64) -> Void) { record("gatewayHelloWithReply:"); reply(1) }
        func gatewayProgress(reply: @escaping @Sendable (Data?) -> Void) { record("gatewayProgressWithReply:"); reply(Data([1])) }
        func prepareGateway(_ expected: Data, choices: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("prepareGateway:choices:authorization:reply:"); reply(Data([1]))
        }
        func resumeGatewayJournal(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("resumeGatewayJournal:authorization:reply:"); reply(Data([1]))
        }
        func activationHello(reply: @escaping @Sendable (UInt64) -> Void) { record("activationHelloWithReply:"); reply(1) }
        func activationProgress(reply: @escaping @Sendable (Data?) -> Void) { record("activationProgressWithReply:"); reply(Data([1])) }
        func activateRuntime(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("activateRuntime:authorization:reply:"); reply(Data([1]))
        }
        func runtimeHello(reply: @escaping @Sendable (UInt64) -> Void) { record("runtimeHelloWithReply:"); reply(1) }
        func runtimeProgress(reply: @escaping @Sendable (Data?) -> Void) { record("runtimeProgressWithReply:"); reply(Data([1])) }
        func prepareRuntime(_ expected: Data, fileCustodyAccepted: Bool, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("prepareRuntime:fileCustodyAccepted:authorization:reply:"); reply(Data([1]))
        }
        func hello(reply: @escaping @Sendable (UInt64) -> Void) { record("helloWithReply:"); reply(1) }
        func serviceAccountsHello(reply: @escaping @Sendable (UInt64) -> Void) { record("serviceAccountsHelloWithReply:"); reply(1) }
        func serviceAccountsProgress(reply: @escaping @Sendable (Data?) -> Void) { record("serviceAccountsProgressWithReply:"); reply(Data([1])) }
        func prepareServiceAccounts(_ expected: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("prepareServiceAccounts:authorization:reply:"); reply(Data([1]))
        }
        func enrollmentHello(reply: @escaping @Sendable (UInt64) -> Void) { record("enrollmentHelloWithReply:"); reply(1) }
        func accountEnrollmentProgress(reply: @escaping @Sendable (Data?) -> Void) { record("accountEnrollmentProgressWithReply:"); reply(Data([1])) }
        func beginAccountEnrollment(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("beginAccountEnrollment:authorization:reply:"); reply(Data([1]))
        }
        func resumeAccountEnrollment(_ setupID: Data, expectedRevision: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("resumeAccountEnrollment:expectedRevision:authorization:reply:"); reply(Data([1]))
        }
        func accountStorageProgress(_ accountID: Data, reply: @escaping @Sendable (Data?) -> Void) {
            record("accountStorageProgress:reply:"); reply(Data([1]))
        }
        func resumeAccountStorage(_ accountID: Data, setupID: Data, expectedRevision: Data, authorization: Data,
                                  reply: @escaping @Sendable (Data?) -> Void) {
            record("resumeAccountStorage:setupID:expectedRevision:authorization:reply:"); reply(Data([1]))
        }
    }

    private final class RecoveryRecorder: SetupRecoveryEndpoint, @unchecked Sendable {
        let calls = Mutex<[String]>([]), closes = Mutex(0)
        func start(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void) {
            calls.withLock { $0.append("start") }; reply(Data([13]))
        }
        func progress(_ request: Data) -> Data? { calls.withLock { $0.append("progress") }; return Data([13]) }
        func close() { closes.withLock { $0 += 1 } }
    }

    /// One harness per connection: injected peer proof, slot selection, normal construction and status source.
    private final class Harness: @unchecked Sendable {
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)
        let verified = Mutex(true), statusAllowed = Mutex(true), normalAllowed = Mutex(true)
        let selections = Mutex<[SetupConnectionSlots.Mode]>([]), opens = Mutex(0), invalidations = Mutex(0), statusReads = Mutex(0)
        let recorder = Recorder(), recovery = RecoveryRecorder()
        let recoveryAllowed = Mutex(true), recoveryOpens = Mutex(0), recoveryHandshakes = Mutex(0)
        let closeRecoveryWhileOpening = Mutex(false)
        let source = Mutex<Status>(.unavailable)
        let phases = Mutex<SetupPhaseStatus.Observation?>(nil)
        let phaseStatusSupported: Bool
        init(phaseStatusSupported: Bool = false) { self.phaseStatusSupported = phaseStatusSupported }
        let checks = Mutex(SetupAccountOwner.StatusLaneCheck.verified), touches = Mutex(0)
        let dispatchAllowed = Mutex(true), closeWhileOpening = Mutex(false)
        let clock = Mutex<UInt64>(1)
        let refusals = Mutex<[String]>([]), openFails = Mutex(false), disconnectWhileOpening = Mutex(false)
        var phaseStatus: ((XPCPeerCredentials) -> SetupPhaseStatus.Observation?)? {
            guard phaseStatusSupported else { return nil }
            return { [unowned self] value in
                XCTAssertEqual(value, self.peer)
                return self.phases.withLock { $0 }
            }
        }

        lazy var facade = Facade(
            verify: { [unowned self] in
                guard self.verified.withLock({ $0 }) else { throw XPCPeerPolicyError.wrongConnection }
                return self.peer
            },
            select: { [unowned self] mode in
                self.selections.withLock { $0.append(mode) }
                return mode == .statusOnly ? self.statusAllowed.withLock { $0 } : self.normalAllowed.withLock { $0 }
            },
            openNormal: { [unowned self] close in
                self.opens.withLock { $0 += 1 }
                if self.openFails.withLock({ $0 }) { throw AdministrativeSetupError.changedInstallation }
                if self.disconnectWhileOpening.withLock({ $0 }) { close() }
                if self.closeWhileOpening.withLock({ $0 }) { self.dispatchAllowed.withLock { $0 = false } }
                return self.recorder
            },
            status: { [unowned self] value in
                self.statusReads.withLock { $0 += 1 }
                XCTAssertEqual(value, self.peer)
                return self.source.withLock { $0 }
            },
            phaseStatus: phaseStatus,
            check: { [unowned self] in self.checks.withLock { $0 } },
            touch: { [unowned self] in self.touches.withLock { $0 += 1 } },
            now: { [unowned self] in self.clock.withLock { $0 } },
            normalAllowed: { [unowned self] in self.dispatchAllowed.withLock { $0 } },
            openRecovery: { [unowned self] _ in
                self.recoveryOpens.withLock { $0 += 1 }
                if self.closeRecoveryWhileOpening.withLock({ $0 }) { self.recoveryAllowed.withLock { $0 = false } }
                return self.recovery
            },
            recoveryAllowed: { [unowned self] in self.recoveryAllowed.withLock { $0 } },
            onRecoveryHandshake: { [unowned self] in self.recoveryHandshakes.withLock { $0 += 1 } },
            helloRefused: { [unowned self] refusal, error in
                let entry = refusal.rawValue + (error.map { " " + SetupProgressDiagnostics.errorCase($0) } ?? "")
                self.refusals.withLock { $0.append(entry) }
            },
            invalidate: { [unowned self] in self.invalidations.withLock { $0 += 1 } })
    }

    private final class Reply<Value: Sendable>: @unchecked Sendable {
        let values = Mutex<[Value]>([])
        var callback: @Sendable (Value) -> Void { { [self] value in values.withLock { $0.append(value) } } }
        var only: Value? { values.withLock { $0.count == 1 ? $0[0] : nil } }
    }

    func testSetupPhaseStatusReportsRunningWhileTheOwnerIsBusy() throws {
        let h = Harness(phaseStatusSupported: true)
        let value = SetupPhaseStatus.Observation(phase: .prepareRuntimeFiles, state: .running, elapsedMilliseconds: 61_000)
        h.phases.withLock { $0 = value }
        h.checks.withLock { $0 = .busy }
        let request = try SetupPhaseStatusWire.Request(requestID: Data(repeating: 8, count: 16))
        let reply = Reply<Data?>()
        h.facade.retainedInvocationStatus(try request.bytes, reply: reply.callback)
        XCTAssertEqual(try SetupPhaseStatusWire.decodeReply(XCTUnwrap(reply.only ?? nil), matching: request), value)
        XCTAssertEqual(h.selections.withLock { $0 }, [.statusOnly])
        XCTAssertEqual(h.opens.withLock { $0 }, 0)
        XCTAssertEqual(h.statusReads.withLock { $0 }, 0)
    }

    func testSetupPhaseStatusRequiresAnAuthenticatedConnectionAndAdvertisedFormat() throws {
        let request = try SetupPhaseStatusWire.Request(requestID: Data(repeating: 4, count: 16))
        for supported in [false, true] {
            let h = Harness(phaseStatusSupported: supported)
            h.verified.withLock { $0 = !supported }
            let reply = Reply<Data?>()
            h.facade.retainedInvocationStatus(try request.bytes, reply: reply.callback)
            XCTAssertEqual(try XCTUnwrap(reply.only), nil)
            XCTAssertEqual(h.opens.withLock { $0 }, 0)
            XCTAssertEqual(h.invalidations.withLock { $0 }, 1)
        }
    }

    func testSetupPhaseObservationSurvivesProcessReplacementAndFreezesTerminalTiming() throws {
        enum SampleFault: Error { case failed }
        let uid = getuid()
        let peer = XPCPeerCredentials(processID: getpid(), userID: uid, auditSessionID: 1)
        let reopened = XPCPeerCredentials(processID: getpid() + 1, userID: uid, auditSessionID: 1)
        let differentSession = XPCPeerCredentials(processID: getpid(), userID: uid, auditSessionID: 2)
        let differentUser = XPCPeerCredentials(processID: getpid(), userID: uid + 1, auditSessionID: 1)
        let owner = LocalAccountIdentity(uid: uid, primaryGroupID: getgid(), directoryID: UUID())
        let replacement = LocalAccountIdentity(uid: uid, primaryGroupID: getgid(), directoryID: UUID())
        let clock = Mutex<UInt64>(1_000_000_000)
        let reader = SetupPhaseStatus.Reader(now: { clock.withLock { $0 } })
        reader.observe(.prepareAccount, peer: peer, owner: owner, outcome: { _ in .completed }) {
            clock.withLock { $0 += 3_000_000 }
            XCTAssertEqual(reader.read(peer: peer, owner: owner),
                .init(phase: .prepareAccount, state: .running, elapsedMilliseconds: 3))
            XCTAssertEqual(reader.read(peer: reopened, owner: owner),
                .init(phase: .prepareAccount, state: .running, elapsedMilliseconds: 3))
            XCTAssertNil(reader.read(peer: differentSession, owner: owner))
            XCTAssertNil(reader.read(peer: differentUser, owner: owner))
            XCTAssertNil(reader.read(peer: peer, owner: replacement))
        }
        clock.withLock { $0 += 7_000_000 }
        XCTAssertEqual(reader.read(peer: reopened, owner: owner),
            .init(phase: .prepareAccount, state: .completed, elapsedMilliseconds: 3))
        XCTAssertThrowsError(try reader.observe(.startServices, peer: peer, owner: owner, outcome: { (_: Void) in .completed }) {
            clock.withLock { $0 += 6_000_000 }
            throw SampleFault.failed
        })
        XCTAssertEqual(reader.read(peer: peer, owner: owner),
            .init(phase: .startServices, state: .failed, elapsedMilliseconds: 6))
        reader.close()
        XCTAssertNil(reader.read(peer: peer, owner: owner))
    }

    func testSetupPhaseWithPartialProgressFreezesAsIncomplete() throws {
        let owner = LocalAccountIdentity(uid: 502, primaryGroupID: 20, directoryID: UUID())
        let peer = XPCPeerCredentials(processID: getpid(), userID: owner.uid, auditSessionID: 1)
        let clock = Mutex<UInt64>(1_000_000)
        let reader = SetupPhaseStatus.Reader(now: { clock.withLock { $0 } })
        let id = Data(repeating: 1, count: 16)
        let limits = try CBORLimits(maxBytes: 384, maxDepth: 2, maxItems: 24)
        let bytes = try DeterministicCBOR.encode(.map([
            0: .unsigned(1), 1: .bytes(id), 2: .bytes(id), 3: .bytes(id), 4: .bytes(id),
            5: .unsigned(UInt64(owner.uid)), 6: .bytes(id), 7: .bytes(id), 8: .boolean(false),
        ]), limits: limits)
        let partial = try SetupRuntimeProgress.decode(bytes)
        let returned = reader.observe(.prepareRuntimeFiles, peer: peer, owner: owner,
            outcome: { $0.configurationPublished ? .completed : .incomplete }) {
            clock.withLock { $0 += 10_000_000 }
            return partial
        }
        XCTAssertEqual(returned, partial)
        clock.withLock { $0 += 5_000_000 }
        let expected = SetupPhaseStatus.Observation(phase: .prepareRuntimeFiles, state: .incomplete, elapsedMilliseconds: 10)
        let observation = reader.read(peer: peer, owner: owner)
        XCTAssertEqual(observation, expected)
        let request = try SetupPhaseStatusWire.Request(requestID: id)
        let reply = try SetupPhaseStatusWire.reply(request, observation)
        XCTAssertEqual(try SetupPhaseStatusWire.decodeReply(reply, matching: request), expected)
    }

    func testSetupPhaseStatusWireRejectsAnotherRequestIDAndUnknownStates() throws {
        let request = try SetupPhaseStatusWire.Request(requestID: Data(repeating: 1, count: 16))
        let other = try SetupPhaseStatusWire.Request(requestID: Data(repeating: 2, count: 16))
        let value = SetupPhaseStatus.Observation(phase: .prepareServiceAccounts, state: .completed, elapsedMilliseconds: 17)
        let bytes = try SetupPhaseStatusWire.reply(request, value)
        XCTAssertEqual(try SetupPhaseStatusWire.decodeReply(bytes, matching: request), value)
        XCTAssertNil(try SetupPhaseStatusWire.decodeReply(SetupPhaseStatusWire.reply(request, nil), matching: request))
        XCTAssertThrowsError(try SetupPhaseStatusWire.decodeReply(bytes, matching: other))
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 2, maxItems: 16)
        guard case .map(var fields) = try DeterministicCBOR.decode(bytes, limits: limits) else {
            return XCTFail("Missing status map")
        }
        fields[3] = .array([.unsigned(2), .unsigned(9), .unsigned(17)])
        XCTAssertThrowsError(try SetupPhaseStatusWire.decodeReply(DeterministicCBOR.encode(.map(fields), limits: limits), matching: request))
    }

    /// Every exported normal selector, keyed by its Objective-C name. Hello selectors are the only ones that may open the lane.
    private static let hellos: Set<String> = ["setupRunHelloWithReply:", "retainedActivationHelloWithReply:", "auditUpgradeHelloWithReply:", "portableImportRecoveryHelloWithReply:", "portableImportHelloWithReply:",
        "gatewaySettingsHelloWithReply:", "gatewayActivationHelloWithReply:", "gatewayHelloWithReply:", "activationHelloWithReply:", "runtimeHelloWithReply:", "helloWithReply:",
        "serviceAccountsHelloWithReply:", "enrollmentHelloWithReply:"]
    /// Returns (forwarded, repliedOnce): a nonzero hello or non-nil data reply means the recorder answered.
    nonisolated(unsafe) private static let selectors: [String: (Facade) -> (Bool, Bool)] = {
        let bytes = Data(repeating: 0, count: 16)
        func hello(_ call: @escaping (Facade, @escaping @Sendable (UInt64) -> Void) -> Void) -> (Facade) -> (Bool, Bool) {
            { facade in let reply = Reply<UInt64>(); call(facade, reply.callback); return (reply.only.map { $0 != 0 } ?? false, reply.only != nil) }
        }
        func data(_ call: @escaping (Facade, @escaping @Sendable (Data?) -> Void) -> Void) -> (Facade) -> (Bool, Bool) {
            { facade in let reply = Reply<Data?>(); call(facade, reply.callback); return (reply.only.map { $0 != nil } ?? false, reply.only != nil) }
        }
        func flag(_ call: @escaping (Facade, @escaping @Sendable (Bool) -> Void) -> Void) -> (Facade) -> (Bool, Bool) {
            { facade in let reply = Reply<Bool>(); call(facade, reply.callback); return (reply.only == true, reply.only != nil) }
        }
        return [
            "setupRunHelloWithReply:": hello { $0.setupRunHello(reply: $1) },
            "offerSetupRun:reply:": flag { $0.offerSetupRun(bytes, reply: $1) },
            "admitSetupRun:reply:": flag { $0.admitSetupRun(bytes, reply: $1) },
            "cancelSetupRunWithReply:": flag { $0.cancelSetupRun(reply: $1) },
            "setupRunResultWithReply:": data { $0.setupRunResult(reply: $1) },
            "retainedActivationHelloWithReply:": hello { $0.retainedActivationHello(reply: $1) },
            "retainedActivationProgressWithReply:": data { $0.retainedActivationProgress(reply: $1) },
            "performRetainedActivation:authorization:reply:": data { $0.performRetainedActivation(bytes, authorization: bytes, reply: $1) },
            "auditUpgradeHelloWithReply:": hello { $0.auditUpgradeHello(reply: $1) },
            "auditUpgradeProgressWithReply:": data { $0.auditUpgradeProgress(reply: $1) },
            "performAuditUpgrade:authorization:reply:": data { $0.performAuditUpgrade(bytes, authorization: bytes, reply: $1) },
            "portableImportRecoveryHelloWithReply:": hello { $0.portableImportRecoveryHello(reply: $1) },
            "portableImportRecoveryWithReply:": data { $0.portableImportRecovery(reply: $1) },
            "portableImportHelloWithReply:": hello { $0.portableImportHello(reply: $1) },
            "portableImportProgressWithReply:": data { $0.portableImportProgress(reply: $1) },
            "performPortableImport:authorization:reply:": data { $0.performPortableImport(bytes, authorization: bytes, reply: $1) },
            "gatewaySettingsHelloWithReply:": hello { $0.gatewaySettingsHello(reply: $1) },
            "gatewaySettingsProgressWithReply:": data { $0.gatewaySettingsProgress(reply: $1) },
            "retainGatewaySettings:selection:authorization:reply:": data {
                $0.retainGatewaySettings(bytes, selection: bytes, authorization: bytes, reply: $1)
            },
            "resumeGatewaySettings:authorization:reply:": data { $0.resumeGatewaySettings(bytes, authorization: bytes, reply: $1) },
            "gatewayActivationHelloWithReply:": hello { $0.gatewayActivationHello(reply: $1) },
            "gatewayActivationProgressWithReply:": data { $0.gatewayActivationProgress(reply: $1) },
            "activateGateway:settings:authorization:reply:": data {
                $0.activateGateway(bytes, settings: bytes, authorization: bytes, reply: $1)
            },
            "gatewayHelloWithReply:": hello { $0.gatewayHello(reply: $1) },
            "gatewayProgressWithReply:": data { $0.gatewayProgress(reply: $1) },
            "prepareGateway:choices:authorization:reply:": data {
                $0.prepareGateway(bytes, choices: bytes, authorization: bytes, reply: $1)
            },
            "resumeGatewayJournal:authorization:reply:": data { $0.resumeGatewayJournal(bytes, authorization: bytes, reply: $1) },
            "activationHelloWithReply:": hello { $0.activationHello(reply: $1) },
            "activationProgressWithReply:": data { $0.activationProgress(reply: $1) },
            "activateRuntime:authorization:reply:": data { $0.activateRuntime(bytes, authorization: bytes, reply: $1) },
            "runtimeHelloWithReply:": hello { $0.runtimeHello(reply: $1) },
            "runtimeProgressWithReply:": data { $0.runtimeProgress(reply: $1) },
            "prepareRuntime:fileCustodyAccepted:authorization:reply:": data {
                $0.prepareRuntime(bytes, fileCustodyAccepted: true, authorization: bytes, reply: $1)
            },
            "helloWithReply:": hello { $0.hello(reply: $1) },
            "serviceAccountsHelloWithReply:": hello { $0.serviceAccountsHello(reply: $1) },
            "serviceAccountsProgressWithReply:": data { $0.serviceAccountsProgress(reply: $1) },
            "prepareServiceAccounts:authorization:reply:": data { $0.prepareServiceAccounts(bytes, authorization: bytes, reply: $1) },
            "enrollmentHelloWithReply:": hello { $0.enrollmentHello(reply: $1) },
            "accountEnrollmentProgressWithReply:": data { $0.accountEnrollmentProgress(reply: $1) },
            "beginAccountEnrollment:authorization:reply:": data { $0.beginAccountEnrollment(bytes, authorization: bytes, reply: $1) },
            "resumeAccountEnrollment:expectedRevision:authorization:reply:": data {
                $0.resumeAccountEnrollment(bytes, expectedRevision: bytes, authorization: bytes, reply: $1)
            },
            "accountStorageProgress:reply:": data { $0.accountStorageProgress(bytes, reply: $1) },
            "resumeAccountStorage:setupID:expectedRevision:authorization:reply:": data {
                $0.resumeAccountStorage(bytes, setupID: bytes, expectedRevision: bytes, authorization: bytes, reply: $1)
            },
        ]
    }()
    private static let statusSelector = "retainedInvocationStatus:reply:"

    /// Every selector the exported interface declares, including inherited protocols.
    private static func exportedSelectors() -> Set<String> {
        var result = Set<String>()
        func visit(_ value: Protocol) {
            for required in [true, false] {
                var count: UInt32 = 0
                if let list = protocol_copyMethodDescriptionList(value, required, true, &count) {
                    for index in 0..<Int(count) { if let name = list[index].name { result.insert(NSStringFromSelector(name)) } }
                    free(list)
                }
            }
            var inherited: UInt32 = 0
            if let list = protocol_copyProtocolList(value, &inherited) {
                for index in 0..<Int(inherited) { visit(list[index]) }
            }
        }
        visit(AdministrativeSetupServiceXPCProtocol.self)
        return result
    }
    private func request(_ id: Data = Data(repeating: 7, count: 16)) throws -> Data { try Wire.Request(requestID: id).bytes }
    private func status(_ facade: Facade, _ bytes: Data) -> Data?? {
        let reply = Reply<Data?>(); facade.retainedInvocationStatus(bytes, reply: reply.callback); return reply.only
    }

    // MARK: Selector routing

    func testEverySelectorOfTheExportedInterfaceHasARouteInThisTest() {
        let routed = Set(Self.selectors.keys).union([Self.statusSelector,
            "recoveryHelloWithReply:", "startRecovery:authorization:reply:", "recoveryProgress:reply:",
            "uninstallBegin:reply:", "uninstallStatusWithReply:", "uninstallAdvanceWithReply:"])
        XCTAssertEqual(Self.exportedSelectors(), routed)
        XCTAssertTrue(Self.hellos.isSubset(of: Set(Self.selectors.keys)))
        XCTAssertTrue(Facade.self.instancesRespond(to: NSSelectorFromString(Self.statusSelector)))
        XCTAssertTrue(Facade.self.instancesRespond(to: NSSelectorFromString("uninstallAdvanceWithReply:")))
        for name in Self.selectors.keys { XCTAssertTrue(Facade.self.instancesRespond(to: NSSelectorFromString(name)), name) }
    }
    func testNoNonHelloSelectorOpensTheNormalLaneOnAnUndecidedConnection() {
        for (name, call) in Self.selectors where !Self.hellos.contains(name) {
            let h = Harness()
            let result = call(h.facade)
            XCTAssertFalse(result.0, name); XCTAssertTrue(result.1, name)
            XCTAssertEqual(h.opens.withLock { $0 }, 0, name); XCTAssertEqual(h.selections.withLock { $0 }, [], name)
            XCTAssertEqual(h.facade.state, .closed, name); XCTAssertEqual(h.invalidations.withLock { $0 }, 1, name)
            XCTAssertEqual(h.recorder.calls.withLock { $0 }, [], name)
        }
    }
    func testEveryNormalSelectorIsRefusedAfterStatusWasSelected() throws {
        for (name, call) in Self.selectors {
            let h = Harness()
            XCTAssertNotNil(status(h.facade, try request()) ?? nil, name)
            XCTAssertEqual(h.facade.state, .statusOnly, name)
            let result = call(h.facade)
            XCTAssertFalse(result.0, name); XCTAssertTrue(result.1, name)
            XCTAssertEqual(h.opens.withLock { $0 }, 0, name); XCTAssertEqual(h.selections.withLock { $0 }, [.statusOnly], name)
            XCTAssertEqual(h.facade.state, .closed, name); XCTAssertEqual(h.recorder.calls.withLock { $0 }, [], name)
        }
    }
    func testEachHelloOpensTheNormalLaneOnceAndEveryNormalSelectorThenForwards() {
        for helloName in Self.hellos.sorted() {
            let h = Harness()
            let opened = Self.selectors[helloName]!(h.facade)
            XCTAssertTrue(opened.0, helloName); XCTAssertEqual(h.facade.state, .normal, helloName)
            XCTAssertEqual(h.selections.withLock { $0 }, [.normal], helloName); XCTAssertEqual(h.opens.withLock { $0 }, 1, helloName)
            for (name, call) in Self.selectors.sorted(by: { $0.key < $1.key }) {
                let result = call(h.facade)
                XCTAssertTrue(result.0, "\(helloName) then \(name)"); XCTAssertTrue(result.1, name)
            }
            XCTAssertEqual(h.opens.withLock { $0 }, 1, helloName)
            // Each selector reached the endpoint method of the same name, in call order.
            XCTAssertEqual(h.recorder.calls.withLock { $0 }, [helloName] + Self.selectors.keys.sorted(), helloName)
        }
    }
    func testStatusOnANormalConnectionRefusesOnlyThatCall() throws {
        let h = Harness()
        XCTAssertTrue(Self.selectors["helloWithReply:"]!(h.facade).0)
        XCTAssertEqual(status(h.facade, try request()), .some(nil))
        XCTAssertEqual(h.statusReads.withLock { $0 }, 0); XCTAssertEqual(h.selections.withLock { $0 }, [.normal])
        XCTAssertEqual(h.facade.state, .normal); XCTAssertEqual(h.recorder.closes.withLock { $0 }, 0)
        XCTAssertEqual(h.invalidations.withLock { $0 }, 0)
        XCTAssertTrue(Self.selectors["runtimeProgressWithReply:"]!(h.facade).0, "normal work continues on the same connection")
    }
    func testFullNormalLaneRefusesTheHelloWithoutOpeningAnEndpoint() {
        let h = Harness(); h.normalAllowed.withLock { $0 = false }
        let result = Self.selectors["runtimeHelloWithReply:"]!(h.facade)
        XCTAssertFalse(result.0); XCTAssertTrue(result.1)
        XCTAssertEqual(h.opens.withLock { $0 }, 0); XCTAssertEqual(h.facade.state, .closed)
    }
    func testFailedNormalConstructionClosesInsteadOfFallingBackToStatus() throws {
        let h = Harness(), failing = Facade(verify: { h.peer }, select: { _ in true },
            openNormal: { _ in throw AdministrativeSetupError.unavailable }, status: { _ in .unavailable },
            invalidate: { h.invalidations.withLock { $0 += 1 } })
        let reply = Reply<UInt64>(); failing.hello(reply: reply.callback)
        XCTAssertEqual(reply.only, 0); XCTAssertEqual(failing.state, .closed); XCTAssertEqual(h.invalidations.withLock { $0 }, 1)
        XCTAssertEqual(status(failing, try request()), .some(nil))
    }
    func testEachRefusedHelloReportsItsOwnReasonOnceAndClosesTheConnection() throws {
        let cases: [(reason: String, opens: Int, arrange: (Harness) throws -> Void)] = [
            ("peer_verification wrong_connection", 0, { $0.verified.withLock { $0 = false } }),
            ("normal_not_allowed", 0, { $0.dispatchAllowed.withLock { $0 = false } }),
            ("slot_not_available", 0, { $0.normalAllowed.withLock { $0 = false } }),
            ("lane_already_selected", 0, { XCTAssertNotNil(self.status($0.facade, try self.request()) ?? nil) }),
            ("connection_closed", 0, { $0.facade.close() }),
            ("endpoint_not_opened changed_installation", 1, { $0.openFails.withLock { $0 = true } }),
            ("closed_during_opening", 1, { $0.disconnectWhileOpening.withLock { $0 = true } }),
            ("normal_stopped_during_opening", 1, { $0.closeWhileOpening.withLock { $0 = true } }),
        ]
        for (reason, opens, arrange) in cases {
            for name in Self.hellos {
                let h = Harness()
                try arrange(h)
                let result = Self.selectors[name]!(h.facade)
                XCTAssertFalse(result.0, reason); XCTAssertTrue(result.1, reason)
                XCTAssertEqual(h.refusals.withLock { $0 }, [reason], name)
                XCTAssertEqual(h.opens.withLock { $0 }, opens, reason)
                XCTAssertEqual(h.facade.state, .closed, reason)
                XCTAssertEqual(h.invalidations.withLock { $0 }, 1, reason)
            }
        }
    }
    func testAcceptedHellosReportNoRefusal() {
        let h = Harness()
        for name in Self.hellos { XCTAssertTrue(Self.selectors[name]!(h.facade).0, name) }
        XCTAssertEqual(h.refusals.withLock { $0 }, [])
    }
    func testUnverifiedHelloNeverReachesTheOwner() {
        let h = Harness(); h.verified.withLock { $0 = false }
        XCTAssertFalse(Self.selectors["enrollmentHelloWithReply:"]!(h.facade).0)
        XCTAssertEqual(h.opens.withLock { $0 }, 0); XCTAssertEqual(h.selections.withLock { $0 }, []); XCTAssertEqual(h.facade.state, .closed)
    }
    func testEndpointSelfCloseClosesTheFacadeOnce() {
        let h = Harness(), captured = Mutex<(@Sendable () -> Void)?>(nil)
        let facade = Facade(verify: { h.peer }, select: { _ in true },
            openNormal: { close in captured.withLock { $0 = close }; return h.recorder }, status: { _ in .unavailable },
            invalidate: { h.invalidations.withLock { $0 += 1 } })
        let reply = Reply<UInt64>(); facade.hello(reply: reply.callback); XCTAssertEqual(reply.only, 1)
        captured.withLock { $0 }?(); captured.withLock { $0 }?()
        XCTAssertEqual(facade.state, .closed); XCTAssertEqual(h.invalidations.withLock { $0 }, 1)
        XCTAssertEqual(h.recorder.closes.withLock { $0 }, 1)
    }

    // MARK: Status lane

    func testStatusSelectsStatusOnlyAndRepliesWithTheBoundedProjection() throws {
        let h = Harness()
        let bytes = try XCTUnwrap(status(h.facade, try request()) ?? nil)
        XCTAssertEqual(h.facade.state, .statusOnly); XCTAssertEqual(h.selections.withLock { $0 }, [.statusOnly])
        XCTAssertEqual(h.statusReads.withLock { $0 }, 1); XCTAssertEqual(h.opens.withLock { $0 }, 0)
        XCTAssertLessThanOrEqual(bytes.count, Wire.maximumReplyBytes)
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: .init(maxBytes: 16384, maxDepth: 4, maxItems: 64)) else {
            return XCTFail("reply is not a map")
        }
        XCTAssertEqual(Set(fields.keys), Set(UInt64(0)...10))
        XCTAssertEqual(fields[0], .unsigned(1)); XCTAssertEqual(fields[1], .text(Wire.replyName))
        XCTAssertEqual(fields[2], .bytes(Data(repeating: 7, count: 16)))
        // Every fact of an unavailable projection stays null. Nothing is inferred.
        for key in UInt64(3)...10 { XCTAssertEqual(fields[key], .null, "field \(key)") }
        // A second read on the same status connection is allowed and still never opens the normal lane.
        XCTAssertNotNil(status(h.facade, try request(Data(repeating: 8, count: 16))) ?? nil)
        XCTAssertEqual(h.statusReads.withLock { $0 }, 2); XCTAssertEqual(h.selections.withLock { $0 }, [.statusOnly])
    }
    func testFullStatusLaneMalformedOversizedAndUnverifiedRequestsCloseWithoutReading() throws {
        let full = Harness(); full.statusAllowed.withLock { $0 = false }
        XCTAssertEqual(status(full.facade, try request()), .some(nil)); XCTAssertEqual(full.facade.state, .closed)
        let malformed = Harness()
        XCTAssertEqual(status(malformed.facade, Data([0xa0])), .some(nil)); XCTAssertEqual(malformed.facade.state, .closed)
        let oversized = Harness()
        XCTAssertEqual(status(oversized.facade, Data(repeating: 0, count: Wire.maximumRequestBytes + 1)), .some(nil))
        XCTAssertEqual(oversized.selections.withLock { $0 }, [])
        let unverified = Harness(); unverified.verified.withLock { $0 = false }
        XCTAssertEqual(status(unverified.facade, try request()), .some(nil)); XCTAssertEqual(unverified.selections.withLock { $0 }, [])
        for h in [full, malformed, oversized, unverified] { XCTAssertEqual(h.statusReads.withLock { $0 }, 0); XCTAssertEqual(h.opens.withLock { $0 }, 0) }
    }
    func testRefusedInstallationCheckClosesWithoutSelectingOrReading() throws {
        let h = Harness(); h.checks.withLock { $0 = .refused }
        XCTAssertEqual(status(h.facade, try request()), .some(nil))
        XCTAssertEqual(h.selections.withLock { $0 }, []); XCTAssertEqual(h.statusReads.withLock { $0 }, 0)
        XCTAssertEqual(h.facade.state, .closed)
        // Drift found on a later call of an existing status connection also closes it.
        let later = Harness()
        XCTAssertNotNil(status(later.facade, try request()) ?? nil)
        // The verified result is reused for 5 s, so the drift is seen once the interval has passed.
        later.clock.withLock { $0 += Facade.checkInterval }
        later.checks.withLock { $0 = .refused }
        XCTAssertEqual(status(later.facade, try request()), .some(nil)); XCTAssertEqual(later.facade.state, .closed)
        XCTAssertEqual(later.statusReads.withLock { $0 }, 1)
    }
    func testBusyAndPinnedChecksAnswerWithTheInMemoryProjection() throws {
        for check: SetupAccountOwner.StatusLaneCheck in [.busy, .pinned] {
            let h = Harness(); h.checks.withLock { $0 = check }
            h.source.withLock { $0 = Status.reservation(.reserved, identity: .init(reservationID: UUID(), incarnation: UUID()),
                binding: nil, expectedWindow: nil, worker: .observed(.idle), cleanup: .observed(.noneRegistered)) }
            let bytes = try XCTUnwrap(status(h.facade, try request()) ?? nil, "\(check)")
            XCTAssertEqual(h.statusReads.withLock { $0 }, 1, "\(check)"); XCTAssertEqual(h.facade.state, .statusOnly, "\(check)")
            guard case .map(let read) = try DeterministicCBOR.decode(bytes, limits: .init(maxBytes: 16384, maxDepth: 4, maxItems: 64)) else {
                return XCTFail("reply is not a map")
            }
            XCTAssertEqual(read[3], .unsigned(Wire.code(Status.Reservation.reserved)), "\(check)")
            XCTAssertEqual(read[8], .unsigned(Wire.code(Status.Worker.idle)), "\(check)")
            // The status lane never reports store-derived facts.
            for key: UInt64 in [5, 6, 7, 10] { XCTAssertEqual(read[key], .null, "\(check) field \(key)") }
            XCTAssertEqual(h.touches.withLock { $0 }, 2, "a status call restarts the idle limit when it starts and ends")
        }
    }
    func testStoreBackedCheckRunsOnSelectionThenAtMostEveryFiveSeconds() throws {
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)
        let clock = Mutex<UInt64>(1_000), checks = Mutex(0), result = Mutex(SetupAccountOwner.StatusLaneCheck.verified)
        let facade = Facade(verify: { peer }, select: { _ in true }, openNormal: { _ in throw AdministrativeSetupError.unavailable },
            status: { _ in .unavailable }, check: { checks.withLock { $0 += 1 }; return result.withLock { $0 } },
            now: { clock.withLock { $0 } }, invalidate: {})
        let bytes = try request()
        func call(at time: UInt64) -> Bool { clock.withLock { $0 = time }; return (status(facade, bytes) ?? nil) != nil }
        let interval = Facade.checkInterval
        XCTAssertTrue(call(at: 1_000)); XCTAssertEqual(checks.withLock { $0 }, 1, "checked when status is selected")
        XCTAssertTrue(call(at: 1_000 + interval / 2)); XCTAssertTrue(call(at: 1_000 + interval - 1))
        XCTAssertEqual(checks.withLock { $0 }, 1, "a verified result is reused within the interval")
        XCTAssertTrue(call(at: 1_000 + interval)); XCTAssertEqual(checks.withLock { $0 }, 2)
        // A busy or pinned result is not a verification, so the next call checks again.
        result.withLock { $0 = .busy }
        XCTAssertTrue(call(at: 1_000 + 2 * interval)); XCTAssertTrue(call(at: 1_000 + 2 * interval + 1))
        XCTAssertEqual(checks.withLock { $0 }, 4)
        result.withLock { $0 = .refused }
        XCTAssertFalse(call(at: 1_000 + 2 * interval + 2)); XCTAssertEqual(facade.state, .closed)
    }
    func testRequestCodecIsCanonicalAndBounded() throws {
        let id = Data(repeating: 3, count: 16), bytes = try Wire.Request(requestID: id).bytes
        XCTAssertEqual(try Wire.Request.decode(bytes).requestID, id)
        XCTAssertThrowsError(try Wire.Request(requestID: Data(repeating: 1, count: 15)))
        let limits = try CBORLimits(maxBytes: 1024, maxDepth: 2, maxItems: 8)
        for fields: [UInt64: CBORValue] in [
            [0: .unsigned(2), 1: .text(Wire.requestName), 2: .bytes(id)],
            [0: .unsigned(1), 1: .text(Wire.replyName), 2: .bytes(id)],
            [0: .unsigned(1), 1: .text(Wire.requestName), 2: .bytes(id), 3: .null],
            [0: .unsigned(1), 1: .text(Wire.requestName)],
        ] {
            XCTAssertThrowsError(try Wire.Request.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
        }
    }
    func testSupervisorAndEnumCodesAreDistinct() {
        let reservations: [Status.Reservation] = [.absent, .reserved, .attached, .orphan, .recovering, .settled]
        XCTAssertEqual(Set(reservations.map { Wire.code($0) }).count, reservations.count)
        let workers: [Status.Worker] = [.idle, .running, .registered]
        XCTAssertEqual(Set(workers.map { Wire.code($0) }).count, workers.count)
        let cleanups: [Status.Cleanup] = [.noneRegistered, .pending, .joining, .joinFailed, .joined, .settled]
        XCTAssertEqual(Set(cleanups.map { Wire.code($0) }).count, cleanups.count)
        let supervisors: [Status.Supervisor] = [.recovering, .joining, .busy, .cancelled, .retired, .noWindow, .phase(.restoring), .failed(.busy)]
        XCTAssertEqual(Set(supervisors.map { Wire.supervisor($0) }.map { "\($0)" }).count, supervisors.count)
    }
    func testSecondStatusOnTheSameConnectionIsRefusedInsteadOfQueued() throws {
        let entered = DispatchSemaphore(value: 0), resume = DispatchSemaphore(value: 0), done = DispatchSemaphore(value: 0)
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1), invalidations = Mutex(0)
        let facade = Facade(verify: { peer }, select: { _ in true }, openNormal: { _ in throw AdministrativeSetupError.unavailable },
            status: { _ in entered.signal(); _ = resume.wait(timeout: .now() + 3); return .unavailable },
            invalidate: { invalidations.withLock { $0 += 1 } })
        let first = Reply<Data?>(), bytes = try request()
        DispatchQueue.global().async { facade.retainedInvocationStatus(bytes, reply: first.callback); done.signal() }
        XCTAssertEqual(entered.wait(timeout: .now() + 3), .success)
        // One call in flight per status connection: the second is refused at once instead of queueing.
        XCTAssertEqual(status(facade, bytes), .some(nil))
        resume.signal(); XCTAssertEqual(done.wait(timeout: .now() + 3), .success)
        XCTAssertEqual(invalidations.withLock { $0 }, 1)
    }

    // MARK: Slots

    /// A manual timer: tests fire deadlines explicitly instead of sleeping.
    private final class ManualTimer: @unchecked Sendable {
        private let armed = Mutex<[(id: Int, fire: @Sendable () -> Void)]>([])
        private let next = Mutex(0)
        var timer: SetupConnectionSlots.Timer {
            { [self] _, fire in
                let id = next.withLock { $0 += 1; return $0 }
                armed.withLock { $0.append((id, fire)) }
                return { [self] in armed.withLock { $0.removeAll { $0.id == id } } }
            }
        }
        /// Fires every deadline still armed, as if the timeout elapsed for all of them.
        func elapse() { let due = armed.withLock { let due = $0; $0.removeAll(); return due }; for entry in due { entry.fire() } }
    }

    func testSlotsKeepOneStatusSlotAndLetUndecidedConnectionsHoldNormalSlots() throws {
        let slots = try SetupConnectionSlots(maximumConnections: 8, timeoutMilliseconds: 5000, timer: ManualTimer().timer)
        try slots.start(); defer { slots.close() }
        XCTAssertEqual([slots.maximumNormal, slots.maximumStatus], [7, 1])
        // Two connections opened at the same moment are both accepted while undecided.
        let first = try XCTUnwrap(slots.reserve()), second = try XCTUnwrap(slots.reserve())
        XCTAssertEqual(slots.mode(first), .undecided); XCTAssertEqual(slots.mode(second), .undecided)
        XCTAssertTrue(slots.select(.statusOnly, id: first))
        XCTAssertFalse(slots.select(.statusOnly, id: second), "one status slot")
        XCTAssertTrue(slots.select(.normal, id: second))
        var normal = [second]
        for _ in 0..<6 { let id = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.normal, id: id)); normal.append(id) }
        XCTAssertNil(slots.reserve(), "seven normal slots and one status slot fill the total of eight")
        XCTAssertFalse(slots.select(.normal, id: first), "status-only never becomes normal")
        slots.remove(normal[0])
        let next = try XCTUnwrap(slots.reserve())
        XCTAssertTrue(slots.select(.statusOnly, id: next) == false, "the status slot is still held")
        XCTAssertTrue(slots.select(.normal, id: next))
    }
    func testFullNormalSlotsAdmitANewConnectionProvisionallyOnTheFreeStatusSlot() throws {
        let slots = try SetupConnectionSlots(maximumConnections: 8, timeoutMilliseconds: 5000, timer: ManualTimer().timer)
        try slots.start(); defer { slots.close() }
        for _ in 0..<7 { let id = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.normal, id: id)) }
        let onStatus = try XCTUnwrap(slots.reserve(), "the free status slot stays reachable")
        XCTAssertNil(slots.reserve(), "the total stays eight")
        XCTAssertFalse(slots.select(.normal, id: onStatus), "a connection on the status slot can only select status")
        slots.handshake(onStatus); XCTAssertEqual(slots.mode(onStatus), .undecided, "and cannot complete a normal handshake")
        XCTAssertTrue(slots.select(.statusOnly, id: onStatus)); XCTAssertEqual(slots.mode(onStatus), .statusOnly)
        XCTAssertNil(slots.reserve())
    }
    func testTotalsOneAndTwoBehaveLikeTheSharedRegistryAndThreeAddsTheStatusSlot() throws {
        for total in [1, 2, 3, 8] {
            let slots = try SetupConnectionSlots(maximumConnections: total, timeoutMilliseconds: 5000, timer: ManualTimer().timer)
            try slots.start(); defer { slots.close() }
            let status = total >= 3 ? 1 : 0
            XCTAssertEqual([slots.maximumNormal, slots.maximumStatus], [total - status, status], "\(total)")
            // Below 3, as on main: every slot is normal and status is refused at once; the connection can still go normal.
            var ids: [UUID] = []
            for _ in 0..<total { ids.append(try XCTUnwrap(slots.reserve(), "\(total)")) }
            XCTAssertNil(slots.reserve(), "\(total)")
            if status == 0 {
                XCTAssertFalse(slots.select(.statusOnly, id: ids[0]), "\(total)")
                XCTAssertEqual(slots.mode(ids[0]), .undecided, "\(total)")
                for id in ids { XCTAssertTrue(slots.select(.normal, id: id), "\(total)") }
            } else {
                // The last one was admitted on the free status slot.
                XCTAssertFalse(slots.select(.normal, id: ids[total - 1]), "\(total)")
                XCTAssertTrue(slots.select(.statusOnly, id: ids[total - 1]), "\(total)")
                for id in ids.dropLast() { XCTAssertTrue(slots.select(.normal, id: id), "\(total)") }
            }
        }
        for total in [0, 65] { XCTAssertThrowsError(try SetupConnectionSlots(maximumConnections: total, timeoutMilliseconds: 1000)) }
    }
    func testUndecidedAndUnreadyNormalExpireAndStatusOnlyExpiresWhenIdle() throws {
        let manual = ManualTimer()
        let slots = try SetupConnectionSlots(maximumConnections: 8, timeoutMilliseconds: 5000, timer: manual.timer)
        try slots.start(); defer { slots.close() }
        let undecided = try XCTUnwrap(slots.reserve())
        let opening = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.normal, id: opening))
        let ready = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.normal, id: ready)); slots.handshake(ready)
        let status = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.statusOnly, id: status))
        manual.elapse()
        XCTAssertNil(slots.mode(undecided)); XCTAssertNil(slots.mode(opening)); XCTAssertEqual(slots.mode(ready), .normal)
        XCTAssertNil(slots.mode(status), "an idle status-only connection frees the status slot")
        // A touch re-arms the idle limit: only the latest deadline can expire the connection.
        let active = try XCTUnwrap(slots.reserve()); XCTAssertTrue(slots.select(.statusOnly, id: active))
        slots.touch(active); slots.touch(active)
        XCTAssertEqual(slots.mode(active), .statusOnly)
        manual.elapse(); XCTAssertNil(slots.mode(active))
        XCTAssertEqual(slots.mode(ready), .normal)
    }

    func testStartupGateRefusesEveryHelloAndDisposesAnEndpointIfItClosesDuringOpen() {
        for name in Self.hellos {
            for closesDuringOpen in [false, true] {
                let h = Harness()
                if closesDuringOpen { h.closeWhileOpening.withLock { $0 = true } }
                else { h.dispatchAllowed.withLock { $0 = false } }
                let result = Self.selectors[name]!(h.facade)
                XCTAssertFalse(result.0, name); XCTAssertTrue(result.1, name)
                XCTAssertEqual(h.opens.withLock { $0 }, closesDuringOpen ? 1 : 0)
                XCTAssertTrue(h.recorder.calls.withLock { $0.isEmpty })
                XCTAssertEqual(h.recorder.closes.withLock { $0 }, closesDuringOpen ? 1 : 0)
                XCTAssertEqual(h.facade.state, .closed)
            }
        }
    }
    func testRetirementGateRefusesEveryNormalSelectorAfterHandshake() {
        for (name, call) in Self.selectors {
            let h = Harness(); XCTAssertTrue(Self.selectors["helloWithReply:"]!(h.facade).0)
            h.dispatchAllowed.withLock { $0 = false }
            let result = call(h.facade)
            XCTAssertFalse(result.0, name); XCTAssertTrue(result.1, name)
            XCTAssertEqual(h.recorder.calls.withLock { $0 }, ["helloWithReply:"])
            XCTAssertEqual(h.recorder.closes.withLock { $0 }, 1)
            XCTAssertEqual(h.invalidations.withLock { $0 }, 1)
        }
    }
    func testPublishedRecoveryFactsKeepUIDDirectoryWindowAndNonblockingReadChecks() throws {
        let row = try setupLifecycleRecoveryRowOwned(), lock = NSLock()
        let reader = try Status.Reader.openOwned(statusLock: lock)
        reader.publishRecovery(row)
        let owner = LocalAccountIdentity(uid: getuid(), primaryGroupID: getgid(),
            directoryID: UUID(uuid: (2,2,2,2,2,2,2,2,2,2,2,2,2,2,2,2)))
        let peer = XPCPeerCredentials(processID: getpid(), userID: getuid(), auditSessionID: 1)
        let captured = reader.read(authenticatedPeer: peer, currentOwner: owner)
        XCTAssertEqual(captured.window, .observed(.init(row))); XCTAssertEqual(captured.reservation, .unavailable)
        let foreign = XPCPeerCredentials(processID: getpid(), userID: getuid() + 1, auditSessionID: 1)
        XCTAssertEqual(reader.read(authenticatedPeer: foreign, currentOwner: owner), .unavailable)
        let replaced = LocalAccountIdentity(uid: getuid(), primaryGroupID: getgid(), directoryID: UUID())
        XCTAssertEqual(reader.read(authenticatedPeer: peer, currentOwner: replaced), .unavailable)
        let wrong = try SetupMaintenanceRecoverySupervisor.Request(accountID: row.scope.authority.accountID,
            windowID: Data(repeating: 99, count: 16), revision: row.revision)
        reader.publishRecovery(request: wrong, observation: .busy)
        XCTAssertEqual(reader.read(authenticatedPeer: peer, currentOwner: owner).supervisor, .unavailable)
        let right = try SetupMaintenanceRecoverySupervisor.Request(accountID: row.scope.authority.accountID,
            windowID: row.id, revision: row.revision)
        reader.publishRecovery(request: right, observation: .busy)
        XCTAssertEqual(reader.read(authenticatedPeer: peer, currentOwner: owner).supervisor, .observed(.busy))
        reader.publishRecovery(row)
        XCTAssertEqual(reader.read(authenticatedPeer: peer, currentOwner: owner).supervisor, .observed(.busy))
        lock.lock(); let busy = reader.read(authenticatedPeer: peer, currentOwner: owner); lock.unlock()
        XCTAssertEqual(busy, .unavailable); reader.close()
        XCTAssertEqual(reader.read(authenticatedPeer: peer, currentOwner: owner), .unavailable)
    }
    func testStatusLaneStillRepliesWithPendingFactsWhenNormalDispatchIsClosed() throws {
        let h = Harness(); h.dispatchAllowed.withLock { $0 = false }; h.checks.withLock { $0 = .busy }
        let response = try XCTUnwrap(status(h.facade, request()))
        XCTAssertNotNil(response); XCTAssertEqual(h.facade.state, .statusOnly)
        XCTAssertEqual(h.opens.withLock { $0 }, 0); XCTAssertEqual(h.statusReads.withLock { $0 }, 1)
        XCTAssertTrue(h.recorder.calls.withLock { $0.isEmpty })
    }

    func testRecoverySlotsShareNormalCapacityAndPreserveTheStatusReserve() throws {
        for total in [1, 2, 3, 8] {
            let slots = try SetupConnectionSlots(maximumConnections: total, timeoutMilliseconds: 5000, timer: ManualTimer().timer)
            try slots.start(); defer { slots.close() }
            var shared: [UUID] = []
            for index in 0..<slots.maximumNormal {
                let id = try XCTUnwrap(slots.reserve()); shared.append(id)
                XCTAssertTrue(slots.select(index % 2 == 0 ? .recoveryOnly : .normal, id: id))
            }
            if slots.maximumStatus == 1 {
                let status = try XCTUnwrap(slots.reserve())
                XCTAssertFalse(slots.select(.recoveryOnly, id: status))
                slots.remove(try XCTUnwrap(shared.first))
                XCTAssertFalse(slots.select(.recoveryOnly, id: status))
                XCTAssertTrue(slots.select(.statusOnly, id: status))
                XCTAssertFalse(slots.select(.normal, id: status))
            } else { XCTAssertNil(slots.reserve()) }
        }
    }
    func testRecoveryHandshakeKeepsItsModeAndCancelsOnlyItsDeadline() throws {
        let manual = ManualTimer()
        let slots = try SetupConnectionSlots(maximumConnections: 3, timeoutMilliseconds: 5000, timer: manual.timer)
        try slots.start(); defer { slots.close() }
        let unfinished = try XCTUnwrap(slots.reserve())
        XCTAssertTrue(slots.select(.recoveryOnly, id: unfinished))
        slots.handshake(unfinished)
        XCTAssertEqual(slots.mode(unfinished), .recoveryOnly)
        manual.elapse(); XCTAssertNil(slots.mode(unfinished))
        let ready = try XCTUnwrap(slots.reserve())
        XCTAssertTrue(slots.select(.recoveryOnly, id: ready)); slots.recoveryHandshake(ready)
        slots.handshake(ready); manual.elapse(); slots.expire(ready)
        XCTAssertEqual(slots.mode(ready), .recoveryOnly)
        XCTAssertFalse(slots.select(.normal, id: ready)); XCTAssertFalse(slots.select(.statusOnly, id: ready))
    }
    func testSmallTotalsKeepNormalHandshakeAndStatusIdleSemantics() throws {
        for total in [1, 2, 3] {
            let manual = ManualTimer()
            let slots = try SetupConnectionSlots(maximumConnections: total, timeoutMilliseconds: 5000, timer: manual.timer)
            try slots.start(); defer { slots.close() }
            let normal = try XCTUnwrap(slots.reserve()); slots.handshake(normal)
            XCTAssertEqual(slots.mode(normal), .normal)
            slots.recoveryHandshake(normal); manual.elapse()
            XCTAssertEqual(slots.mode(normal), .normal)
            slots.remove(normal)
            let status = try XCTUnwrap(slots.reserve())
            XCTAssertEqual(slots.select(.statusOnly, id: status), total >= 3)
            slots.touch(status); manual.elapse(); XCTAssertNil(slots.mode(status))
        }
    }
    func testRecoveryHandshakeUsesTheUnchangedFiveSecondTimer() throws {
        let deadlines = Mutex<[UInt64]>([])
        let slots = try SetupConnectionSlots(maximumConnections: 3, timeoutMilliseconds: 5000, timer: { ms, _ in
            deadlines.withLock { $0.append(ms) }; return {}
        })
        try slots.start(); defer { slots.close() }
        let id = try XCTUnwrap(slots.reserve())
        XCTAssertTrue(slots.select(.recoveryOnly, id: id)); slots.recoveryHandshake(id)
        XCTAssertEqual(deadlines.withLock { $0 }, [5000])
    }

    func testRearmingUninstallSlotRejectsStaleTimeouts() throws {
        let callbacks = Mutex<[@Sendable () -> Void]>([])
        let slots = try SetupConnectionSlots(maximumConnections: 3, timeoutMilliseconds: 30_000, timer: { _, fire in
            callbacks.withLock { $0.append(fire) }
            return {}
        })
        try slots.start()
        defer { slots.close() }
        let id = try XCTUnwrap(slots.reserve())
        XCTAssertTrue(slots.select(.uninstallOnly, id: id))
        slots.touch(id)

        let armed = callbacks.withLock { $0 }
        XCTAssertEqual(armed.count, 3)
        for stale in armed.dropLast() { stale() }
        XCTAssertEqual(slots.mode(id), .uninstallOnly)
        let expire = try XCTUnwrap(armed.last)
        expire()
        XCTAssertNil(slots.mode(id))
    }

    func testRecoveryHelloSelectsOneEndpointAndForeignSelectorsPreserveIt() throws {
        let h = Harness(), hello = Reply<UInt64>()
        h.facade.recoveryHello(reply: hello.callback)
        XCTAssertEqual(hello.only, 13); XCTAssertEqual(h.facade.state, .recoveryOnly)
        XCTAssertEqual(h.selections.withLock { $0 }, [.recoveryOnly])
        XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 1)
        XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 1)
        h.dispatchAllowed.withLock { $0 = false }
        for (name, call) in Self.selectors {
            let result = call(h.facade)
            XCTAssertFalse(result.0, name); XCTAssertTrue(result.1, name)
            XCTAssertEqual(h.facade.state, .recoveryOnly, name)
        }
        XCTAssertEqual(status(h.facade, try request()), .some(nil))
        let started = Reply<Data?>(), progress = Reply<Data?>(), repeated = Reply<UInt64>()
        h.facade.startRecovery(Data(), authorization: Data(), reply: started.callback)
        h.facade.recoveryProgress(Data(), reply: progress.callback)
        h.facade.recoveryHello(reply: repeated.callback)
        XCTAssertEqual(started.only, .some(Data([13]))); XCTAssertEqual(progress.only, .some(Data([13])))
        XCTAssertEqual(repeated.only, 13); XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 1)
        XCTAssertEqual(h.recovery.calls.withLock { $0 }, ["start", "progress"])
        XCTAssertEqual(h.recovery.closes.withLock { $0 }, 0); XCTAssertEqual(h.invalidations.withLock { $0 }, 0)
        h.facade.close(); h.facade.close()
        XCTAssertEqual(h.recovery.closes.withLock { $0 }, 1); XCTAssertEqual(h.invalidations.withLock { $0 }, 1)
    }
    func testExistingRecoveryHelloPreservesProgressAfterNewAdmissionCloses() {
        let h = Harness(), hello = Reply<UInt64>(), started = Reply<Data?>()
        h.facade.recoveryHello(reply: hello.callback); XCTAssertEqual(hello.only, 13)
        h.facade.startRecovery(Data(), authorization: Data(), reply: started.callback)
        XCTAssertEqual(started.only, .some(Data([13])))
        h.recoveryAllowed.withLock { $0 = false }
        let repeated = Reply<UInt64>(), progress = Reply<Data?>()
        h.facade.recoveryHello(reply: repeated.callback)
        h.facade.recoveryProgress(Data(), reply: progress.callback)
        XCTAssertEqual(repeated.only, 13); XCTAssertEqual(progress.only, .some(Data([13])))
        XCTAssertEqual(h.facade.state, .recoveryOnly)
        XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 1); XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 1)
        XCTAssertEqual(h.recovery.closes.withLock { $0 }, 0); XCTAssertEqual(h.invalidations.withLock { $0 }, 0)
        XCTAssertEqual(h.recovery.calls.withLock { $0 }, ["start", "progress"])
        h.verified.withLock { $0 = false }; let unverified = Reply<UInt64>()
        h.facade.recoveryHello(reply: unverified.callback)
        XCTAssertEqual(unverified.only, 0); XCTAssertEqual(h.facade.state, .closed)
    }
    func testRecoverySelectorsRefuseOnlyTheCallOnANormalConnection() {
        let h = Harness(); XCTAssertTrue(Self.selectors["helloWithReply:"]!(h.facade).0)
        let hello = Reply<UInt64>(), start = Reply<Data?>(), progress = Reply<Data?>()
        h.facade.recoveryHello(reply: hello.callback)
        h.facade.startRecovery(Data(), authorization: Data(), reply: start.callback)
        h.facade.recoveryProgress(Data(), reply: progress.callback)
        XCTAssertEqual(hello.only, 0); XCTAssertEqual(start.only, .some(nil)); XCTAssertEqual(progress.only, .some(nil))
        XCTAssertEqual(h.facade.state, .normal); XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 0)
        XCTAssertEqual(h.recorder.closes.withLock { $0 }, 0); XCTAssertEqual(h.invalidations.withLock { $0 }, 0)
        XCTAssertTrue(Self.selectors["runtimeProgressWithReply:"]!(h.facade).0)
    }
    func testClosedRecoveryAdmissionRefusesHelloWithoutOpeningTheEndpoint() {
        let h = Harness(); h.recoveryAllowed.withLock { $0 = false }
        let hello = Reply<UInt64>(); h.facade.recoveryHello(reply: hello.callback)
        XCTAssertEqual(hello.only, 0); XCTAssertEqual(h.facade.state, .closed)
        XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 0); XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 0)
        let start = Reply<Data?>(), progress = Reply<Data?>()
        h.facade.startRecovery(Data(), authorization: Data(), reply: start.callback)
        h.facade.recoveryProgress(Data(), reply: progress.callback)
        XCTAssertEqual(start.only, .some(nil)); XCTAssertEqual(progress.only, .some(nil))
        XCTAssertTrue(h.recovery.calls.withLock { $0.isEmpty })
    }
    func testRecoveryAdmissionClosureDuringConstructionClosesTheUninstalledEndpoint() {
        let h = Harness(); h.closeRecoveryWhileOpening.withLock { $0 = true }
        let hello = Reply<UInt64>(); h.facade.recoveryHello(reply: hello.callback)
        XCTAssertEqual(hello.only, 0); XCTAssertEqual(h.facade.state, .closed)
        XCTAssertEqual(h.recovery.closes.withLock { $0 }, 1); XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 0)
    }
    func testRecoveryHelloChecksReleaseOnceBeforePublishingAndDisposesOnFailure() {
        for failure in [nil, "release", "admission"] {
            let h = Harness(), checks = Mutex(0)
            let facade = Facade(verify: { h.peer }, select: { $0 == .recoveryOnly },
                openNormal: { _ in h.recorder }, status: { _ in .unavailable }, openRecovery: { _ in
                    h.recoveryOpens.withLock { $0 += 1 }
                    return h.recovery
                }, checkRecoveryOpening: {
                    checks.withLock { $0 += 1 }
                    XCTAssertEqual(h.recoveryOpens.withLock { $0 }, 1)
                    XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 0)
                    if failure == "release" { throw XPCPeerPolicyError.wrongConnection }
                    if failure == "admission" { h.recoveryAllowed.withLock { $0 = false } }
                }, recoveryAllowed: { h.recoveryAllowed.withLock { $0 } },
                onRecoveryHandshake: { h.recoveryHandshakes.withLock { $0 += 1 } }, invalidate: {})
            defer { facade.close() }
            let first = Reply<UInt64>()
            facade.recoveryHello(reply: first.callback)
            if failure == nil {
                XCTAssertEqual(first.only, AdministrativeSetupInterface.orphanRecoveryVersion)
                let repeated = Reply<UInt64>()
                facade.recoveryHello(reply: repeated.callback)
                XCTAssertEqual(repeated.only, first.only)
                XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 1)
                XCTAssertEqual(h.recovery.closes.withLock { $0 }, 0)
            } else {
                XCTAssertEqual(first.only, 0)
                XCTAssertEqual(facade.state, .closed)
                XCTAssertEqual(h.recoveryHandshakes.withLock { $0 }, 0)
                XCTAssertEqual(h.recovery.closes.withLock { $0 }, 1)
            }
            XCTAssertEqual(checks.withLock { $0 }, 1)
        }
    }
    func testLegacyListenerWithoutNativeRecoveryContextCannotSelectRecovery() {
        let h = Harness(), facade = Facade(verify: { h.peer }, select: { _ in true },
            openNormal: { _ in h.recorder }, status: { _ in .unavailable }, invalidate: {})
        let hello = Reply<UInt64>(); facade.recoveryHello(reply: hello.callback)
        XCTAssertEqual(hello.only, 0); XCTAssertEqual(facade.state, .closed)
    }

}
