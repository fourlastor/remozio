import Foundation
import os
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class RetainedSetupTransportStartupViewTests: XCTestCase {
    private typealias Client = RetainedSetupTransportStartupClient
    private typealias Mode = RetainedSetupTransportStartupMode
    private typealias Projection = RetainedSetupTransportStartupProjection
    private typealias Digests = RetainedSetupTransportHealthDigests
    private typealias Scope = RetainedSetupTransportStartupScope

    private func retainedHost() throws -> GatewaySettingsConsumerHostConfiguration {
        let fixture = try RetainedSetupConsumerHostArchiveTests.Fixture()
        return try GatewaySettingsConsumerHostConfiguration.decodeForReleaseArchive(fixture.bytes(stage: 3))
    }

    func testNoRetainedBindingKeepsOrdinaryWithoutNewCalls() async throws {
        let fixture = try RetainedSetupConsumerHostArchiveTests.Fixture()
        let host = try fixture.f.host(.transport, runtime: fixture.reference)
        let selection = try await Client.select(host: host, requireCurrent: { XCTFail("Unexpected retained scope check") },
            read: { _, _, _ in XCTFail("Unexpected Authority call"); return (0, nil) })
        XCTAssertEqual(selection, .ordinary)
    }

    func testMarkerOnRetainedPlanSelectsOrdinary() async throws {
        let selection = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, _ in
            await self.ownedReply(scope: scope, challenge: challenge, projection: .ordinary)
        })
        XCTAssertEqual(selection, .ordinary)
    }

    func testBindingWithoutRetainedPlanRefusesStartup() throws {
        try requireStoreRefusal(corrupt: false) {
            XCTAssertEqual($0 as? RuntimeActivationError, .incomplete)
        }
    }

    func testCorruptRetainedPlanNeverSelectsOrdinary() throws {
        try requireStoreRefusal(corrupt: true) {
            XCTAssertEqual($0 as? PreparationStoreError, .corruptRecord)
        }
    }

    private func requireStoreRefusal(corrupt: Bool, verify: (Error) -> Void) throws {
        try MachineUpdateReplacementTests.withRefusedRetainedTransportStartupPlan(corrupt: corrupt) { scope, readMode in
            XCTAssertThrowsError(try readMode()) { verify($0) }
            let endpoint = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {}, classify: readMode)
            let result = OSAllocatedUnfairLock<Client.Reply>(initialState: (UInt64.max, nil))
            endpoint.readTransportStartupMode(Data(repeating: 7, count: 32)) { mode, digest in
                result.withLock { $0 = (mode, digest) }
            }
            let reply = result.withLock { $0 }
            XCTAssertEqual(reply.0, 0)
            XCTAssertNil(reply.1)
        }
    }

    func testRetainedPlanWithoutMarkerSelectsActivationHealth() async throws {
        let digests = try Digests(activationPlan: Data(repeating: 8, count: 32), inventory: Data(repeating: 9, count: 32))
        let selection = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, _ in
            await self.ownedReply(scope: scope, challenge: challenge, projection: .activationHealth(digests))
        })
        XCTAssertEqual(selection, .activationHealth(digests))
    }

    func testPendingPromotionWaitsAndRetiresWithoutConstructingAnOwner() async throws {
        var waits = 0
        let opened: Bool? = try await GatewaySettingsTransportHost.routeStartup(host: retainedHost(), requireCurrent: {},
            read: { scope, challenge, _ in try Projection.promotionPending.reply(scope: scope, challenge: challenge) },
            promotionPending: { waits += 1 },
            ordinary: { XCTFail("Pending promotion opened ordinary service"); return false },
            health: { _ in XCTFail("Pending promotion opened activation health"); return false })
        XCTAssertNil(opened)
        XCTAssertEqual(waits, 1)
    }

    func testPendingPromotionPollsThroughAuthorityRetirementAndStopsOnOrdinary() async throws {
        var reads = 0
        var pauses = 0
        try await Client.waitForPromotion(read: {
            reads += 1
            if reads == 1 { return .promotionPending }
            if reads == 2 { throw MachineUpdateConsumerHealthChannelError.closed }
            return .ordinary
        }, pause: { pauses += 1 })
        XCTAssertEqual(reads, 3)
        XCTAssertEqual(pauses, 2)
    }

    func testAuthenticationFailureNeverSelectsOrdinary() async throws {
        do {
            _ = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { _, _, _ in
                throw XPCPeerPolicyError.wrongPeer
            })
            XCTFail("Unauthenticated startup selected a mode")
        } catch {
            guard case .wrongPeer? = error as? XPCPeerPolicyError else { return XCTFail("Expected peer refusal") }
        }
    }

    func testMissingReplyNeverSelectsOrdinary() async throws {
        try await requireRefusal(.invalidReply, read: { _, _, _ in (0, nil) })
    }

    func testDigestForAnotherChallengeNeverSelectsOrdinary() async throws {
        try await requireRefusal(.invalidReply, read: { scope, challenge, _ in
            var different = challenge
            different[different.startIndex] ^= 1
            return try Projection.ordinary.reply(scope: scope, challenge: different)
        })
    }

    func testLateValidReplyNeverSelectsOrdinary() async throws {
        let instant = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        do {
            _ = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, deadline in
                instant.withLock { $0 = deadline }
                return try Projection.ordinary.reply(scope: scope, challenge: challenge)
            }, now: { instant.withLock { $0 } })
            XCTFail("Late reply selected a mode")
        } catch {
            XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, .timedOut)
        }
    }

    func testAuthorityRefusesBeforeReadingOnPeerFailure() async throws {
        let scope = try XCTUnwrap(Scope.select(retainedHost()))
        let endpoint = RetainedSetupTransportStartupEndpoint(scope: scope,
            authenticate: { throw XPCPeerPolicyError.wrongPeer },
            classify: { XCTFail("Unauthenticated peer read state"); return .ordinary })
        let reply: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.readTransportStartupMode(Data(repeating: 4, count: 32)) { continuation.resume(returning: ($0, $1)) }
        }
        XCTAssertEqual(reply.0, 0)
        XCTAssertNil(reply.1)
    }

    func testAuthorityConsumesTheConnectionAfterOneRead() async throws {
        let scope = try XCTUnwrap(Scope.select(retainedHost()))
        let reads = OSAllocatedUnfairLock(initialState: 0)
        let endpoint = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {},
            classify: { reads.withLock { $0 += 1 }; return .ordinary })
        let challenge = Data(repeating: 4, count: 32)
        let first: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.readTransportStartupMode(challenge) { continuation.resume(returning: ($0, $1)) }
        }
        let second: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.readTransportStartupMode(challenge) { continuation.resume(returning: ($0, $1)) }
        }
        XCTAssertEqual(first.0, Mode.ordinary.rawValue)
        XCTAssertEqual(first.1, try Projection.ordinary.reply(scope: scope, challenge: challenge).1)
        let ordinary = try XCTUnwrap(first.1)
        let fields = try DeterministicCBOR.decode(ordinary, limits: .init(maxBytes: 128, maxDepth: 1, maxItems: 7))
        guard case .map(let map) = fields else { return XCTFail("Expected startup reply") }
        XCTAssertEqual(Set(map.keys), [0])
        XCTAssertEqual(second.0, 0)
        XCTAssertNil(second.1)
        XCTAssertEqual(reads.withLock { $0 }, 1)
    }

    func testSwappedHealthDigestsDoNotMatchTheBoundReply() async throws {
        try await requireRefusal(.invalidReply, read: { scope, challenge, _ in
            let plan = Data(repeating: 8, count: 32), inventory = Data(repeating: 9, count: 32)
            let projection = try Projection.activationHealth(.init(activationPlan: plan, inventory: inventory))
            let (rawMode, data) = try projection.reply(scope: scope, challenge: challenge)
            let encoded = try XCTUnwrap(data)
            let limits = try CBORLimits(maxBytes: 128, maxDepth: 1, maxItems: 7)
            guard case .map(var fields) = try DeterministicCBOR.decode(encoded, limits: limits) else {
                XCTFail("Expected startup reply")
                return (0, nil)
            }
            fields[1] = .bytes(inventory)
            fields[2] = .bytes(plan)
            return (rawMode, try DeterministicCBOR.encode(.map(fields), limits: limits))
        })
    }

    func testHealthExchangeRefusesThePlanDigestFromAnotherActivation() async throws {
        let host = try retainedHost(), scope = try XCTUnwrap(Scope.select(host))
        let inventory = Data(repeating: 9, count: 32)
        let expected = try Digests(activationPlan: Data(repeating: 8, count: 32), inventory: inventory)
        let changed = try Digests(activationPlan: Data(repeating: 10, count: 32), inventory: inventory)
        let projection = try await Client.select(host: host, requireCurrent: {}, read: { scope, challenge, _ in
            try Projection.activationHealth(changed).reply(scope: scope, challenge: challenge)
        })
        guard case .activationHealth(let digests) = projection else { return XCTFail("Expected health-only projection") }
        let endpoint = RetainedSetupHealthXPCEndpoint(pin: try digests.pin(scope: scope), verifyInvocation: {},
            validateScope: {}, answer: { _ in XCTFail("A different plan reached the signer"); return Data() })
        let _: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.healthHello { continuation.resume(returning: ($0, $1)) }
        }
        let request = try MachineUpdateRetainedSetupHealthEvidence.activationChallenge(nonce: Data(repeating: 7, count: 32),
            expected: expected.pin(scope: scope).requirement)
        let response: Data? = await withCheckedContinuation { continuation in
            endpoint.checkUpdateHealth(request) { continuation.resume(returning: $0) }
        }
        XCTAssertNil(response)
    }

    private func ownedReply(scope: Scope, challenge: Data, projection: Projection) async -> Client.Reply {
        let view = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {}, classify: { projection })
        return await withCheckedContinuation { continuation in
            view.readTransportStartupMode(challenge) { continuation.resume(returning: ($0, $1)) }
        }
    }

    private func requireRefusal(_ expected: MachineUpdateConsumerHealthChannelError, read: @escaping Client.Read) async throws {
        do {
            _ = try await Client.select(host: retainedHost(), requireCurrent: {}, read: read)
            XCTFail("Invalid reply selected a mode")
        } catch {
            XCTAssertEqual(error as? MachineUpdateConsumerHealthChannelError, expected)
        }
    }
}
