import Foundation
import os
import XCTest
@testable import RemozioCore

final class RetainedSetupTransportStartupViewTests: XCTestCase {
    private typealias Client = RetainedSetupTransportStartupClient
    private typealias Mode = RetainedSetupTransportStartupMode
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
        let mode = try Mode.select(registered: true)
        let selection = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, _ in
            try await self.ownedReply(scope: scope, challenge: challenge, mode: mode)
        })
        XCTAssertEqual(selection, .ordinary)
    }

    func testBindingWithoutRetainedPlanRefusesStartup() async throws {
        let scope = try XCTUnwrap(Scope.select(retainedHost()))
        let view = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {},
            classify: { try Mode.select(registered: nil) })
        let result: Client.Reply = await withCheckedContinuation { continuation in
            view.readTransportStartupMode(Data(repeating: 7, count: 32)) { continuation.resume(returning: ($0, $1)) }
        }
        XCTAssertEqual(result.0, 0)
        XCTAssertNil(result.1)
    }

    func testCorruptRetainedPlanNeverSelectsOrdinary() throws {
        try MachineUpdateReplacementTests.withCorruptRetainedTransportStartupPlan { scope, readMode in
            XCTAssertThrowsError(try readMode()) {
                XCTAssertEqual($0 as? PreparationStoreError, .corruptRecord)
            }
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
        let mode = try Mode.select(registered: false)
        let selection = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, _ in
            try await self.ownedReply(scope: scope, challenge: challenge, mode: mode)
        })
        XCTAssertEqual(selection, .activationHealth)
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
            return (Mode.ordinary.rawValue, try scope.digest(mode: .ordinary, challenge: different))
        })
    }

    func testLateValidReplyNeverSelectsOrdinary() async throws {
        let instant = OSAllocatedUnfairLock(initialState: ContinuousClock.now)
        do {
            _ = try await Client.select(host: retainedHost(), requireCurrent: {}, read: { scope, challenge, deadline in
                instant.withLock { $0 = deadline }
                return (Mode.ordinary.rawValue, try scope.digest(mode: .ordinary, challenge: challenge))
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
            classify: { reads.withLock { $0 += 1 }; return .activationHealth })
        let challenge = Data(repeating: 4, count: 32)
        let first: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.readTransportStartupMode(challenge) { continuation.resume(returning: ($0, $1)) }
        }
        let second: Client.Reply = await withCheckedContinuation { continuation in
            endpoint.readTransportStartupMode(challenge) { continuation.resume(returning: ($0, $1)) }
        }
        XCTAssertEqual(first.0, Mode.activationHealth.rawValue)
        XCTAssertEqual(first.1, try scope.digest(mode: .activationHealth, challenge: challenge))
        XCTAssertEqual(second.0, 0)
        XCTAssertNil(second.1)
        XCTAssertEqual(reads.withLock { $0 }, 1)
    }

    private func ownedReply(scope: Scope, challenge: Data, mode: Mode) async throws -> Client.Reply {
        let view = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {}, classify: { mode })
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
