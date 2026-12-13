import CryptoKit
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class AuthorityPhonePushStartupConfigurationTests: XCTestCase {
    private func configuration(key: Data? = nil) throws -> AuthorityPhonePushStartupConfiguration {
        try .init(projectID: "project", senderID: "123", packageName: "dev.sebastiano.remozio.android",
            gatewayReceiptPublicKey: key ?? P256.Signing.PrivateKey().publicKey.x963Representation,
            maximumControls: 17, candidateLifetimeMilliseconds: 42_000)
    }
    func testOptInRoundTripPreservesProviderAndClockPolicy() throws {
        let config = try configuration(), epoch = UUID(), policy = try config.journalPolicy(clockEpoch: epoch)
        XCTAssertEqual(try AuthorityPhonePushStartupConfiguration.decode(config.canonicalBytes).canonicalBytes, config.canonicalBytes)
        XCTAssertEqual(policy.clockEpoch, epoch); XCTAssertEqual(policy.maximumControls, 17)
        XCTAssertEqual(policy.candidateLifetimeMillis, 42_000)
    }
    func testMalformedClosedConfigurationAndResourceBoundsAreRejected() throws {
        let original = try configuration(), limits = try CBORLimits(maxBytes: 4096, maxDepth: 2, maxItems: 32)
        guard case .map(let fields) = try DeterministicCBOR.decode(original.canonicalBytes, limits: limits) else { return XCTFail() }
        for (field, value): (UInt64, CBORValue) in [(0,.unsigned(2)),(1,.text("bad project")),(2,.text("123x")),
            (3,.text("invalid")),(4,.bytes(Data(repeating:0,count:65))),(5,.unsigned(1)),(5,.unsigned(100_001)),
            (6,.unsigned(0)),(6,.unsigned(86_400_001)),(7,.null)] {
            var changed = fields; changed[field] = value
            XCTAssertThrowsError(try AuthorityPhonePushStartupConfiguration.decode(DeterministicCBOR.encode(.map(changed), limits: limits)))
        }
    }
    func testReceiptKeyCannotBeTheRootAuthorityKey() throws {
        let id = Data(repeating: 1, count: 16), key = P256.Signing.PrivateKey().publicKey.x963Representation
        let registration = try GatewayRegistrationIdentity(ownerID: id, macID: id, accountID: id, gatewayID: id,
            lifecycleEpoch: id, rootPublicKey: key)
        XCTAssertThrowsError(try configuration(key: key).requireDistinctReceiptKey(registration))
    }
}
