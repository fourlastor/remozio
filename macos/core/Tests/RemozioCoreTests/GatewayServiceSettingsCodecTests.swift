import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class GatewayServiceSettingsCodecTests: XCTestCase {
    private let limits = try! CBORLimits(maxBytes: 65536, maxDepth: 8, maxItems: 256)
    private func settings() throws -> GatewayServiceSettings {
        try .init(delivery: .init(maximumFlights: 2, minimumSendIntervalMillis: 1000,
                retryBaseDelayMillis: 2000, maximumRetryBackoffMillis: 4000),
            probe: .init(maximumAttempts: 2, minimumRetryDelayMillis: 1000, maximumTTLSeconds: 300),
            wake: .init(maximumEntries: 16, maximumAttempts: 3, minimumEnrollmentIntervalMillis: 1000, maximumLifetimeMillis: 300000, maximumTTLSeconds: 300),
            maximumOperations: 5, handshakeTimeoutMillis: 3456, authorityLeaseMillis: 20000, providerTimeoutSeconds: 15,
            schedulerRetryMillis: 4321, maximumStoredControls: 5000, maximumPendingPerEnrollment: 3,
            maximumCandidateLifetimeMillis: 360000, databaseBusyMillis: 2000)
    }
    private func changed(_ bytes: Data, _ edit: (inout [UInt64: CBORValue]) throws -> Void) throws -> Data {
        guard case .map(var fields) = try DeterministicCBOR.decode(bytes, limits: limits) else { throw GatewayPreparationError.invalidRecord }
        try edit(&fields); return try DeterministicCBOR.encode(.map(fields), limits: limits)
    }
    func testSettingsRoundTrip() throws {
        let bytes = try settings().setupBytes, restored = try GatewayServiceSettings.decodeSetupBytes(bytes)
        XCTAssertEqual(try restored.setupBytes, bytes)
        XCTAssertEqual(restored.maximumOperations, 5); XCTAssertEqual(restored.providerTimeoutSeconds, 15)
        XCTAssertEqual(restored.maximumCandidateLifetimeMillis, 360000); XCTAssertEqual(restored.databaseBusyMillis, 2000)
    }
    func testSettingsBoundsAndVersionAreCheckedIndependently() throws {
        let bytes = try settings().setupBytes
        XCTAssertThrowsError(try GatewayServiceSettings.decodeSetupBytes(changed(bytes) { $0[0] = .unsigned(2) }))
        let invalid = try changed(bytes) { fields in
            guard case .map(var settings) = fields[2] else { throw GatewayPreparationError.invalidRecord }
            settings[8] = .unsigned(UInt64(UInt32.max)); fields[2] = .map(settings)
        }
        XCTAssertThrowsError(try GatewayServiceSettings.decodeSetupBytes(invalid))
        XCTAssertThrowsError(try GatewayServiceSettings.decodeSetupBytes(Data(repeating: 0, count: 4097)))
    }
}
