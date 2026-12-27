import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

/// Synthetic public role and host metadata. It does not establish native Root retention or installed code custody.
struct TransportConsumerMetadataFixture {
    let retained: GatewayJournalSetupExchangeTests.Fixture
    let bootstrap: TransportSettingsConsumerBootstrap
    init() throws {
        retained = try .init()
        let r = retained.runtime
        let activity = try ServiceReleaseActivityReference(services: r.services, identities: [
            .transport: .init(device: 1, inode: 100), .gateway: .init(device: 1, inode: 101)])
        let reference = try RuntimePreparationMaterial(materialID: r.material.materialID, services: r.services,
            transportIdentity: r.material.transportIdentity, transportPublicKeyInfo: r.material.transportPublicKeyInfo,
            gateway: r.material.gateway, serviceActivity: activity).reference
        let host = try GatewaySettingsConsumerHostConfiguration(role: .transport, runtime: reference,
            bundlePath: r.plan.bundlePath, codePolicy: r.plan.host.codePolicy)
        bootstrap = try TransportSettingsConsumerBootstrap(base: .init(transport: r.plan.transport.transport, control: r.plan.transport.control,
            wake: r.plan.transport.wake, relayPort: r.plan.transport.relayPort, settingsHost: host))
    }
}

final class TransportSettingsConsumerMetadataTests: XCTestCase, @unchecked Sendable {
    private let limits = try! CBORLimits(maxBytes: 262144, maxDepth: 5, maxItems: 128)
    func testImmutableTransportBootstrapHasFixedRoleAccountPathAndExecutable() throws {
        let f = try TransportConsumerMetadataFixture(), base = f.bootstrap
        XCTAssertEqual(try TransportSettingsConsumerBootstrap.decode(base.base.canonicalBytes).host, base.host)
        XCTAssertEqual(try base.configurationPath, try RuntimePreparationPaths(accountID: base.host.runtime.services.accountID).transportConfiguration)
        try base.validatePath(base.configurationPath)
        for path in ["relative.cbor", "/tmp/transport-host.cbor", try base.configurationPath + "/"] { XCTAssertThrowsError(try base.validatePath(path)) }
        XCTAssertEqual(base.host.consumerExecutableRelativePath, "Contents/Library/LaunchServices/RemozioTransport")
        let gateway = try GatewaySettingsConsumerHostConfiguration(role: .gateway, runtime: base.host.runtime,
            bundlePath: base.host.bundlePath, codePolicy: base.host.codePolicy)
        XCTAssertEqual(gateway.consumerExecutableRelativePath, GatewayJournalSetupServiceConfiguration.executableRelativePath)
    }
    func testLegacyBaseAndMalformedOrWrongRoleMetadataCannotEnterNativeHost() throws {
        let f = try TransportConsumerMetadataFixture(), old = f.retained.runtime.plan.transport
        XCTAssertThrowsError(try TransportSettingsConsumerBootstrap(base: old))
        for bytes in [Data(), old.canonicalBytes, f.bootstrap.base.canonicalBytes + Data([0])] {
            XCTAssertThrowsError(try TransportSettingsConsumerBootstrap.decode(bytes))
        }
        guard case .map(var fields) = try DeterministicCBOR.decode(f.bootstrap.base.canonicalBytes, limits: limits) else { return XCTFail() }
        let h = f.bootstrap.host, gateway = try GatewaySettingsConsumerHostConfiguration(role: .gateway, runtime: h.runtime,
            bundlePath: h.bundlePath, codePolicy: h.codePolicy)
        fields[5] = .bytes(try gateway.encoded)
        XCTAssertThrowsError(try TransportSettingsConsumerBootstrap.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
    }
    func testNativeTransportScopeRefusesOrdinaryOwnedMetadataWithoutChangingIt() throws {
        let f = try TransportConsumerMetadataFixture(), files = try ServiceReleaseActivityFixture()
        let path = files.root.appendingPathComponent("transport-host.cbor"), bytes = f.bootstrap.base.canonicalBytes
        try bytes.write(to: path); try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: path.path)
        XCTAssertThrowsError(try GatewaySettingsConsumerNativeScope.openTransport(path: path.path))
        XCTAssertEqual(try Data(contentsOf: path), bytes)
    }
    func testNativeForwarderChecksAccountBeforeOpeningTheRootConnection() async throws {
        let f = try TransportConsumerMetadataFixture()
        let runtime = try TransportPushRelayRuntime.native(transport: f.bootstrap.base.transport, verifyCurrent: {})
        do { try await runtime.start(); XCTFail() } catch { XCTAssertEqual(error as? ApprovalTransportStartupError, .wrongAccount) }
        try await runtime.closeAndWait()
    }
}
