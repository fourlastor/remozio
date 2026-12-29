import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

/// Uses owned SQLite and synthetic values. These tests do not register jobs or validate installed Root behavior.
final class RuntimeRetainedConfigurationValuesTests: XCTestCase {
    private final class Fixture {
        let f: RuntimeActivationFixture
        let initialization: AuthorityInitializationIntent
        let inventory: InstallationInventory
        let clients: RuntimeActivationClients
        init() throws {
            f = try .init(nativeConsumerHosts: true, phoneRouting: true, phoneAudit: true, auditDelivery: true)
            initialization = try XCTUnwrap(f.machine.initialization(accountID: f.account.accountID))
            inventory = try XCTUnwrap(f.machine.inventory())
            let bundle = try f.plan.configurationBundle(account: f.account, initialization: initialization, inventory: inventory)
            clients = .init(presence: bundle.presenceClient, pairing: bundle.pairingClient, frontend: bundle.frontendClient)
        }
    }
    func testRetainsStartupAndClientBytesWithoutChangingTheInventoryOrActivation() throws {
        let f = try Fixture(), before = try f.f.machine.runtimeActivation(accountID: f.f.account.accountID)
        let plan = f.f.plan
        let bundle = try plan.configurationBundle(account: f.f.account, initialization: f.initialization,
            inventory: f.inventory, clients: f.clients)
        XCTAssertEqual(bundle.command.canonicalBytes, f.f.plan.host.command.canonicalBytes)
        XCTAssertEqual(bundle.transport.canonicalBytes, f.f.plan.transport.canonicalBytes)
        XCTAssertEqual(bundle.presenceClient.canonicalBytes, f.clients.presence.canonicalBytes)
        XCTAssertEqual(bundle.pairingClient.canonicalBytes, f.clients.pairing.canonicalBytes)
        XCTAssertEqual(bundle.frontendClient.canonicalBytes, f.clients.frontend.canonicalBytes)
        XCTAssertEqual(try f.f.machine.inventory(), f.inventory)
        let after = try f.f.machine.runtimeActivation(accountID: f.f.account.accountID)
        XCTAssertEqual(try after.plan?.encoded, try before.plan?.encoded)
        XCTAssertEqual(after.jobsRegistered, before.jobsRegistered)
    }
    func testRejectsAForeignBundleScope() throws {
        let f = try Fixture(), other = try Fixture()
        let plan = f.f.plan
        XCTAssertThrowsError(try plan.configurationBundle(account: f.f.account, initialization: other.initialization,
            inventory: f.inventory, clients: f.clients))
        // Fixtures share the Mac, installation, release and bundle path; only the random revision differs.
        // So `other.inventory` is not foreign in scope. Change each scope field separately instead.
        func inventory(macID: Data? = nil, installationID: Data? = nil, releaseDigest: Data? = nil,
                       bundlePath: String? = nil) throws -> InstallationInventory {
            try InstallationInventory(macID: macID ?? f.inventory.macID,
                installationID: installationID ?? f.inventory.installationID, revision: f.inventory.revision,
                bundlePath: bundlePath ?? f.inventory.bundlePath, releaseDigest: releaseDigest ?? f.inventory.releaseDigest,
                accounts: f.inventory.accounts, services: f.inventory.services, formatVersion: f.inventory.formatVersion)
        }
        // The inventory requires a bundle path that ends in ".app".
        let otherApp = (f.inventory.bundlePath as NSString).deletingLastPathComponent + "/Other.app"
        for foreign in [try inventory(macID: Data(repeating: 9, count: 16)),
                        try inventory(installationID: Data(repeating: 9, count: 16)),
                        try inventory(releaseDigest: Data(repeating: 9, count: 32)),
                        try inventory(bundlePath: otherApp)] {
            XCTAssertThrowsError(try plan.configurationBundle(account: f.f.account, initialization: f.initialization,
                inventory: foreign, clients: f.clients))
        }
        XCTAssertNil(try f.f.machine.runtimeActivation(accountID: f.f.account.accountID).plan)
    }
    func testRejectsEachForeignClient() throws {
        let f = try Fixture(), other = try Fixture()
        for clients in [RuntimeActivationClients(presence: other.clients.presence, pairing: f.clients.pairing, frontend: f.clients.frontend),
                        .init(presence: f.clients.presence, pairing: other.clients.pairing, frontend: f.clients.frontend),
                        .init(presence: f.clients.presence, pairing: f.clients.pairing, frontend: other.clients.frontend)] {
            XCTAssertThrowsError(try f.f.plan.configurationBundle(account: f.f.account, initialization: f.initialization,
                inventory: f.inventory, clients: clients))
        }
        XCTAssertNil(try f.f.machine.runtimeActivation(accountID: f.f.account.accountID).plan)
    }
}
