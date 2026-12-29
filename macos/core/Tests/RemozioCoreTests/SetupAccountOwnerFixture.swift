import Darwin
import Foundation
import XCTest
@testable import RemozioCore

/// A prepared and registered account on real owned storage, with its own release activity.
final class SetupAccountOwnerFixture {
    let runtime: RuntimeActivationFixture
    let activity: ReleaseActivityFixture
    let installer: ReleaseActivityBarrier

    init() throws {
        runtime = try .init(nativeConsumerHosts: true, phoneAudit: true, auditDelivery: true)
        try runtime.machine.retainRuntimeActivation(runtime.plan)
        _ = try runtime.machine.enrollRuntimeActivation(runtime.plan)
        try runtime.machine.markRuntimeJobsRegistered(runtime.plan)
        activity = try .init(); installer = try activity.open()
        try runtime.machine.close()
    }
    func owner() throws -> SetupAccountOwner {
        try .init(openMachine: { try self.runtime.f.open() }, expectedReleaseDigest: runtime.f.release,
            resume: { _, _ in throw AdministrativeSetupError.unavailable }, accountCodePolicy: runtime.plan.host.codePolicy,
            lookupAccount: { _ in self.runtime.f.identity }, releaseActivity: activity.open())
    }
}
