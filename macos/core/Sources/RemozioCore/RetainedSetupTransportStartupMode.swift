import Foundation
import RemozioProtocol

enum RetainedSetupTransportStartupMode: UInt64, Sendable {
    case ordinary = 1
    case activationHealth = 2
}

/// Both peers derive this scope from their own protected bootstrap. The request never selects a job or key.
struct RetainedSetupTransportStartupScope: Sendable {
    let binding: RuntimeRetainedSetupReleaseBinding
    let job: InstalledAccountJobManifest
    let authorityCode: AuthorityCodeEntry
    let transportCode: AuthorityCodeEntry
    let reference: RuntimeMaterialReference

    static func select(_ host: GatewaySettingsConsumerHostConfiguration) throws -> Self? {
        guard host.role == .transport else { throw GatewayPreparationError.changedScope }
        guard let binding = host.retainedSetupBinding else { return nil }
        guard host.policyStage == .startup,
              let authorityCode = host.codePolicy.entries.first(where: { $0.role == .authority && $0.active }) else {
            throw GatewayPreparationError.changedScope
        }
        let job = try GatewaySettingsNativeHostPlan(host: host).job(.transport)
        return Self(binding: binding, job: job, authorityCode: authorityCode,
            transportCode: host.consumerCode, reference: host.runtime)
    }

    func require(_ plan: RuntimeRetainedSetupActivationPlan) throws {
        guard plan.retainedSetupBinding == binding, plan.reference == reference,
              plan.transportJob.bytes == job.bytes,
              plan.host.codePolicy.entries.contains(authorityCode),
              plan.host.codePolicy.entries.contains(transportCode) else { throw GatewayPreparationError.changedScope }
    }

    func digest(projection: RetainedSetupTransportStartupProjection, challenge: Data) throws -> Data {
        guard challenge.count == 32 else { throw MachineUpdateRoleChallengeError.invalidMessage }
        let digest = MachineUpdateActivationRecord.digest
        var fields: [UInt64: CBORValue] = [0: .text("dev.remozio.retained-setup-transport-startup"),
            1: .unsigned(2), 2: .bytes(try digest(binding.encoded)), 3: .bytes(digest(job.bytes)),
            4: .bytes(authorityCode.codeDirectoryHash), 5: .bytes(transportCode.codeDirectoryHash),
            6: .unsigned(projection.mode.rawValue), 7: .bytes(challenge)]
        if case .activationHealth(let digests) = projection {
            fields[8] = .bytes(digests.activationPlan)
            fields[9] = .bytes(digests.inventory)
        }
        let bytes = try DeterministicCBOR.encode(.map(fields),
            limits: .init(maxBytes: 512, maxDepth: 1, maxItems: 21))
        return digest(bytes)
    }
}

@objc protocol RetainedSetupTransportStartupXPCProtocol {
    func readTransportStartupMode(_ challenge: Data, reply: @escaping @Sendable (UInt64, Data?) -> Void)
}
