import Foundation
import RemozioProtocol

struct RetainedSetupTransportHealthDigests: Equatable, Sendable {
    let activationPlan: Data
    let inventory: Data

    init(activationPlan: Data, inventory: Data) throws {
        guard activationPlan.count == 32, inventory.count == 32 else {
            throw MachineUpdateConsumerHealthChannelError.invalidReply
        }
        self.activationPlan = activationPlan
        self.inventory = inventory
    }

    init(plan: RuntimeRetainedSetupActivationPlan, inventory: InstallationInventory) throws {
        try self.init(activationPlan: MachineUpdateActivationRecord.digest(plan.encoded),
            inventory: MachineUpdateActivationRecord.digest(inventory.canonicalBytes))
    }

    func pin(scope: RetainedSetupTransportStartupScope) throws -> MachineUpdateRetainedSetupHealthPin {
        try .init(requirement: .init(binding: scope.binding, activationPlanDigest: activationPlan,
            inventoryDigest: inventory, role: .transport, executionUID: scope.job.declaration.executionUID,
            code: scope.transportCode, publicKey: scope.reference.transportPublicKeyX963), job: scope.job)
    }
}

/// Health-only carries the digests required for the exact retained health pin.
enum RetainedSetupTransportStartupProjection: Equatable, Sendable {
    case ordinary
    case promotionPending
    case activationHealth(RetainedSetupTransportHealthDigests)

    var mode: RetainedSetupTransportStartupMode {
        switch self {
        case .ordinary: .ordinary
        case .promotionPending: .promotionPending
        case .activationHealth: .activationHealth
        }
    }

    func reply(scope: RetainedSetupTransportStartupScope, challenge: Data) throws -> (UInt64, Data?) {
        var fields: [UInt64: CBORValue] = [0: .bytes(try scope.digest(projection: self, challenge: challenge))]
        if case .activationHealth(let digests) = self {
            fields[1] = .bytes(digests.activationPlan)
            fields[2] = .bytes(digests.inventory)
        }
        return (mode.rawValue, try DeterministicCBOR.encode(.map(fields), limits: Self.limits))
    }

    static func decodeReply(mode: UInt64, data: Data?, scope: RetainedSetupTransportStartupScope,
        challenge: Data) throws -> Self {
        let refusal = MachineUpdateConsumerHealthChannelError.invalidReply
        guard let data, let decoded = try? DeterministicCBOR.decode(data, limits: Self.limits),
              case .map(let fields) = decoded, case .bytes(let supplied) = fields[0] else { throw refusal }
        let projection: Self
        switch RetainedSetupTransportStartupMode(rawValue: mode) {
        case .ordinary where Set(fields.keys) == [0]:
            projection = .ordinary
        case .promotionPending where Set(fields.keys) == [0]:
            projection = .promotionPending
        case .activationHealth where Set(fields.keys) == [0, 1, 2]:
            guard case .bytes(let plan) = fields[1], case .bytes(let inventory) = fields[2] else { throw refusal }
            projection = .activationHealth(try .init(activationPlan: plan, inventory: inventory))
        default:
            throw refusal
        }
        guard supplied == (try scope.digest(projection: projection, challenge: challenge)) else { throw refusal }
        return projection
    }

    private static var limits: CBORLimits { get throws { try .init(maxBytes: 128, maxDepth: 1, maxItems: 7) } }

}
