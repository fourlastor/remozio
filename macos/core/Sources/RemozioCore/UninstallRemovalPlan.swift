import CryptoKit
import Foundation
import RemozioProtocol

/// The removal commitment preserves the reviewed scope after its contents begin to change.
struct UninstallRemovalPlan: Equatable, Sendable {
    enum Effect: Equatable, Sendable {
        case stopJob(UninstallPreview.Job)
        case retireDomain(UninstallPreview.DedicatedAccount)
        case verifyServiceProcesses
        case deleteUser(UninstallPreview.DedicatedAccount)
        case deleteGroup(UninstallPreview.DedicatedAccount)
        case removePlist(UninstallPreview.Job)
        case forgetReceipt(String)
        case unregisterSetup
        case removeProtectedFiles
    }

    // Bump this when changing how a preview becomes the ordered removal effects.
    static let effectsVersion: UInt64 = 2
    static let maximumEffects = 2_048
    static let maximumBytes = SetupUninstallWire.maximumPreviewBytes + 1_024
    private static let limits = try! CBORLimits(maxBytes: maximumBytes, maxDepth: 1, maxItems: 9)

    let drain: UninstallDrainRecord
    let preview: UninstallPreview
    let effects: [Effect]

    init(drain: UninstallDrainRecord, preview: UninstallPreview) throws {
        guard drain.phase == .activityQuiesced,
              try UninstallDrainRecord(phase: drain.phase, preview: preview, admission: drain.admission,
                                       initiatingOwner: drain.initiatingOwner) == drain else {
            throw UninstallDrainError.stalePreview
        }
        let jobs = preview.recordedJobs.filter { $0.accountID != nil }
        let accounts = preview.dedicatedAccounts
        guard jobs.count <= Self.maximumEffects, accounts.count <= Self.maximumEffects,
              Set(jobs.map(\.label)).count == jobs.count,
              Set(accounts.map(\.number)).count == accounts.count,
              jobs.allSatisfy({ job in
                  switch job.kind {
                  case .service(let raw):
                      let role = AuthorityCodeRole(rawValue: raw)
                      return role == .authority || role == .transport || role == .notificationGateway
                  case .gatewayJournalSetup(let intentID):
                      return intentID.count == 16 && job.domainUID == nil && job.plistIdentity != nil &&
                          job.plistDigest?.count == 32 && accounts.contains {
                              $0.accountID == job.accountID && $0.role == ServiceAccountRole.gateway.rawValue && $0.number == job.executionUID
                          }
                  }
              }) else { throw UninstallDrainError.invalidRecord }

        var effects: [Effect] = jobs.map(Effect.stopJob)
        effects += accounts.map(Effect.retireDomain)
        effects.append(.verifyServiceProcesses)
        effects += accounts.map(Effect.deleteUser)
        effects += accounts.map(Effect.deleteGroup)
        effects += jobs.map(Effect.removePlist)
        effects += preview.receiptIdentifiers.map(Effect.forgetReceipt)
        effects += [.unregisterSetup, .removeProtectedFiles]
        guard effects.count <= Self.maximumEffects else { throw UninstallDrainError.invalidRecord }

        self.drain = drain
        self.preview = preview
        self.effects = effects
    }

    var bytes: Data { get throws {
        let previewBytes = try UninstallDrainRecord.previewBytes(preview)
        guard previewBytes.count <= SetupUninstallWire.maximumPreviewBytes else { throw UninstallDrainError.invalidRecord }
        return try DeterministicCBOR.encode(.map([0: .unsigned(1), 1: .bytes(drain.bytes),
            2: .bytes(previewBytes), 3: .unsigned(Self.effectsVersion)]),
                                            limits: Self.limits)
    } }

    var digest: Data { get throws { Data(SHA256.hash(data: try bytes)) } }

    static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              Set(fields.keys) == [0, 1, 2, 3], fields[0] == .unsigned(1), fields[3] == .unsigned(effectsVersion),
              case .bytes(let record) = fields[1], case .bytes(let previewBytes) = fields[2],
              previewBytes.count <= SetupUninstallWire.maximumPreviewBytes else { throw UninstallDrainError.invalidRecord }
        let preview = try JSONDecoder().decode(UninstallPreview.self, from: previewBytes)
        let result = try Self(drain: UninstallDrainRecord.decode(record), preview: preview)
        guard try result.bytes == bytes else { throw UninstallDrainError.invalidRecord }
        return result
    }
}
