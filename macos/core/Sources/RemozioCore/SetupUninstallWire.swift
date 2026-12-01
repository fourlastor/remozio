import Foundation
import RemozioProtocol

/// The local app selects this lane through a peer-checked Setup connection.
@objc public protocol SetupUninstallXPCProtocol {
    func uninstallOffer(reply: @escaping @Sendable (Data?) -> Void)
    func uninstallBegin(_ request: Data, authorization: Data, reply: @escaping @Sendable (Data?) -> Void)
    func uninstallStatus(reply: @escaping @Sendable (Data?) -> Void)
    func uninstallCancel(_ authorization: Data?, reply: @escaping @Sendable (Data?) -> Void)
}

enum SetupUninstallWire {
    static let version: UInt64 = 1
    static let maximumPreviewBytes = 256 * 1024
    private static let small = try! CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9)
    private static let offerLimits = try! CBORLimits(maxBytes: maximumPreviewBytes + 256, maxDepth: 1, maxItems: 11)

    static func begin(_ bytes: Data) throws -> UninstallDrainRequest {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: small),
              Set(fields.keys) == [0, 1, 2, 3], fields[0] == .unsigned(version), fields[1] == .text("setup.uninstall.begin"),
              case .bytes(let offer) = fields[2], offer.count == 16,
              case .bytes(let digest) = fields[3], digest.count == 32 else { throw AdministrativeSetupChannelError.invalidMessage }
        let id = offer.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }
        let request = UninstallDrainRequest(offerID: id, previewDigest: digest)
        guard try begin(request) == bytes else { throw AdministrativeSetupChannelError.invalidMessage }
        return request
    }

    static func begin(_ request: UninstallDrainRequest) throws -> Data {
        guard request.previewDigest.count == 32 else { throw AdministrativeSetupChannelError.invalidMessage }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.begin"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest)]), limits: small)
    }

    static func offer(request: UninstallDrainRequest, preview: UninstallPreview) throws -> Data {
        let bytes = try UninstallDrainRecord.previewBytes(preview)
        guard bytes.count <= maximumPreviewBytes, try UninstallDrainRecord.digest(preview) == request.previewDigest else {
            throw AdministrativeSetupChannelError.invalidMessage
        }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.offer"),
            2: .bytes(ServiceAccountPlan.bytes(request.offerID)), 3: .bytes(request.previewDigest),
            4: .bytes(bytes)]), limits: offerLimits)
    }

    static func status(_ status: UninstallDrainStatus) throws -> Data {
        let value: UInt64
        switch status {
        case .inactive: value = 0
        case .admissionClosed: value = 1
        case .activityQuiesced: value = 2
        case .recoveryRequired: value = 3
        case .retry: value = 4
        }
        return try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .text("setup.uninstall.status"),
            2: .unsigned(value)]), limits: small)
    }
}
