import Foundation
import RemozioProtocol

/// A normal-lane protocol. The offer and the resulting reservation belong to the authenticated connection.
@objc public protocol SetupRunAdmissionXPCProtocol {
    func setupRunHello(reply: @escaping @Sendable (UInt64) -> Void)
    func offerSetupRun(_ request: Data, reply: @escaping @Sendable (Bool) -> Void)
    func admitSetupRun(_ authorization: Data, reply: @escaping @Sendable (Bool) -> Void)
    func cancelSetupRun(reply: @escaping @Sendable (Bool) -> Void)
}

enum SetupRunWire {
    static let name = "setup.run-admission"
    static let version: UInt64 = 1

    static func supports(_ release: SignedReleaseEvidence) -> Bool {
        [AuthorityCodeRole.app, .setupController].allSatisfy { role in
            release.manifest.components.first { $0.role == role }?.formats.contains {
                $0.name == name && $0.readers.contains(version) && $0.writers.contains(version)
            } == true
        }
    }

    struct Request: Equatable, Sendable {
        let targetUID: UInt32
        let enrollment: AccountEnrollmentRequest
        let fileCustodyAccepted: Bool

        init(targetUID: UInt32, enrollment: AccountEnrollmentRequest, fileCustodyAccepted: Bool) throws {
            guard targetUID > 0, targetUID < UInt32.max, fileCustodyAccepted else {
                throw AdministrativeSetupError.invalidConfiguration
            }
            self.targetUID = targetUID
            self.enrollment = enrollment
            self.fileCustodyAccepted = fileCustodyAccepted
        }

        var bytes: Data { get throws {
            try DeterministicCBOR.encode(.map([0: .unsigned(version), 1: .unsigned(UInt64(targetUID)),
                2: .bytes(enrollment.bytes), 3: .boolean(fileCustodyAccepted)]), limits: Self.limits)
        } }

        static func decode(_ bytes: Data) throws -> Self {
            guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
                  Set(fields.keys) == [0, 1, 2, 3], fields[0] == .unsigned(version),
                  case .unsigned(let raw) = fields[1], let targetUID = UInt32(exactly: raw),
                  case .bytes(let enrollment) = fields[2], case .boolean(let consent) = fields[3] else {
                throw AdministrativeSetupError.invalidConfiguration
            }
            let value = try Self(targetUID: targetUID, enrollment: AccountEnrollmentRequest.decode(enrollment),
                fileCustodyAccepted: consent)
            guard try value.bytes == bytes else { throw AdministrativeSetupError.invalidConfiguration }
            return value
        }

        private static let limits = try! CBORLimits(maxBytes: 1152, maxDepth: 1, maxItems: 12)
    }
}
