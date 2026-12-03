import Foundation

enum UpdateAdmissionProvisioningError: Error, Equatable { case invalidScope, missingFile }

/// Account drains remain distinct from the machine replacement boundary. Callers cannot supply paths.
enum UpdateAdmissionScope: Hashable, Sendable {
    case machine
    case account(Data)

    private static let accountPrefix = "update-admission-"

    static func isAccountFileName(_ name: String) -> Bool {
        name.hasPrefix(accountPrefix) && name.hasSuffix(".lock")
    }

    var fileName: String { get throws {
        switch self {
        case .machine: return UpdateAdmissionBarrier.fileName
        case .account(let id):
            guard id.count == 16 else { throw UpdateAdmissionProvisioningError.invalidScope }
            return Self.accountPrefix + LowercaseHexadecimal.encode(id) + ".lock"
        }
    } }
}
