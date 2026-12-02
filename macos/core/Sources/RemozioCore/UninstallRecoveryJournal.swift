import Darwin
import Foundation

struct UninstallRecoveryJournal {
    enum Record {
        case authority, purgeIntent, rootRemoval, shortcutRemoval, purgeComplete, closing
        case receipt(String)

        var name: String {
            switch self {
            case .authority: "recovery-authority.json"
            case .purgeIntent: "purge-intent.json"
            case .rootRemoval: "purge-root-removal.json"
            case .shortcutRemoval: "purge-shortcut-removal.json"
            case .purgeComplete: "purge-complete.json"
            case .closing: "closing-custody.json"
            case .receipt(let installation): "receipt-" + installation + ".json"
            }
        }

        func validate() throws {
            if case let .receipt(installation) = self, !Self.isInstallationName(installation) {
                throw UninstallDrainError.invalidRecord
            }
        }

        static func isInstallationName(_ name: String) -> Bool {
            name.utf8.count == 32 && name.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        }
    }

    let directory: ProtectedSetupDirectory
    let owner: uid_t

    func read<Value: Codable & Equatable>(_ record: Record, as: Value.Type) throws -> Value? {
        try record.validate()
        try directory.validate()
        let bytes = try ProtectedServiceConfiguration.readOptionalPrivate(anchor: directory.path,
            relativePath: record.name, owner: owner)
        try directory.validate()
        guard let bytes else { return nil }
        let value = try JSONDecoder().decode(Value.self, from: bytes)
        guard try Self.encode(value) == bytes else { throw UninstallDrainError.invalidRecord }
        return value
    }

    func publish<Value: Codable & Equatable>(_ value: Value, as record: Record,
                                             verify: () throws -> Void) throws {
        _ = try AdministrativeSetupPublication.publish(Self.encode(value), file: .uninstallRecovery(record),
            directory: directory, owner: owner, verify: verify)
        guard try read(record, as: Value.self) == value else { throw UninstallDrainError.invalidRecord }
    }

    private static func encode<Value: Encodable>(_ value: Value) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return try encoder.encode(value)
    }
}
