import Foundation

/// Declares the retained completion table and its reader requirements.
enum MachineUpdateRetainedSetupCompletionStorage {
    static let schemaVersion: Int64 = 26
    static let tableName = "retained_setup_completion_intents_v1"
    static let createSQL = "CREATE TABLE retained_setup_completion_intents_v1(account BLOB PRIMARY KEY CHECK(length(account)=16),id BLOB NOT NULL CHECK(length(id)=16),revision BLOB NOT NULL CHECK(length(revision)=16),record BLOB NOT NULL CHECK(length(record) BETWEEN 1 AND 262144)) STRICT"

    private typealias Record = MachineUpdateRetainedSetupCompletionIntentRecord

    static var readerRequirements: [RetainedReleaseFormat] { get throws {
        try readerRequirements(recordVersions: [Record.currentFormatVersion])
    } }

    private static func readerRequirements(recordVersions: Set<UInt64>) throws -> [RetainedReleaseFormat] {
        try [AuthorityCodeRole.authority, .setupController].flatMap { role in
            try [RetainedReleaseFormat(role: role, name: "authority.installation-preparation", readVersions: [26]),
                 RetainedReleaseFormat(role: role, name: Record.formatName, readVersions: recordVersions)]
        }
    }

    static func requireCarriedFormats(_ candidate: SignedReleaseEvidence, schema: Int64, recordVersions: Set<UInt64>) throws {
        guard recordVersions.contains(Record.incarnationFormatVersion) else { return }
        guard schema == RuntimeMaintenanceWindowStorage.schemaVersion else { throw PreparationStoreError.incompatibleStore }
        try requireReaderFormats(candidate, recordVersions: recordVersions)
    }

    static func requireWriterFormats(_ candidate: SignedReleaseEvidence, schema: Int64) throws {
        let version = Record.incarnationFormatVersion
        try requireCarriedFormats(candidate, schema: schema, recordVersions: [version])
        for role in [AuthorityCodeRole.authority, .setupController] {
            guard let component = candidate.manifest.components.first(where: { $0.role == role }),
                  let format = component.formats.first(where: { $0.name == Record.formatName }),
                  format.writers == (role == .setupController ? [version] : []),
                  format.migrations.isEmpty else { throw PreparationStoreError.incompatibleStore }
        }
    }

    static func requireReaderFormats(_ candidate: SignedReleaseEvidence,
        recordVersions: Set<UInt64> = [MachineUpdateRetainedSetupCompletionIntentRecord.currentFormatVersion]) throws {
        let required = recordVersions.union([Record.currentFormatVersion])
        guard required.isSubset(of: Record.supportedReaderVersions) else { throw PreparationStoreError.incompatibleStore }
        for requirement in try readerRequirements(recordVersions: required) {
            guard let component = candidate.manifest.components.first(where: { $0.role == requirement.role }),
                  let format = component.formats.first(where: { $0.name == requirement.name }),
                  requirement.readVersions.isSubset(of: format.readers) else {
                throw PreparationStoreError.incompatibleStore
            }
        }
    }
}
