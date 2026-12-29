import SQLite3

/// Resolves the authority journal format and its installed feature tier.
enum AuthorityJournalSchema {
    static let recoveryFormat: Int64 = 19
    static let permanentReplayFormat: Int64 = 20
    static let tierTable = "authority_feature_tier_v1"
    static let supportedFormats: ClosedRange<Int64> = 12...permanentReplayFormat

    static func formatVersion(on db: OpaquePointer) throws -> Int64 {
        var statement: OpaquePointer?
        let result = sqlite3_prepare_v2(db, "PRAGMA main.user_version", -1, &statement, nil)
        guard result == SQLITE_OK, let statement else { throw JournalDatabaseError.storage(result) }
        defer { sqlite3_finalize(statement) }
        let step = sqlite3_step(statement)
        guard step != SQLITE_DONE else { throw JournalDatabaseError.incompatibleStore }
        guard step == SQLITE_ROW else { throw JournalDatabaseError.storage(step) }
        return sqlite3_column_int64(statement, 0)
    }

    static func featureTier(on db: OpaquePointer) throws -> Int64 {
        try featureTier(on: db, format: formatVersion(on: db))
    }

    private static func featureTier(on db: OpaquePointer, format: Int64) throws -> Int64 {
        if format < recoveryFormat { return format }
        guard supportedFormats.contains(format) else { throw JournalDatabaseError.incompatibleStore }
        var statement: OpaquePointer?
        let result = sqlite3_prepare_v2(db, "SELECT id,tier FROM main.\(tierTable)", -1, &statement, nil)
        guard result == SQLITE_OK, let statement else { throw JournalDatabaseError.storage(result) }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW,
              sqlite3_column_type(statement, 0) == SQLITE_INTEGER, sqlite3_column_int64(statement, 0) == 1,
              sqlite3_column_type(statement, 1) == SQLITE_INTEGER else { throw JournalDatabaseError.incompatibleStore }
        let tier = sqlite3_column_int64(statement, 1)
        guard (12...18).contains(tier), sqlite3_step(statement) == SQLITE_DONE else {
            throw JournalDatabaseError.incompatibleStore
        }
        return tier
    }

    static func continuityFormat(on db: OpaquePointer) throws
        -> (tier: Int64, hasPairingRecovery: Bool, hasPermanentReplay: Bool, pushRelayTables: [String], authoritySchema: Int64) {
        let format = try formatVersion(on: db)
        let tier = try featureTier(on: db, format: format)
        let hasPairingRecovery = format >= recoveryFormat
        return (tier, hasPairingRecovery, format == permanentReplayFormat, try pushRelayTables(on: db),
                hasPairingRecovery ? format : (tier >= 15 ? tier : min(tier, 13)))
    }

    static func featureTierInTransaction(on db: OpaquePointer) throws -> Int64 {
        guard sqlite3_get_autocommit(db) == 0 else { throw JournalDatabaseError.expiredTransaction }
        return try featureTier(on: db)
    }

    static func recoveryFormatInstalled(on db: OpaquePointer) throws -> Bool {
        let format = try formatVersion(on: db)
        guard supportedFormats.contains(format) else { throw JournalDatabaseError.incompatibleStore }
        return format >= recoveryFormat
    }

    static func permanentReplayInstalled(on db: OpaquePointer) throws -> Bool {
        let format = try formatVersion(on: db)
        guard supportedFormats.contains(format) else { throw JournalDatabaseError.incompatibleStore }
        return format == permanentReplayFormat
    }

    /// The relay tables do not change the journal format. Their presence is the marker, and the continuity
    /// catalog includes them only when all of them exist.
    static func pushRelayInstalled(on db: OpaquePointer) throws -> Bool { try installed(PushRelayJournal.tables, on: db) }

    /// The first Access token creates this table. A journal without it has no token.
    static func pushRelayAccessInstalled(on db: OpaquePointer) throws -> Bool { try installed([PushRelayJournal.accessTable], on: db) }

    /// The first relay secret of a phone creates this table. A journal without it has no phone that may use the relay.
    static func relayPhonesInstalled(on db: OpaquePointer) throws -> Bool { try installed([PushRelayJournal.relayPhonesTable], on: db) }

    /// The first phone that stays behind at an old relay creates this table.
    static func leftPhonesInstalled(on db: OpaquePointer) throws -> Bool { try installed([PushRelayJournal.leftPhonesTable], on: db) }

    /// The relay tables that this journal has. Each group has its own marker, so a newer group never makes an older journal invalid.
    static func pushRelayTables(on db: OpaquePointer) throws -> [String] {
        let relay = try pushRelayInstalled(on: db), access = try pushRelayAccessInstalled(on: db)
        let relayPhones = try relayPhonesInstalled(on: db), leftPhones = try leftPhonesInstalled(on: db)
        guard relay || !(access || relayPhones || leftPhones) else { throw JournalDatabaseError.incompatibleStore }
        return (relay ? PushRelayJournal.tables : []) + (access ? [PushRelayJournal.accessTable] : [])
            + (relayPhones ? [PushRelayJournal.relayPhonesTable] : []) + (leftPhones ? [PushRelayJournal.leftPhonesTable] : [])
    }

    private static func installed(_ tables: [String], on db: OpaquePointer) throws -> Bool {
        var statement: OpaquePointer?
        let names = tables.map { "'\($0)'" }.joined(separator: ",")
        let result = sqlite3_prepare_v2(db, "SELECT count(*) FROM main.sqlite_schema WHERE type='table' AND name IN (\(names))",
            -1, &statement, nil)
        guard result == SQLITE_OK, let statement else { throw JournalDatabaseError.storage(result) }
        defer { sqlite3_finalize(statement) }
        guard sqlite3_step(statement) == SQLITE_ROW else { throw JournalDatabaseError.incompatibleStore }
        switch Int(sqlite3_column_int64(statement, 0)) {
        case 0: return false
        case tables.count: return true
        default: throw JournalDatabaseError.incompatibleStore
        }
    }

    static func setFeatureTier(_ tier: Int64, on db: OpaquePointer) throws {
        guard sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE else { throw JournalDatabaseError.readOnly }
        guard (12...18).contains(tier) else { throw JournalDatabaseError.incompatibleStore }
        if try formatVersion(on: db) >= recoveryFormat {
            _ = try featureTier(on: db)
            try execute("UPDATE main.\(tierTable) SET tier=\(tier) WHERE id=1", on: db)
            guard sqlite3_changes(db) == 1 else { throw JournalDatabaseError.incompatibleStore }
        } else {
            try execute("PRAGMA main.user_version=\(tier)", on: db)
        }
    }

    /// The first authorized stage and this format transition share the same checkpointed write.
    static func installRecoveryFormat(on db: OpaquePointer) throws {
        guard sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE else { throw JournalDatabaseError.readOnly }
        let format = try formatVersion(on: db)
        if try recoveryFormatInstalled(on: db) { return }
        guard (12...18).contains(format) else { throw JournalDatabaseError.incompatibleStore }
        try execute("""
            CREATE TABLE main.\(tierTable) (
                id INTEGER PRIMARY KEY CHECK(id=1),
                tier INTEGER NOT NULL CHECK(tier BETWEEN 12 AND 18)
            ) STRICT;
            INSERT INTO main.\(tierTable) VALUES(1,\(format));
            """, on: db)
        try PairingRecoveryStageJournal.createStorage(on: db)
        try execute("PRAGMA main.user_version=\(recoveryFormat)", on: db)
    }

    static func installPermanentReplayFormat(on db: OpaquePointer) throws {
        guard sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE else { throw JournalDatabaseError.readOnly }
        guard try featureTier(on: db) >= 15, try !permanentReplayInstalled(on: db) else {
            throw JournalDatabaseError.incompatibleStore
        }
        try installRecoveryFormat(on: db)
        try PermanentReplayJournal.seed(on: db)
        try execute("PRAGMA main.user_version=\(permanentReplayFormat)", on: db)
    }

    /// The first push relay write creates its tables in the same checkpointed transaction.
    static func installPushRelayTables(on db: OpaquePointer) throws {
        guard sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE else { throw JournalDatabaseError.readOnly }
        if try pushRelayInstalled(on: db) { return }
        try PushRelayJournal.createStorage(on: db)
    }

    private static func execute(_ sql: String, on db: OpaquePointer) throws {
        let result = sqlite3_exec(db, sql, nil, nil, nil)
        guard result == SQLITE_OK else { throw JournalDatabaseError.storage(result) }
    }
}
