import CryptoKit
import Foundation
import RemozioProtocol
import SQLite3

public enum PushRelayJournalError: Error, Equatable {
    case notConfigured, phoneLimit, unknownPhone, corruptData, revocationLimit
}

/// The owner's relay and what the relay last reported about itself.
public struct PushRelaySettings: Equatable, Sendable {
    public let endpoint: PushRelayEndpoint
    /// Set after a successful `info` call to the same endpoint. Phones must use this Firebase project and package.
    public let projectID: String?
    public let packageName: String?
    let access: PushRelayAccessToken?
}

/// One paired phone's push registration at the relay.
struct PushRelayPhone: Equatable, Sendable {
    enum State: Int64, Sendable {
        /// The relay does not have this token yet.
        case register = 0
        /// The relay has the token. The relay must send the challenge.
        case challenge = 1
        /// The relay sent the challenge. The phone must return the proof before the candidate expires.
        case awaitingProof = 2
        /// The phone proved that it received the challenge. Wakes go to this phone.
        case active = 3
    }
    let phoneID: Data
    let enrollmentEpoch: Data
    let token: String
    /// The canonical `GatewayTokenCandidate` payload. Its binding is what the phone proves.
    let candidate: Data
    let state: State
    var handle: Data { PushRelayJournal.handle(phoneID: phoneID, enrollmentEpoch: enrollmentEpoch) }
}

/// The relay access of one paired phone. It does not depend on push: a dead push token does not end it.
struct RelayPhone: Equatable, Sendable {
    let phoneID: Data
    let enrollmentEpoch: Data
    /// SHA-256 of the secret that only the phone has.
    let secretHash: Data
    let state: PhoneRelayRoute.State
    var handle: Data { PushRelayJournal.handle(phoneID: phoneID, enrollmentEpoch: enrollmentEpoch) }
}

/// Push relay state in the authority journal. It uses the caller's write transaction and its continuity checkpoint.
/// The relay sees only the handle, a hash of the phone and enrollment identifiers, never the identifiers themselves.
struct PushRelayJournal {
    static let settingsTable = "push_relay_settings_v1"
    static let phonesTable = "push_relay_phones_v1"
    static let revocationsTable = "push_relay_revocations_v1"
    static let tables = [settingsTable, phonesTable, revocationsTable]
    /// Not in `tables`: a journal from before the Access token has only those, and stays valid.
    static let accessTable = "push_relay_access_v1"
    /// Not in `tables`, for the same reason. The first secret of a phone creates it.
    static let relayPhonesTable = "phone_relay_secrets_v1"
    /// Not in `tables`, for the same reason. The first phone that stays behind at an old relay creates it.
    static let leftPhonesTable = "push_relay_left_phones_v1"
    /// Fewer than `maximumRevocations`, so their removals never leave unpairing without a place.
    static let maximumLeftPhones = 128
    /// The relay refuses a 17th phone for one Mac.
    static let maximumPhones = 16
    static let maximumRevocations = 256
    private static let handleDomain = Data("remozio/push-relay-phone/v1\0".utf8)

    let db: OpaquePointer

    static func handle(phoneID: Data, enrollmentEpoch: Data) -> Data {
        Data(SHA256.hash(data: handleDomain + phoneID + enrollmentEpoch))
    }

    static func createStorage(on db: OpaquePointer) throws {
        let result = sqlite3_exec(db, """
            CREATE TABLE main.\(settingsTable) (
                id INTEGER PRIMARY KEY CHECK(id=1),
                endpoint TEXT NOT NULL CHECK(length(endpoint) BETWEEN 9 AND 300),
                project TEXT CHECK(project IS NULL OR length(project) BETWEEN 1 AND 128),
                package TEXT CHECK(package IS NULL OR length(package) BETWEEN 1 AND 256),
                CHECK((project IS NULL)=(package IS NULL))
            ) STRICT;
            CREATE TABLE main.\(phonesTable) (
                phone BLOB PRIMARY KEY CHECK(length(phone)=16),
                enrollment BLOB NOT NULL CHECK(length(enrollment)=16),
                token TEXT NOT NULL CHECK(length(token) BETWEEN 1 AND 1024),
                candidate BLOB NOT NULL CHECK(length(candidate) BETWEEN 1 AND 4096),
                state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 3)
            ) STRICT, WITHOUT ROWID;
            CREATE TABLE main.\(revocationsTable) (
                handle BLOB PRIMARY KEY CHECK(length(handle)=32)
            ) STRICT, WITHOUT ROWID;
            """, nil, nil, nil)
        guard result == SQLITE_OK else { throw JournalDatabaseError.storage(result) }
    }

    func settings() throws -> PushRelaySettings? {
        try query("SELECT endpoint,project,package FROM main.\(Self.settingsTable) WHERE id=1", []) { row in
            let step = sqlite3_step(row)
            if step == SQLITE_DONE { return nil }
            guard step == SQLITE_ROW, let endpoint = text(row, 0) else { throw PushRelayJournalError.corruptData }
            return PushRelaySettings(endpoint: try PushRelayEndpoint(endpoint), projectID: text(row, 1), packageName: text(row, 2),
                access: try access())
        }
    }

    private func access() throws -> PushRelayAccessToken? {
        guard try AuthorityJournalSchema.pushRelayAccessInstalled(on: db) else { return nil }
        return try query("SELECT client,secret FROM main.\(Self.accessTable) WHERE id=1", []) { row in
            let step = sqlite3_step(row)
            if step == SQLITE_DONE { return nil }
            guard step == SQLITE_ROW, let client = text(row, 0), let secret = text(row, 1),
                  let token = try? PushRelayAccessToken(clientID: client, clientSecret: secret) else { throw PushRelayJournalError.corruptData }
            return token
        }
    }

    /// Saves, replaces or removes the token of the current relay.
    func setAccess(_ token: PushRelayAccessToken?) throws {
        if try AuthorityJournalSchema.pushRelayAccessInstalled(on: db) {
            try execute("DELETE FROM main.\(Self.accessTable)", [])
        } else if token != nil {
            try execute("""
                CREATE TABLE main.\(Self.accessTable) (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    client TEXT NOT NULL CHECK(length(client) BETWEEN 1 AND \(PushRelayAccessToken.maximumBytes)),
                    secret TEXT NOT NULL CHECK(length(secret) BETWEEN 1 AND \(PushRelayAccessToken.maximumBytes))
                ) STRICT
                """, [])
        }
        guard let token else { return }
        guard try settings() != nil else { throw PushRelayJournalError.notConfigured }
        try execute("INSERT INTO main.\(Self.accessTable) VALUES(1,?,?)", [.text(token.clientID), .text(token.clientSecret)])
    }

    /// A different relay knows none of the phones. Every phone registers again.
    /// The old relay keeps its tokens and secrets while this Mac does not use it. When the owner sets the same address
    /// again, that relay first forgets every phone that it knew, so a phone that was removed in between cannot come back.
    /// The Access token belongs to the old relay, so it goes too: another host must never see it.
    /// So do the hashes of the phones' secrets: the old relay has seen the secrets, and a phone makes a new one for a
    /// new address.
    /// Setting the same endpoint again changes nothing.
    @discardableResult
    func setEndpoint(_ endpoint: PushRelayEndpoint?) throws -> Bool {
        let old = try settings()?.endpoint
        guard old != endpoint else { return false }
        if let old { try leavePhones(at: old) }
        try setAccess(nil)
        try execute("DELETE FROM main.\(Self.settingsTable)", [])
        if let endpoint {
            try execute("INSERT INTO main.\(Self.settingsTable) VALUES(1,?,NULL,NULL)", [.text(endpoint.origin)])
        }
        try execute("UPDATE main.\(Self.phonesTable) SET state=0", [])
        try execute("DELETE FROM main.\(Self.revocationsTable)", [])
        if try AuthorityJournalSchema.relayPhonesInstalled(on: db) { try execute("DELETE FROM main.\(Self.relayPhonesTable)", []) }
        if let endpoint, try AuthorityJournalSchema.leftPhonesInstalled(on: db) {
            try execute("INSERT INTO main.\(Self.revocationsTable) SELECT handle FROM main.\(Self.leftPhonesTable) WHERE endpoint=?", [.text(endpoint.origin)])
            try execute("DELETE FROM main.\(Self.leftPhonesTable) WHERE endpoint=?", [.text(endpoint.origin)])
        }
        return true
    }

    /// Remembers every phone that the relay may know. The oldest go first when there are too many.
    private func leavePhones(at endpoint: PushRelayEndpoint) throws {
        let handles = try revocations() + phones().map(\.handle) + relayPhones().map(\.handle)
        guard !handles.isEmpty else { return }
        if try !AuthorityJournalSchema.leftPhonesInstalled(on: db) {
            try execute("""
                CREATE TABLE main.\(Self.leftPhonesTable) (
                    id INTEGER PRIMARY KEY,
                    endpoint TEXT NOT NULL CHECK(length(endpoint) BETWEEN 9 AND 300),
                    handle BLOB NOT NULL CHECK(length(handle)=32),
                    UNIQUE(endpoint,handle)
                ) STRICT
                """, [])
        }
        for handle in handles {
            try execute("INSERT OR REPLACE INTO main.\(Self.leftPhonesTable)(endpoint,handle) VALUES(?,?)", [.text(endpoint.origin), .blob(handle)])
        }
        try execute("""
            DELETE FROM main.\(Self.leftPhonesTable) WHERE id NOT IN
              (SELECT id FROM main.\(Self.leftPhonesTable) ORDER BY id DESC LIMIT \(Self.maximumLeftPhones))
            """, [])
    }

    /// Records the relay's own answer to `info`, only for the endpoint that answered.
    func recordInfo(endpoint: PushRelayEndpoint, projectID: String, packageName: String) throws {
        guard let current = try settings(), current.endpoint == endpoint,
              current.projectID != projectID || current.packageName != packageName else { return }
        try execute("UPDATE main.\(Self.settingsTable) SET project=?,package=? WHERE id=1", [.text(projectID), .text(packageName)])
    }

    func phones() throws -> [PushRelayPhone] {
        try query("SELECT phone,enrollment,token,candidate,state FROM main.\(Self.phonesTable) ORDER BY phone", []) { row in
            var phones: [PushRelayPhone] = []
            while true {
                let step = sqlite3_step(row)
                if step == SQLITE_DONE { return phones }
                guard step == SQLITE_ROW, let phone = blob(row, 0), let epoch = blob(row, 1), let token = text(row, 2),
                      let candidate = blob(row, 3), let state = PushRelayPhone.State(rawValue: sqlite3_column_int64(row, 4)) else {
                    throw PushRelayJournalError.corruptData
                }
                phones.append(PushRelayPhone(phoneID: phone, enrollmentEpoch: epoch, token: token, candidate: candidate, state: state))
            }
        }
    }

    func phone(_ phoneID: Data) throws -> PushRelayPhone? { try phones().first { $0.phoneID == phoneID } }

    /// A new token or a new candidate starts registration again. A different enrollment of the same phone replaces
    /// the old one, and the relay must forget the old handle.
    func offer(phoneID: Data, enrollmentEpoch: Data, token: String, candidate: Data) throws {
        let previous = try phone(phoneID)
        if previous == nil { guard try phones().count < Self.maximumPhones else { throw PushRelayJournalError.phoneLimit } }
        if let previous, previous.enrollmentEpoch != enrollmentEpoch { try queueRevocation(previous.handle) }
        if let relay = try relayPhone(phoneID), relay.enrollmentEpoch != enrollmentEpoch { try removeRelayPhone(relay) }
        try execute("""
            INSERT INTO main.\(Self.phonesTable) VALUES(?,?,?,?,0) ON CONFLICT(phone) DO UPDATE SET
              enrollment=excluded.enrollment,token=excluded.token,candidate=excluded.candidate,state=0
            """, [.blob(phoneID), .blob(enrollmentEpoch), .text(token), .blob(candidate)])
    }

    /// Moves a phone forward only from the state that the caller observed, so a late reply cannot undo a newer offer.
    @discardableResult
    func advance(phoneID: Data, candidate: Data, from: PushRelayPhone.State, to: PushRelayPhone.State) throws -> Bool {
        try execute("UPDATE main.\(Self.phonesTable) SET state=? WHERE phone=? AND candidate=? AND state=?",
            [.integer(to.rawValue), .blob(phoneID), .blob(candidate), .integer(from.rawValue)])
        return sqlite3_changes(db) == 1
    }

    /// The relay deleted the token, or the token belongs to another Firebase project. The phone must offer a token again.
    func forget(phoneID: Data, candidate: Data) throws {
        try execute("DELETE FROM main.\(Self.phonesTable) WHERE phone=? AND candidate=?", [.blob(phoneID), .blob(candidate)])
    }

    /// Unpairing removes the phone here at once and asks the relay to delete its token and its secret.
    /// With an enrollment, only that pairing of the phone is removed.
    func remove(phoneID: Data, enrollmentEpoch: Data? = nil) throws {
        if let previous = try phone(phoneID), enrollmentEpoch == nil || previous.enrollmentEpoch == enrollmentEpoch { try removePhone(previous) }
        if let relay = try relayPhone(phoneID), enrollmentEpoch == nil || relay.enrollmentEpoch == enrollmentEpoch { try removeRelayPhone(relay) }
    }
    private func removePhone(_ phone: PushRelayPhone) throws {
        try execute("DELETE FROM main.\(Self.phonesTable) WHERE phone=?", [.blob(phone.phoneID)])
        try queueRevocation(phone.handle)
    }

    // MARK: Relay access of phones

    func relayPhones() throws -> [RelayPhone] {
        guard try AuthorityJournalSchema.relayPhonesInstalled(on: db) else { return [] }
        return try query("SELECT phone,enrollment,hash,state FROM main.\(Self.relayPhonesTable) ORDER BY phone", []) { row in
            var phones: [RelayPhone] = []
            while true {
                let step = sqlite3_step(row)
                if step == SQLITE_DONE { return phones }
                guard step == SQLITE_ROW, let phone = blob(row, 0), let epoch = blob(row, 1), let hash = blob(row, 2),
                      let state = PhoneRelayRoute.State(rawValue: UInt64(bitPattern: sqlite3_column_int64(row, 3))) else {
                    throw PushRelayJournalError.corruptData
                }
                phones.append(RelayPhone(phoneID: phone, enrollmentEpoch: epoch, secretHash: hash, state: state))
            }
        }
    }
    func relayPhone(_ phoneID: Data) throws -> RelayPhone? { try relayPhones().first { $0.phoneID == phoneID } }

    /// Keeps only the newest hash of a phone. The same hash again changes nothing. A phone too many gets `full`.
    func allow(phoneID: Data, enrollmentEpoch: Data, secretHash: Data) throws -> PhoneRelayRoute.State {
        let previous = try relayPhone(phoneID)
        if let previous, previous.enrollmentEpoch == enrollmentEpoch, previous.secretHash == secretHash { return previous.state }
        if previous == nil, try relayPhones().count >= Self.maximumPhones { return .full }
        if let previous, previous.enrollmentEpoch != enrollmentEpoch { try removeRelayPhone(previous) }
        if let push = try phone(phoneID), push.enrollmentEpoch != enrollmentEpoch { try removePhone(push) }
        if try !AuthorityJournalSchema.relayPhonesInstalled(on: db) {
            try execute("""
                CREATE TABLE main.\(Self.relayPhonesTable) (
                    phone BLOB PRIMARY KEY CHECK(length(phone)=16),
                    enrollment BLOB NOT NULL CHECK(length(enrollment)=16),
                    hash BLOB NOT NULL CHECK(length(hash)=32),
                    state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2)
                ) STRICT, WITHOUT ROWID
                """, [])
        }
        try execute("""
            INSERT INTO main.\(Self.relayPhonesTable) VALUES(?,?,?,0) ON CONFLICT(phone) DO UPDATE SET
              enrollment=excluded.enrollment,hash=excluded.hash,state=0
            """, [.blob(phoneID), .blob(enrollmentEpoch), .blob(secretHash)])
        // The new secret replaces what the relay kept from before, and a late removal would delete it.
        try completeRevocation(Self.handle(phoneID: phoneID, enrollmentEpoch: enrollmentEpoch))
        return .waiting
    }

    /// Records the relay's answer only for the hash that it answered, so a late answer says nothing about a newer secret.
    func recordRelayAnswer(phoneID: Data, secretHash: Data, state: PhoneRelayRoute.State) throws {
        try execute("UPDATE main.\(Self.relayPhonesTable) SET state=? WHERE phone=? AND hash=?",
            [.integer(Int64(state.rawValue)), .blob(phoneID), .blob(secretHash)])
    }

    private func removeRelayPhone(_ phone: RelayPhone) throws {
        try execute("DELETE FROM main.\(Self.relayPhonesTable) WHERE phone=?", [.blob(phone.phoneID)])
        try queueRevocation(phone.handle)
    }

    func revocations() throws -> [Data] {
        try query("SELECT handle FROM main.\(Self.revocationsTable) ORDER BY handle", []) { row in
            var handles: [Data] = []
            while true {
                let step = sqlite3_step(row)
                if step == SQLITE_DONE { return handles }
                guard step == SQLITE_ROW, let handle = blob(row, 0) else { throw PushRelayJournalError.corruptData }
                handles.append(handle)
            }
        }
    }

    func completeRevocation(_ handle: Data) throws {
        try execute("DELETE FROM main.\(Self.revocationsTable) WHERE handle=?", [.blob(handle)])
    }

    private func queueRevocation(_ handle: Data) throws {
        guard try settings() != nil else { return }
        let count = try query("SELECT count(*) FROM main.\(Self.revocationsTable)", []) { row in
            guard sqlite3_step(row) == SQLITE_ROW else { throw PushRelayJournalError.corruptData }
            return Int(sqlite3_column_int64(row, 0))
        }
        guard count < Self.maximumRevocations else { throw PushRelayJournalError.revocationLimit }
        try execute("INSERT OR IGNORE INTO main.\(Self.revocationsTable) VALUES(?)", [.blob(handle)])
    }

    // MARK: SQLite

    private enum Value { case blob(Data), text(String), integer(Int64) }
    private static let transient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

    private func query<T>(_ sql: String, _ values: [Value], _ body: (OpaquePointer) throws -> T) throws -> T {
        var statement: OpaquePointer?
        let code = sqlite3_prepare_v2(db, sql, -1, &statement, nil)
        guard code == SQLITE_OK, let statement else { throw JournalDatabaseError.storage(code) }
        defer { sqlite3_finalize(statement) }
        for (index, value) in values.enumerated() {
            let position = Int32(index + 1), result: Int32
            switch value {
            case .blob(let data):
                result = data.withUnsafeBytes { sqlite3_bind_blob(statement, position, $0.baseAddress ?? UnsafeRawPointer(bitPattern: 1), Int32($0.count), Self.transient) }
            case .text(let string): result = sqlite3_bind_text(statement, position, string, -1, Self.transient)
            case .integer(let number): result = sqlite3_bind_int64(statement, position, number)
            }
            guard result == SQLITE_OK else { throw JournalDatabaseError.storage(result) }
        }
        return try body(statement)
    }

    private func execute(_ sql: String, _ values: [Value]) throws {
        guard sqlite3_txn_state(db, "main") == SQLITE_TXN_WRITE else { throw JournalDatabaseError.readOnly }
        try query(sql, values) { row in
            let step = sqlite3_step(row)
            guard step == SQLITE_DONE else { throw JournalDatabaseError.storage(step) }
        }
    }

    private func blob(_ row: OpaquePointer, _ column: Int32) -> Data? {
        guard sqlite3_column_type(row, column) == SQLITE_BLOB else { return nil }
        let count = Int(sqlite3_column_bytes(row, column))
        guard count > 0, let pointer = sqlite3_column_blob(row, column) else { return nil }
        return Data(bytes: pointer, count: count)
    }

    private func text(_ row: OpaquePointer, _ column: Int32) -> String? {
        guard sqlite3_column_type(row, column) == SQLITE_TEXT, let pointer = sqlite3_column_text(row, column) else { return nil }
        return String(cString: pointer)
    }
}
