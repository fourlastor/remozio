import Foundation

public enum AuthoritySelfValidationError: Error, Equatable { case unconfigured, invalidPolicy }

/// Defense in depth for authority startup. Protected installation must independently prevent launching obsolete code.
enum AuthoritySelfValidation {
    static func validate(journal: AuthorityJournal) throws {
        try journal.read { try validate(transaction: $0) }
    }

    /// Startup validation before history reconciliation can expose the ordinary journal reader.
    static func validate(transaction: JournalTransaction) throws {
        try DynamicCodeValidation.validateSelf(requirement: requirement(transaction: transaction))
    }

    /// The requirement that the current policy sets for this authority. Reading it does not check the running code.
    static func requirement(transaction: JournalTransaction) throws -> String {
        guard let entry = try transaction.codePolicy()?.policy.entries.first(where: { $0.role == .authority }) else {
            throw AuthoritySelfValidationError.unconfigured
        }
        return try requirement(for: entry)
    }

    static func requirement(for entry: AuthorityCodeEntry) throws -> String {
        guard entry.role == .authority, entry.active else { throw AuthoritySelfValidationError.invalidPolicy }
        let policy = try XPCPeerPolicy(teamID: entry.teamID, componentIdentifier: entry.identifier,
            approvedCodeDirectoryHashes: [entry.codeDirectoryHash], expectedUserID: 0)
        // Exact signed metadata binds the installed generation; construction already enforces the retained floor.
        return policy.requirement + " and info[\"RemozioSecurityGeneration\"] = \"\(entry.installedGeneration)\""
    }
}
