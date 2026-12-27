import Darwin
import Foundation

/// Kept outside the retired installation so a crash cannot turn missing journal files into authority.
struct UninstallRecoveryClosure: Codable, Equatable {
    struct Entry: Codable, Equatable {
        let name: String
        let object: UninstallRecoveryFiles.Object
        let children: [Leaf]
    }

    struct Leaf: Codable, Equatable {
        let name: String
        let object: UninstallRecoveryFiles.Object
    }

    struct Receipt: Codable, Equatable {
        let installation: String
        let planDigest: Data
        let attempt: UUID
    }

    let receipt: Receipt
    let authority: UninstallRecoveryAuthority
    let scope: UninstallRecoveryPurge.Scope
    let parent: UninstallRecoveryFiles.Object
    let installation: UninstallRecoveryFiles.Object
    let entries: [Entry]

    func finish(outer: ProtectedSetupDirectory, records: UninstallRecoveryJournal,
                 verify: () throws -> Void) throws {
        let recordDirectory = UninstallPackageRecovery.recordDirectory
        guard UninstallRecoveryJournal.Record.isInstallationName(receipt.installation),
              receipt.installation == LowercaseHexadecimal.encode(scope.installation),
              authority.planDigest == receipt.planDigest, scope.planDigest == receipt.planDigest,
              scope.attempt == receipt.attempt,
              records.directory.path == outer.path + "/" + recordDirectory,
              Set(entries.map(\.name)).count == entries.count else { throw UninstallDrainError.invalidRecord }
        let receiptRecord = UninstallRecoveryJournal.Record.receipt(receipt.installation)
        func verifyClosure() throws {
            try verify()
            guard try records.read(.closing, as: Self.self) == self else { throw JournalLeaseError.identityChanged }
        }
        func requireReceipt() throws {
            guard try records.read(receiptRecord, as: Receipt.self) == receipt else {
                throw UninstallDrainError.invalidRecord
            }
        }
        try outer.withSharedDirectory { fd in
            let name = UninstallFinalizerCustody.retainedName
            if try UninstallRecoveryFiles.named(fd, name) != nil {
                let removeParent = try UninstallRecoveryFiles.withDirectory(fd, name, expected: parent) { root in
                    if try UninstallRecoveryFiles.named(root, receipt.installation) != nil {
                        try UninstallRecoveryFiles.withDirectory(root, receipt.installation, expected: installation) { custody in
                            try clear(custody, verify: verifyClosure)
                            try records.publish(receipt, as: receiptRecord, verify: verifyClosure)
                        }
                        try UninstallRecoveryFiles.remove(root, receipt.installation, expected: installation, verify: verifyClosure)
                    } else {
                        try requireReceipt()
                    }
                    return try UninstallFinalizerJobAbsence.readDirectory(root).isEmpty
                }
                if removeParent {
                    try UninstallRecoveryFiles.remove(fd, name, expected: parent, verify: verifyClosure)
                }
            } else {
                try requireReceipt()
            }
        }
        try requireReceipt()
        let emptyDirectory = try records.directory.withPrivateDirectory { fd -> UninstallRecoveryFiles.Object? in
            guard let marker = try UninstallRecoveryFiles.named(fd, UninstallRecoveryJournal.Record.closing.name) else {
                throw JournalLeaseError.identityChanged
            }
            try UninstallRecoveryFiles.remove(fd, UninstallRecoveryJournal.Record.closing.name, expected: marker, verify: verifyClosure)
            // Until the closing marker is gone, recovery needs the receipt to prove custody was already removed.
            guard let proof = try UninstallRecoveryFiles.named(fd, receiptRecord.name) else {
                throw JournalLeaseError.identityChanged
            }
            try UninstallRecoveryFiles.remove(fd, receiptRecord.name, expected: proof) {
                try verify()
                try requireReceipt()
            }
            guard try UninstallFinalizerJobAbsence.readDirectory(fd).isEmpty else { return nil }
            return try UninstallRecoveryFiles.held(fd)
        }
        if let emptyDirectory {
            try outer.withSharedDirectory { fd in
                try UninstallRecoveryFiles.remove(fd, recordDirectory, expected: emptyDirectory, verify: verify)
            }
        }
    }

    private func clear(_ fd: Int32, verify: () throws -> Void) throws {
        let names = try UninstallFinalizerJobAbsence.readDirectory(fd)
        guard Set(names).isSubset(of: Set(entries.map(\.name))) else { throw UninstallDrainError.invalidRecord }
        for entry in entries where names.contains(entry.name) {
            guard try UninstallRecoveryFiles.named(fd, entry.name) == entry.object else {
                throw JournalLeaseError.identityChanged
            }
            if entry.object.kind == S_IFDIR {
                try UninstallRecoveryFiles.withDirectory(fd, entry.name, expected: entry.object) { child in
                    let leaves = try UninstallFinalizerJobAbsence.readDirectory(child)
                    guard Set(leaves).isSubset(of: Set(entry.children.map(\.name))) else {
                        throw UninstallDrainError.invalidRecord
                    }
                    for leaf in entry.children where leaves.contains(leaf.name) {
                        guard leaf.object.kind == S_IFREG else { throw JournalLeaseError.unsafeMetadata }
                        try UninstallRecoveryFiles.remove(child, leaf.name, expected: leaf.object, verify: verify)
                    }
                }
            } else {
                guard entry.object.kind == S_IFREG, entry.children.isEmpty else { throw JournalLeaseError.unsafeMetadata }
            }
            try UninstallRecoveryFiles.remove(fd, entry.name, expected: entry.object, verify: verify)
        }
        guard try UninstallFinalizerJobAbsence.readDirectory(fd).isEmpty else { throw JournalLeaseError.identityChanged }
    }
}
