import Darwin
import Foundation

/// Pins the exact staged locks and the verified source before any lock becomes visible.
struct UpdateAdmissionFirstRegistrationIntent: Codable, Equatable {
    static let fileName = "update-admission-first-intent.json"
    static let maximumBytes = 40_960

    let sourceSchema: Int64
    let inventoryRevision: Data
    let releaseDigest: Data
    let registrationBytes: Data

    init(schema: Int64, inventory: InstallationInventory, registration: UpdateAdmissionRegistrationRecord) throws {
        sourceSchema = schema
        inventoryRevision = inventory.revision
        releaseDigest = inventory.releaseDigest
        registrationBytes = try registration.encoded
        _ = try checkedRegistration()
    }

    func checkedRegistration() throws -> UpdateAdmissionRegistrationRecord {
        let registration = try UpdateAdmissionRegistrationRecord.decode(registrationBytes)
        try registration.requirePersistentLocks()
        guard (6...14).contains(sourceSchema), inventoryRevision.count == 16, releaseDigest.count == 32,
              registration.designatedOwner == nil else { throw PreparationStoreError.corruptRecord }
        return registration
    }

    var encoded: Data { get throws {
        _ = try checkedRegistration()
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let data = try encoder.encode(self)
        guard data.count <= Self.maximumBytes else { throw PreparationStoreError.corruptRecord }
        return data
    } }

    static func decode(_ data: Data) throws -> Self {
        guard !data.isEmpty, data.count <= maximumBytes else { throw PreparationStoreError.corruptRecord }
        let intent: Self
        do { intent = try JSONDecoder().decode(Self.self, from: data) }
        catch { throw PreparationStoreError.corruptRecord }
        guard try intent.encoded == data else { throw PreparationStoreError.corruptRecord }
        return intent
    }

    static func isPresent(parent: Int32) throws -> Bool {
        var info = stat()
        if fstatat(parent, fileName, &info, AT_SYMLINK_NOFOLLOW) == 0 { return true }
        guard errno == ENOENT else { throw JournalLeaseError.system(errno) }
        return false
    }
}
