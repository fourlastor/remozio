import Foundation
import OpenDirectory

enum ServiceDirectoryKind: Sendable { case user, group }
enum ServiceDirectoryIndex: Sendable { case name(String), number(UInt32), id(UUID) }
struct ServiceDirectoryRecord: Equatable, Sendable, CustomStringConvertible {
    let number: UInt32
    let id: UUID
    let names: [String]
    var description: String { "ServiceDirectoryRecord(redacted)" }
    static func decode(numbers: [String], ids: [String], names: [String]) throws -> Self {
        guard numbers.count == 1, let number = UInt32(numbers[0]), number < UInt32.max,
              numbers[0] == String(number), ids.count == 1, ids[0].utf8.count == 36, let id = UUID(uuidString: ids[0]),
              !names.isEmpty, names.count <= 32, Set(names).count == names.count,
              names.allSatisfy({ !$0.isEmpty && $0.utf8.count <= 255 && !$0.utf8.contains(0) }) else {
            throw ServiceAccountProvisioningError.conflictingRecord
        }
        return .init(number: number, id: id, names: names)
    }
    func matches(_ claim: ServiceAccountClaim, kind: ServiceDirectoryKind) -> Bool {
        number == claim.number && names == [claim.name] && id == (kind == .user ? claim.userID : claim.groupID)
    }
}
enum ServiceDirectoryState: Equatable { case absent, retained }

enum UninstallDirectoryConflict: Error {
    enum Check: String {
        case directoryName = "directory_name"
        case directoryNumber = "directory_number"
        case directoryGUID = "directory_guid"
        case posixName = "posix_name"
        case posixNumber = "posix_number"
        case authenticationAuthority = "authentication_authority"

        func read<Value>(_ operation: () throws -> Value) throws -> Value {
            do { return try operation() }
            catch ServiceAccountProvisioningError.conflictingRecord { throw UninstallDirectoryConflict.check(self) }
        }
    }

    enum Observation: String {
        case absent, exact, conflict

        init(_ rows: [ServiceDirectoryRecord], claim: ServiceAccountClaim, kind: ServiceDirectoryKind) {
            if rows.isEmpty { self = .absent }
            else if rows.count == 1, rows[0].matches(claim, kind: kind) { self = .exact }
            else { self = .conflict }
        }
    }

    case check(Check)
    case indexes(name: Observation, number: Observation, guid: Observation)
}

// Every index must agree. Partial matches, aliases and duplicate records cannot authorize adoption or creation.
enum ServiceDirectoryPreflight {
    static func evaluate(claim: ServiceAccountClaim, kind: ServiceDirectoryKind, byName: [ServiceDirectoryRecord],
                         byNumber: [ServiceDirectoryRecord], byID: [ServiceDirectoryRecord],
                         forUninstall: Bool = false) throws -> ServiceDirectoryState {
        let lists = [byName, byNumber, byID]
        if lists.allSatisfy(\.isEmpty) { return .absent }
        guard lists.allSatisfy({ $0.count == 1 && $0[0].matches(claim, kind: kind) }),
              byName == byNumber, byName == byID else {
            if forUninstall {
                throw UninstallDirectoryConflict.indexes(name: .init(byName, claim: claim, kind: kind),
                    number: .init(byNumber, claim: claim, kind: kind), guid: .init(byID, claim: claim, kind: kind))
            }
            throw ServiceAccountProvisioningError.conflictingRecord
        }
        return .retained
    }
}

/// Public identity queries only. This reader never requests credential or membership attributes and cannot create records.
final class ServiceAccountDirectoryReader {
    private let node: ODNode
    init() throws { node = try ODNode(session: ODSession.default(), name: "/Local/Default") }
    func lookup(kind: ServiceDirectoryKind, index: ServiceDirectoryIndex) throws -> [ServiceDirectoryRecord] {
        let numeric = kind == .user ? kODAttributeTypeUniqueID : kODAttributeTypePrimaryGroupID
        let attribute: String, value: String
        switch index {
        case .name(let name):
            guard !name.isEmpty, name.utf8.count <= 255, !name.utf8.contains(0) else { throw ServiceAccountProvisioningError.invalidPlan }
            attribute = kODAttributeTypeRecordName; value = name
        case .number(let number):
            guard number < UInt32.max else { throw ServiceAccountProvisioningError.invalidPlan }
            attribute = numeric; value = String(number)
        case .id(let id): attribute = kODAttributeTypeGUID; value = id.uuidString
        }
        do {
            let query = try ODQuery(node: node, forRecordTypes: kind == .user ? kODRecordTypeUsers : kODRecordTypeGroups,
                attribute: attribute, matchType: ODMatchType(kODMatchEqualTo), queryValues: value,
                returnAttributes: [numeric, kODAttributeTypeGUID, kODAttributeTypeRecordName], maximumResults: 2)
            guard let records = try query.resultsAllowingPartial(false) as? [ODRecord] else { throw ServiceAccountProvisioningError.unavailable }
            return try records.map { record in
                func values(_ key: String) throws -> [String] {
                    guard let result = try record.values(forAttribute: key) as? [String] else { throw ServiceAccountProvisioningError.conflictingRecord }
                    return result
                }
                return try .decode(numbers: values(numeric), ids: values(kODAttributeTypeGUID), names: values(kODAttributeTypeRecordName))
            }
        } catch let error as ServiceAccountProvisioningError { throw error }
        catch { throw ServiceAccountProvisioningError.unavailable }
    }
    func state(claim: ServiceAccountClaim, kind: ServiceDirectoryKind) throws -> ServiceDirectoryState {
        try state(claim: claim, kind: kind, forUninstall: false)
    }

    func state(claim: ServiceAccountClaim, kind: ServiceDirectoryKind, forUninstall: Bool) throws -> ServiceDirectoryState {
        func read(_ index: ServiceDirectoryIndex, _ check: UninstallDirectoryConflict.Check) throws -> [ServiceDirectoryRecord] {
            if forUninstall { return try check.read { try lookup(kind: kind, index: index) } }
            return try lookup(kind: kind, index: index)
        }
        return try ServiceDirectoryPreflight.evaluate(claim: claim, kind: kind,
            byName: read(.name(claim.name), .directoryName), byNumber: read(.number(claim.number), .directoryNumber),
            byID: read(.id(kind == .user ? claim.userID : claim.groupID), .directoryGUID), forUninstall: forUninstall)
    }
}
