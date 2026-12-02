import CryptoKit
import Darwin
import Foundation
import SQLite3

public enum UninstallPreviewError: Error, Equatable {
    case unsupportedScope, unstable, unrecognizedJob
}

/// A snapshot of exact identities for review by Root. Each effect needs fresh authorization and verification.
public struct UninstallPreview: Encodable, Equatable, Sendable {
    struct FileIdentity: Codable, Equatable, Sendable {
        let device: UInt32
        let inode: UInt64

        init(_ value: PreparationFileIdentity) {
            device = value.device
            inode = value.inode
        }
    }

    struct Account: Codable, Equatable, Sendable {
        let accountID: Data
        let ownerUID: UInt32
        let ownerDirectoryID: UUID
        let enrolled: Bool
    }

    struct DedicatedAccount: Codable, Equatable, Sendable {
        let accountID: Data
        let role: UInt64
        let name: String
        let number: UInt32
        let userID: UUID
        let groupID: UUID
        let userPresent: Bool
        let groupPresent: Bool
    }

    struct Job: Codable, Equatable, Sendable {
        enum Kind: Codable, Equatable, Sendable {
            case service(role: UInt64)
            case gatewayJournalSetup(intentID: Data)
        }
        let kind: Kind
        let accountID: Data?
        let domainUID: UInt32?
        let label: String
        let executionUID: UInt32
        let plistPath: String?
        let plistIdentity: FileIdentity?
        let plistDigest: Data?

        init(kind: Kind, accountID: Data?, domainUID: UInt32?, label: String, executionUID: UInt32,
             path: String?, plist: ProtectedServiceConfiguration.IdentityRead?) {
            self.kind = kind
            self.accountID = accountID
            self.domainUID = domainUID
            self.label = label
            self.executionUID = executionUID
            plistPath = path
            plistIdentity = plist.map { FileIdentity($0.identity) }
            plistDigest = plist.map { Data(SHA256.hash(data: $0.bytes)) }
        }
    }

    let macID: Data
    let installationID: Data
    let inventoryRevision: Data
    let releaseDigest: Data
    let bundlePath: String
    let bundleIdentity: FileIdentity
    let protectedRootPath: String
    let applicationEntryPath = "/Applications/Remozio.app"
    let applicationEntryIdentity: FileIdentity?
    let accounts: [Account]
    let dedicatedAccounts: [DedicatedAccount]
    /// Recorded launchd scope. File presence and launchd registration are independent.
    let recordedJobs: [Job]
    /// Exact package IDs to look up if installed. This snapshot does not query receipt state.
    let receiptIdentifiers = ["dev.sebastiano.remozio.macos.pkg.application", "dev.sebastiano.remozio.macos.pkg.bootstrap"]

    struct MachineScope: Equatable {
        let inventory: InstallationInventory
        let preparations: [AccountPreparationIntent]
        let servicePlans: [Data: ServiceAccountPlan]
        let journalIntentIDs: [Data: Data]
    }

    /// SQLite holds its read lock only while reading each scope. Directory and file reads run outside it.
    static func readStableMachine<Value: Equatable>(lease: InstallationStorageLease, macID: Data,
                                                    capture: (MachineScope) throws -> Value) throws -> Value {
        defer { lease.close() }
        do {
            let stamp = try lease.uninstallSnapshotStamp()
            let machine = try PreparationIntentStore(lease: lease, macID: macID, maximumRecords: 64,
                initialize: false, opening: .retainedPolicyVerification)
            defer { try? machine.close() }
            let scope = try machine.uninstallPreviewScope()
            let preview = try capture(scope)
            let repeated: Value
            do { repeated = try capture(scope) }
            catch UninstallPreviewError.unrecognizedJob { throw UninstallPreviewError.unrecognizedJob }
            catch { throw UninstallPreviewError.unstable }
            guard repeated == preview, try scope == machine.uninstallPreviewScope(),
                  try stamp == lease.uninstallSnapshotStamp() else { throw UninstallPreviewError.unstable }
            try machine.close()
            return preview
        } catch JournalLeaseError.identityChanged {
            throw UninstallPreviewError.unstable
        } catch PreparationStoreError.storage(let code) where code == SQLITE_BUSY || code == SQLITE_READONLY {
            throw UninstallPreviewError.unstable
        }
    }

    static func capture(scope: MachineScope, release: SignedReleaseEvidence, bundle: PreparationFileIdentity,
                        shortcut: PreparationFileIdentity?,
                        directoryState: (ServiceAccountClaim, ServiceDirectoryKind) throws -> ServiceDirectoryState,
                        listJobs: () throws -> [String],
                        readPlist: (String) throws -> ProtectedServiceConfiguration.IdentityRead?) throws -> Self {
        let inventory = scope.inventory
        try inventory.compareRelease(release)
        guard inventory.bundlePath == MachineBootstrap.bundlePath else { throw UninstallPreviewError.unsupportedScope }
        let enrolled = Dictionary(uniqueKeysWithValues: inventory.accounts.map { ($0.accountID, $0.ownerUID) })
        let preparations = Dictionary(grouping: scope.preparations, by: \.accountID)
        guard Set(enrolled.keys).isSubset(of: preparations.keys),
              Set(scope.servicePlans.keys).isSubset(of: preparations.keys),
              Set(scope.preparations.map(\.ownerUID)).count == scope.preparations.count,
              Set(scope.preparations.map(\.directoryID)).count == scope.preparations.count else {
            throw UninstallPreviewError.unsupportedScope
        }
        let accounts = try scope.preparations.map { account in
            guard preparations[account.accountID]?.count == 1, account.macID == inventory.macID,
                  account.installationID == inventory.installationID, account.releaseDigest == inventory.releaseDigest,
                  enrolled[account.accountID] == nil || enrolled[account.accountID] == account.ownerUID else {
                throw UninstallPreviewError.unsupportedScope
            }
            try scope.servicePlans[account.accountID]?.validate(account: account)
            return Account(accountID: account.accountID, ownerUID: account.ownerUID, ownerDirectoryID: account.directoryID,
                enrolled: enrolled[account.accountID] != nil)
        }
        let claims = scope.preparations.flatMap { scope.servicePlans[$0.accountID]?.claims ?? [] }
        let ids = claims.flatMap { [$0.userID, $0.groupID] }
        guard Set(claims.map(\.number)).count == claims.count, Set(claims.map(\.name)).count == claims.count,
              Set(ids).count == ids.count, Set(ids).isDisjoint(with: accounts.map(\.ownerDirectoryID)),
              Set(claims.map(\.number)).isDisjoint(with: accounts.map(\.ownerUID)) else {
            throw UninstallPreviewError.unsupportedScope
        }
        let dedicated = try claims.map { claim in
            try DedicatedAccount(accountID: claim.accountID, role: claim.role.rawValue, name: claim.name, number: claim.number,
                userID: claim.userID, groupID: claim.groupID, userPresent: directoryState(claim, .user) == .retained,
                groupPresent: directoryState(claim, .group) == .retained)
        }
        let entries = accounts.isEmpty ? [] : try listJobs().sorted()
        let listed = Set(entries)
        func manifest(_ role: AuthorityCodeRole, accountID: Data) throws -> InstalledAccountJobManifest {
            let claimRole: ServiceAccountRole = role == .notificationGateway ? .gateway : .transport
            let claim = role == .authority ? nil : scope.servicePlans[accountID]?.claims.first { $0.role == claimRole }
            guard role == .authority || claim != nil else { throw UninstallPreviewError.unsupportedScope }
            return try InstalledAccountJobManifest(accountID: accountID, role: role,
                executionUID: claim?.number ?? 0, userName: claim?.name ?? "root",
                bundlePath: inventory.bundlePath)
        }
        func accountJob(_ job: InstalledAccountJobManifest) throws -> Job {
            let service = job.declaration
            guard let component = release.manifest.components.first(where: { $0.role == service.role }),
                  job.executablePath == inventory.bundlePath + "/" + component.relativePath else {
                throw UninstallPreviewError.unrecognizedJob
            }
            let plist: ProtectedServiceConfiguration.IdentityRead?
            do {
                plist = try readPlist(job.path)
                if let plist { try validateAccountPlist(plist.bytes, job: job) }
            } catch { throw UninstallPreviewError.unrecognizedJob }
            guard plist != nil || !listed.contains(service.label + ".plist") else { throw UninstallPreviewError.unrecognizedJob }
            return Job(kind: .service(role: service.role.rawValue), accountID: service.accountID, domainUID: service.domainUID,
                label: service.label, executionUID: service.executionUID, path: job.path, plist: plist)
        }
        var jobs = try inventory.services.map { service -> Job in
            let path: String?
            switch service.role {
            case .app: path = nil
            case .setupController:
                guard service.plistName == AdministrativeSetupConfiguration.plistName else { throw UninstallPreviewError.unsupportedScope }
                path = inventory.bundlePath + "/Contents/Library/LaunchDaemons/" + AdministrativeSetupConfiguration.plistName
            case .authority, .transport, .notificationGateway:
                guard let accountID = service.accountID else { throw UninstallPreviewError.unsupportedScope }
                let job = try manifest(service.role, accountID: accountID)
                guard job.declaration == service else { throw UninstallPreviewError.unsupportedScope }
                return try accountJob(job)
            default:
                throw UninstallPreviewError.unsupportedScope
            }
            return Job(kind: .service(role: service.role.rawValue), accountID: service.accountID, domainUID: service.domainUID,
                label: service.label, executionUID: service.executionUID, path: path, plist: nil)
        }
        let inventoryNames = Set(inventory.services.filter { $0.accountID != nil }.compactMap(\.plistName))
        for account in scope.preparations {
            let id = account.accountID
            let prefix = try RuntimePreparationPaths(accountID: id).namespace + "."
            let extra = entries.filter { $0.utf8.starts(with: prefix.utf8) && !inventoryNames.contains($0) }
            guard !extra.isEmpty else { continue }
            guard let plan = scope.servicePlans[id] else { throw UninstallPreviewError.unrecognizedJob }
            let roles: [AuthorityCodeRole] = [.authority, .transport, .notificationGateway]
            let candidates = try roles.map { try manifest($0, accountID: id) }
            for name in extra {
                if let job = candidates.first(where: { $0.declaration.plistName == name }) {
                    jobs.append(try accountJob(job))
                } else {
                    guard let intentID = scope.journalIntentIDs[id], let gateway = plan.claims.first(where: { $0.role == .gateway }),
                          release.manifest.components.first(where: { $0.role == .notificationGateway })?.relativePath
                            == GatewayJournalSetupServiceConfiguration.executableRelativePath else { throw UninstallPreviewError.unrecognizedJob }
                    let job = try GatewayJournalSetupJobManifest(accountID: id, intentID: intentID, bundlePath: inventory.bundlePath)
                    guard name == job.label + ".plist", let plist = try? readPlist(job.path),
                          plist.bytes == job.bytes else { throw UninstallPreviewError.unrecognizedJob }
                    jobs.append(Job(kind: .gatewayJournalSetup(intentID: intentID), accountID: id, domainUID: nil,
                        label: job.label, executionUID: gateway.number, path: job.path, plist: plist))
                }
            }
        }
        return Self(macID: inventory.macID, installationID: inventory.installationID, inventoryRevision: inventory.revision,
            releaseDigest: inventory.releaseDigest, bundlePath: inventory.bundlePath, bundleIdentity: .init(bundle),
            protectedRootPath: URL(fileURLWithPath: MachineBootstrap.machineDirectory).deletingLastPathComponent().path,
            applicationEntryIdentity: shortcut.map(FileIdentity.init), accounts: accounts, dedicatedAccounts: dedicated, recordedJobs: jobs)
    }

    private static func validateAccountPlist(_ bytes: Data, job: InstalledAccountJobManifest) throws {
        let decoded = try PropertyListSerialization.propertyList(from: bytes, options: [], format: nil)
        guard let values = decoded as? [String: Any], values["Label"] as? String == job.declaration.label,
              values["Program"] as? String == job.executablePath, values["UserName"] as? String == job.userName,
              values["GroupName"] as? String == job.groupName, let arguments = values["ProgramArguments"] as? [String]
        else { throw UninstallPreviewError.unrecognizedJob }
        if arguments == job.arguments { return }
        guard job.declaration.role != .authority, let id = job.declaration.accountID else { throw UninstallPreviewError.unrecognizedJob }
        let settingsJob = try InstalledAccountJobManifest(accountID: id, role: job.declaration.role,
            executionUID: job.declaration.executionUID, userName: job.userName, bundlePath: job.bundlePath, settingsConsumerHostEnabled: true)
        guard arguments == settingsJob.arguments else { throw UninstallPreviewError.unrecognizedJob }
    }
}

extension UninstallPreview: Decodable {
    public init(from decoder: any Decoder) throws {
        enum Key: String, CodingKey {
            case macID, installationID, inventoryRevision, releaseDigest, bundlePath, bundleIdentity, protectedRootPath
            case applicationEntryPath, applicationEntryIdentity, accounts, dedicatedAccounts, recordedJobs, receiptIdentifiers
        }
        let fields = try decoder.container(keyedBy: Key.self)
        try self.init(macID: fields.decode(Data.self, forKey: .macID),
            installationID: fields.decode(Data.self, forKey: .installationID),
            inventoryRevision: fields.decode(Data.self, forKey: .inventoryRevision),
            releaseDigest: fields.decode(Data.self, forKey: .releaseDigest),
            bundlePath: fields.decode(String.self, forKey: .bundlePath),
            bundleIdentity: fields.decode(FileIdentity.self, forKey: .bundleIdentity),
            protectedRootPath: fields.decode(String.self, forKey: .protectedRootPath),
            applicationEntryIdentity: fields.decodeIfPresent(FileIdentity.self, forKey: .applicationEntryIdentity),
            accounts: fields.decode([Account].self, forKey: .accounts),
            dedicatedAccounts: fields.decode([DedicatedAccount].self, forKey: .dedicatedAccounts),
            recordedJobs: fields.decode([Job].self, forKey: .recordedJobs))
        guard try fields.decode(String.self, forKey: .applicationEntryPath) == applicationEntryPath,
              try fields.decode([String].self, forKey: .receiptIdentifiers) == receiptIdentifiers else {
            throw UninstallPreviewError.unsupportedScope
        }
    }
}
