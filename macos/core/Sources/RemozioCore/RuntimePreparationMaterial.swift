import CryptoKit
import Darwin
import Foundation
import RemozioProtocol

public enum RuntimePreparationError: Error, Equatable {
    case invalidRecord, changedScope, missingMaterial, conflictingMaterial, custodyNotAccepted, incomplete, exhausted
}

/// Public identity reference only. This record contains no private transport key or provider credential.
struct RuntimeMaterialReference: Equatable, Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    static let formatName = "runtime.material-reference"
    static let supportedVersions: Set<UInt64> = [1, 2, 3]
    let materialID: Data
    let services: ServiceAccountPlan
    let materialDigest: Data
    let transportPublicKeyInfo: Data
    let gateway: GatewayRegistrationIdentity
    let serviceActivity: ServiceReleaseActivityReference?
    let auditDeliveryVersion: UInt64?
    /// Excluded from equality. The bytes are a pure function of the fields above.
    private let canonicalCache = CanonicalBytesCache()
    var formatVersion: UInt64 { auditDeliveryVersion != nil ? 3 : serviceActivity == nil ? 1 : 2 }
    var description: String { "RuntimeMaterialReference(redacted)" }
    var debugDescription: String { description }
    init(materialID: Data, services: ServiceAccountPlan, materialDigest: Data,
         transportPublicKeyInfo: Data, gateway: GatewayRegistrationIdentity,
         serviceActivity: ServiceReleaseActivityReference? = nil, auditDeliveryVersion: UInt64? = nil) throws {
        guard materialID.count == 16, materialDigest.count == 32,
              transportPublicKeyInfo.count == 91,
              let key = try? P256.Signing.PublicKey(derRepresentation: transportPublicKeyInfo),
              key.derRepresentation == transportPublicKeyInfo, key.x963Representation != services.authorityPublicKey,
              gateway.macID == services.macID, gateway.accountID == services.accountID,
              gateway.rootPublicKey == services.authorityPublicKey,
              auditDeliveryVersion == nil || (auditDeliveryVersion == 1 && serviceActivity != nil) else { throw RuntimePreparationError.invalidRecord }
        self.materialID = materialID; self.services = services; self.materialDigest = materialDigest
        try serviceActivity?.validate(services: services)
        self.transportPublicKeyInfo = transportPublicKeyInfo; self.gateway = gateway; self.serviceActivity = serviceActivity; self.auditDeliveryVersion = auditDeliveryVersion
    }
    var transportPublicKeyX963: Data { get throws {
        try P256.Signing.PublicKey(derRepresentation: transportPublicKeyInfo).x963Representation
    } }
    var encoded: Data { get throws { try canonicalCache.bytes {
        var fields: [UInt64: CBORValue] = [0: .unsigned(formatVersion), 1: .bytes(materialID),
            2: .bytes(try services.encoded), 3: .bytes(materialDigest), 4: .bytes(transportPublicKeyInfo), 5: .bytes(try gateway.encode())]
        if let serviceActivity { fields[6] = .bytes(try serviceActivity.encoded) }
        if let auditDeliveryVersion { fields[7] = .unsigned(auditDeliveryVersion) }
        return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
    } } }
    static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              case .unsigned(let version) = fields[0], supportedVersions.contains(version),
              Set(fields.keys) == Set(UInt64(0)...(version + 4)),
              case .bytes(let id) = fields[1], case .bytes(let services) = fields[2],
              case .bytes(let digest) = fields[3], case .bytes(let pin) = fields[4],
              case .bytes(let gateway) = fields[5] else { throw RuntimePreparationError.invalidRecord }
        let activity: ServiceReleaseActivityReference?
        if version == 1 { activity = nil }
        else {
            guard case .bytes(let bytes) = fields[6] else { throw RuntimePreparationError.invalidRecord }
            activity = try .decode(bytes)
        }
        let auditDeliveryVersion: UInt64?
        if version == 3 {
            guard fields[7] == .unsigned(1) else { throw RuntimePreparationError.invalidRecord }; auditDeliveryVersion = 1
        } else { auditDeliveryVersion = nil }
        let result = try Self(materialID: id, services: .decode(services), materialDigest: digest,
            transportPublicKeyInfo: pin, gateway: .decode(gateway), serviceActivity: activity, auditDeliveryVersion: auditDeliveryVersion)
        guard try result.encoded == bytes else { throw RuntimePreparationError.invalidRecord }; return result
    }
    func validate(account: AccountPreparationIntent, services: ServiceAccountPlan) throws {
        try self.services.validate(account: account)
        guard try self.services.encoded == services.encoded else { throw RuntimePreparationError.changedScope }
    }
    static var limits: CBORLimits { get throws { try .init(maxBytes: 8192, maxDepth: 1, maxItems: 17) } }
}

/// Retained publication progress only. Completion is not current health or service activation.
struct RuntimePreparationState: Equatable {
    let reference: RuntimeMaterialReference?
    let configurationPublished: Bool
}

/// Root-private bootstrap material. The transport file key is never part of shared setup exports or RPC progress.
/// This initial record is immutable. Certificate renewal requires a separate protected transition.
struct RuntimePreparationMaterial: CustomStringConvertible, CustomDebugStringConvertible {
    static let formatName = "runtime.preparation-material"
    static let supportedVersions: Set<UInt64> = [1, 2, 3]
    let materialID: Data
    let services: ServiceAccountPlan
    let transportIdentity: Data
    let transportPublicKeyInfo: Data
    let gateway: GatewayRegistrationIdentity
    let serviceActivity: ServiceReleaseActivityReference?
    let auditDeliveryVersion: UInt64?
    var formatVersion: UInt64 { auditDeliveryVersion != nil ? 3 : serviceActivity == nil ? 1 : 2 }
    var description: String { "RuntimePreparationMaterial(redacted)" }
    var debugDescription: String { description }
    init(materialID: Data, services: ServiceAccountPlan, transportIdentity: Data,
         transportPublicKeyInfo: Data, gateway: GatewayRegistrationIdentity,
         serviceActivity: ServiceReleaseActivityReference? = nil, auditDeliveryVersion: UInt64? = nil) throws {
        _ = try RuntimeMaterialReference(materialID: materialID, services: services, materialDigest: Data(repeating: 0, count: 32),
            transportPublicKeyInfo: transportPublicKeyInfo, gateway: gateway, serviceActivity: serviceActivity, auditDeliveryVersion: auditDeliveryVersion)
        guard !transportIdentity.isEmpty, transportIdentity.count <= 16_384 else { throw RuntimePreparationError.invalidRecord }
        // The configured TLS loader still checks the current certificate validity on every startup.
        _ = try TransportFileIdentity.load(bytes: transportIdentity, publicKeyInfo: transportPublicKeyInfo)
        self.materialID = materialID; self.services = services; self.transportIdentity = transportIdentity
        try serviceActivity?.validate(services: services)
        self.transportPublicKeyInfo = transportPublicKeyInfo; self.gateway = gateway; self.serviceActivity = serviceActivity; self.auditDeliveryVersion = auditDeliveryVersion
    }
    static func create(services: ServiceAccountPlan, notValidBefore: Date, notValidAfter: Date,
                       serviceActivity: ServiceReleaseActivityReference? = nil, auditDeliveryVersion: UInt64? = nil) throws -> Self {
        let transport = try TransportFileIdentity.create(notValidBefore: notValidBefore, notValidAfter: notValidAfter)
        let registration = try GatewayRegistrationIdentity(ownerID: AccountPreparationIntent.randomID(), macID: services.macID,
            accountID: services.accountID, gatewayID: AccountPreparationIntent.randomID(),
            lifecycleEpoch: AccountPreparationIntent.randomID(), rootPublicKey: services.authorityPublicKey)
        return try .init(materialID: AccountPreparationIntent.randomID(), services: services,
            transportIdentity: transport.encoded, transportPublicKeyInfo: transport.subjectPublicKeyInfo, gateway: registration,
            serviceActivity: serviceActivity, auditDeliveryVersion: auditDeliveryVersion)
    }
    var reference: RuntimeMaterialReference { get throws {
        try .init(materialID: materialID, services: services, materialDigest: Data(SHA256.hash(data: encoded)),
            transportPublicKeyInfo: transportPublicKeyInfo, gateway: gateway, serviceActivity: serviceActivity, auditDeliveryVersion: auditDeliveryVersion)
    } }
    var encoded: Data { get throws {
        var fields: [UInt64: CBORValue] = [0: .unsigned(formatVersion),
            1: .text("remozio-runtime-file-material"), 2: .bytes(materialID), 3: .bytes(try services.encoded),
            4: .bytes(transportIdentity), 5: .bytes(transportPublicKeyInfo), 6: .bytes(try gateway.encode())]
        if let serviceActivity { fields[7] = .bytes(try serviceActivity.encoded) }
        if let auditDeliveryVersion { fields[8] = .unsigned(auditDeliveryVersion) }
        return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
    } }
    static func decode(_ bytes: Data) throws -> Self {
        guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
              case .unsigned(let version) = fields[0], supportedVersions.contains(version),
              Set(fields.keys) == Set(UInt64(0)...(version + 5)),
              fields[1] == .text("remozio-runtime-file-material"), case .bytes(let id) = fields[2],
              case .bytes(let services) = fields[3], case .bytes(let transport) = fields[4],
              case .bytes(let pin) = fields[5], case .bytes(let gateway) = fields[6] else { throw RuntimePreparationError.invalidRecord }
        let activity: ServiceReleaseActivityReference?
        if version == 1 { activity = nil }
        else {
            guard case .bytes(let bytes) = fields[7] else { throw RuntimePreparationError.invalidRecord }
            activity = try .decode(bytes)
        }
        let auditDeliveryVersion: UInt64?
        if version == 3 {
            guard fields[8] == .unsigned(1) else { throw RuntimePreparationError.invalidRecord }; auditDeliveryVersion = 1
        } else { auditDeliveryVersion = nil }
        let result = try Self(materialID: id, services: .decode(services), transportIdentity: transport,
            transportPublicKeyInfo: pin, gateway: .decode(gateway), serviceActivity: activity, auditDeliveryVersion: auditDeliveryVersion)
        guard try result.encoded == bytes else { throw RuntimePreparationError.invalidRecord }; return result
    }
    static var limits: CBORLimits { get throws { try .init(maxBytes: 32_768, maxDepth: 1, maxItems: 19) } }
}

/// Initial credential retention only. Registration, provider setup and runtime health are independent steps.
enum RuntimeMaterialPreparation {
    enum PublicationChecks { case full, runtimePreparation, confirmedRuntimeReadback }

    static func prepareFileIdentity(account: AccountPreparationIntent, services: ServiceAccountPlan,
                                    expected: RuntimeMaterialReference?, fileCustodyAccepted: Bool,
                                    serviceActivityEnabled: Bool = false,
                                    publicationChecks: PublicationChecks = .full,
                                    selectAuditDelivery: (RuntimeMaterialReference?) throws -> UInt64? = { _ in nil },
                                    verifyBoundary: () throws -> Void = {},
                                    verifyCurrent: () throws -> Void) throws -> RuntimePreparationMaterial {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard fileCustodyAccepted else { throw RuntimePreparationError.custodyNotAccepted }
        return try withoutActuallyEscaping(verifyCurrent) { verify in
        try services.validate(account: account); try verify()
        let authority = try AccountPreparationController.authorityDirectory(accountID: account.accountID)
        let path = (authority as NSString).deletingLastPathComponent + "/Runtime"
        func open(_ path: String, visibility: ProtectedSetupDirectory.Visibility) throws -> ProtectedSetupDirectory {
            if publicationChecks == .full {
                return try .createOrOpen(path: path, visibility: visibility)
            }
            return try .createOrOpen(path: path, visibility: visibility, beforePublication: verifyBoundary)
        }
        let directory: ProtectedSetupDirectory
        if expected == nil {
            if publicationChecks == .full { try verifyBoundary() }
            directory = try open(path, visibility: .privateState)
        } else {
            directory = try ProtectedSetupDirectory(anchor: "/", relativePath: String(path.dropFirst()),
                owner: 0, createIfMissing: false)
        }
        defer { directory.close() }
        if expected == nil, publicationChecks == .full { try verifyBoundary() }
        else { try verify() }
        return try restoreOrCreate(directory: directory, owner: 0, account: account, services: services,
            expected: expected, selectAuditDelivery: selectAuditDelivery, verifyCurrent: verify, verifyBoundary: verifyBoundary,
            publicationChecks: publicationChecks, verifyMaterial: { material in
                guard (material.serviceActivity != nil) == serviceActivityEnabled else { throw RuntimePreparationError.conflictingMaterial }
                if let activity = material.serviceActivity {
                    try validateServiceActivity(account: account, activity: activity, verifyCurrent: verify)
                }
            }, make: { auditDeliveryVersion in
                let activity: ServiceReleaseActivityReference?
                if serviceActivityEnabled {
                    let paths = try RuntimePreparationPaths(accountID: account.accountID)
                    var opened: [ProtectedSetupDirectory] = []
                    defer { for directory in opened.reversed() { directory.close() } }
                    if publicationChecks == .full { try verifyBoundary() }
                    for path in [RuntimePreparationPaths.sharedDirectory, RuntimePreparationPaths.sharedDirectory + "/Services", paths.serviceDirectory] {
                        try verify()
                        opened.append(try open(path, visibility: .sharedMetadata))
                    }
                    if publicationChecks == .full { try verifyBoundary() } else { try verify() }
                    let prepared = try ServiceReleaseActivityFileProvisioning.prepare(account: account, services: services,
                        mode: .createIfAbsent, expected: nil, verifyCurrent: verify, verifyBoundary: verifyBoundary,
                        verifyReadback: publicationChecks == .full ? nil : verify)
                    activity = try .init(services: services, identities: prepared.identities)
                } else { activity = nil }
                let now = Date()
                return try .create(services: services, notValidBefore: now.addingTimeInterval(-60),
                    notValidAfter: now.addingTimeInterval(365 * 86_400), serviceActivity: activity, auditDeliveryVersion: auditDeliveryVersion)
            })
        }
    }
    static func validateServiceActivity(account: AccountPreparationIntent, activity: ServiceReleaseActivityReference,
                                        verifyCurrent: () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try activity.services.validate(account: account)
        try withoutActuallyEscaping(verifyCurrent) { verify in
            _ = try ServiceReleaseActivityFileProvisioning.prepare(account: account, services: activity.services,
                mode: .requireExisting, expected: activity.identities, verifyCurrent: verify)
        }
    }
    /// Read retained material before selecting a fresh format; an absent database reference is not creation authority.
    static func restoreOrCreate(directory: ProtectedSetupDirectory, owner: uid_t, account: AccountPreparationIntent,
                                services: ServiceAccountPlan, expected: RuntimeMaterialReference?,
                                selectAuditDelivery: (RuntimeMaterialReference?) throws -> UInt64?,
                                verifyCurrent: () throws -> Void, verifyBoundary: () throws -> Void = {},
                                publicationChecks: PublicationChecks = .full,
                                verifyMaterial: (RuntimePreparationMaterial) throws -> Void = { _ in },
                                make: (UInt64?) throws -> RuntimePreparationMaterial,
                                didStage: (AdministrativeSetupPublication.Stage) throws -> Void = { _ in }) throws -> RuntimePreparationMaterial {
        try restoreOrCreate(directory: directory, owner: owner, account: account, services: services, expected: expected,
            verifyCurrent: verifyCurrent, verifyBoundary: verifyBoundary, publicationChecks: publicationChecks, verifyMaterial: { material in
                let selected = try selectAuditDelivery(material.reference)
                guard selected == material.auditDeliveryVersion else { throw RuntimePreparationError.conflictingMaterial }
                try verifyMaterial(material)
            }, make: {
                try verifyCurrent()
                let selected = try selectAuditDelivery(nil)
                try verifyCurrent()
                let created = try make(selected)
                guard created.auditDeliveryVersion == selected else { throw RuntimePreparationError.conflictingMaterial }
                return created
            }, didStage: didStage)
    }
    // Same-owner fixtures cannot prove Root isolation, service ownership transfer, or administrator authorization.
    static func restoreOrCreate(directory: ProtectedSetupDirectory, owner: uid_t, account: AccountPreparationIntent,
                                services: ServiceAccountPlan, expected: RuntimeMaterialReference?,
                                verifyCurrent: () throws -> Void, verifyBoundary: () throws -> Void = {},
                                publicationChecks: PublicationChecks = .full,
                                verifyMaterial: (RuntimePreparationMaterial) throws -> Void = { _ in },
                                make: () throws -> RuntimePreparationMaterial,
                                didStage: (AdministrativeSetupPublication.Stage) throws -> Void = { _ in }) throws -> RuntimePreparationMaterial {
        guard getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
        try services.validate(account: account); try expected?.validate(account: account, services: services)
        let file = AdministrativeSetupPublication.File.runtimeRecord
        func publish(_ value: RuntimePreparationMaterial, didStage: (AdministrativeSetupPublication.Stage) throws -> Void = { _ in }) throws {
            if publicationChecks == .full {
                _ = try AdministrativeSetupPublication.publish(value.encoded, file: file, directory: directory,
                    owner: owner, verify: verifyCurrent, verifyBoundary: verifyBoundary, didStage: didStage)
            } else {
                try AdministrativeSetupPublication.publishRuntimeFile(value.encoded, file: file, directory: directory, owner: owner,
                    retainedDuringThisRun: publicationChecks == .confirmedRuntimeReadback,
                    verifyCurrent: verifyCurrent, verifyBoundary: verifyBoundary, didStage: didStage)
            }
        }
        func verify(_ value: RuntimePreparationMaterial) throws {
            try verifyCurrent(); try value.services.validate(account: account)
            guard try value.services.encoded == services.encoded else { throw RuntimePreparationError.changedScope }
            if let expected { guard try value.reference == expected else { throw RuntimePreparationError.conflictingMaterial } }
            try verifyMaterial(value); try verifyCurrent(); try directory.validate()
        }
        var recordIdentity: PreparationFileIdentity?
        func read() throws -> RuntimePreparationMaterial? {
            try verifyCurrent()
            return try directory.withPrivateDirectory { parent in
                var info = stat()
                if fstatat(parent, file.name, &info, AT_SYMLINK_NOFOLLOW) != 0 {
                    if errno == ENOENT { return nil }
                    throw JournalLeaseError.system(errno)
                }
                let record = try ProtectedServiceConfiguration.readIdentity(anchor: directory.path, relativePath: file.name, owner: owner)
                if let recordIdentity, recordIdentity != record.identity { throw JournalLeaseError.identityChanged }
                recordIdentity = record.identity
                return try RuntimePreparationMaterial.decode(record.bytes)
            }
        }
        try verifyCurrent()
        if let retained = try read() {
            try verify(retained)
            try publish(retained)
            guard let checked = try read(), try checked.encoded == retained.encoded else { throw RuntimePreparationError.conflictingMaterial }
            try verify(retained); return retained
        }
        guard expected == nil else { throw RuntimePreparationError.missingMaterial }
        let created = try make(); try verify(created)
        try publish(created, didStage: didStage)
        guard let retained = try read(), try retained.reference == created.reference else {
            throw RuntimePreparationError.conflictingMaterial
        }
        try verify(retained); return retained
    }
}
