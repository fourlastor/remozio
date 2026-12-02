import Darwin
import Foundation
import Security

struct UninstallRecoveryAuthority: Codable, Equatable {
    let planDigest: Data
    let teamID: String
    let identifier: String
    let floor: UInt64

    static func capture(_ plan: UninstallRemovalPlan) throws -> Self {
        let configuration = try AdministrativeSetupConfiguration.load(path: AdministrativeSetupConfiguration.startupPath)
        guard configuration.macID == plan.drain.macID, configuration.installationID == plan.drain.installationID,
              configuration.releaseDigest == plan.drain.releaseDigest,
              let setup = configuration.codePolicy.entries.first(where: { $0.role == .setupController && $0.active }) else {
            throw UninstallDrainError.wrongInstallation
        }
        let policy = try XPCPeerPolicy(teamID: setup.teamID, componentIdentifier: setup.identifier,
            approvedCodeDirectoryHashes: [setup.codeDirectoryHash], expectedUserID: 0)
        try DynamicCodeValidation.validateSelf(requirement: policy.requirement)
        return try .init(planDigest: plan.digest, teamID: setup.teamID, identifier: setup.identifier,
            floor: max(setup.minimumGeneration, setup.installedGeneration))
    }

    func verifyCarrier(_ profile: PackageBootstrapProfile) throws {
        guard let policy = try policy(profile) else { throw PackageBootstrapError.wrongRelease }
        try DynamicCodeValidation.validateSelf(requirement: policy.requirement)
        var code: SecCode?, staticCode: SecStaticCode?, information: CFDictionary?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess, let staticCode,
              SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information) == errSecSuccess,
              let values = information as? [String: Any],
              values[kSecCodeInfoUnique as String] as? Data == profile.setupHash,
              let plist = values[kSecCodeInfoPList as String] as? [String: Any] else {
            throw PackageBootstrapError.wrongRelease
        }
        _ = try SignedExecutableValidation.validatedGeneration(plist["RemozioSecurityGeneration"],
            committedFloor: floor, installedGeneration: floor)
    }

    func policy(_ profile: PackageBootstrapProfile) throws -> XPCPeerPolicy? {
        guard teamID == profile.teamID, floor > 0 else { return nil }
        return try XPCPeerPolicy(teamID: teamID, componentIdentifier: identifier,
            approvedCodeDirectoryHashes: [profile.setupHash], expectedUserID: 0)
    }
}
