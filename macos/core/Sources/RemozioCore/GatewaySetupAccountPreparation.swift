import Darwin
import Foundation
import RemozioProtocol

public struct GatewaySetupPreparationChoices: Sendable, CustomStringConvertible, CustomDebugStringConvertible {
    public let provider: SetupFCMConfiguration
    public let senderID: String
    public let packageName: String
    public let settings: GatewayServiceSettings
    public let fileWakeCustodyAccepted: Bool
    public var description: String { "GatewaySetupPreparationChoices(redacted)" }
    public var debugDescription: String { description }
    public init(provider: SetupFCMConfiguration, senderID: String, packageName: String, settings: GatewayServiceSettings, fileWakeCustodyAccepted: Bool) throws {
        _ = try PhonePushTokenOffer(token: "validation", projectID: provider.project, senderID: senderID, packageName: packageName)
        self.provider = provider; self.senderID = senderID; self.packageName = packageName
        self.settings = settings; self.fileWakeCustodyAccepted = fileWakeCustodyAccepted
    }
}

/// Native preparation for the current foreground account. The setup endpoint must validate administrator rights before use.
/// No service, provider request or normal runtime configuration is activated here.
enum GatewaySetupAccountPreparation {
    /// Imports every reviewed Gateway limit. Activation timings remain part of the later activation stage.
    static func prepareImported(machine: PreparationIntentStore, account: AccountPreparationIntent,
                                choices: GatewaySetupPreparationChoices, selection: GatewayRuntimeSettingsSelection,
                                verifyCurrent: () throws -> Void) throws {
        guard try choices.settings.setupBytes == selection.service.setupBytes else { throw GatewayPreparationError.changedScope }
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        try verifyCurrent(); try machine.validateAccountPreparation(account)
        let state = try machine.gatewayPreparation(accountID: account.accountID)
        let prepared = try GatewayMaterialPreparationController.prepare(machine: machine, account: account, expected: state,
            provider: choices.provider, senderID: choices.senderID, packageName: choices.packageName,
            fileWakeCustodyAccepted: choices.fileWakeCustodyAccepted, verifyCurrent: verifyCurrent)
        guard let material = prepared.reference else { throw GatewayPreparationError.incomplete }
        let proposal = try configuration(machine: machine, account: account, material: material, choices: choices, selection: selection)
        try verifyCurrent()
        _ = try GatewayJournalSetupPreparation.prepare(machine: machine, account: account, material: material,
            configuration: proposal.gateway, expected: machine.gatewayJournalPreparation(accountID: account.accountID), verifyCurrent: verifyCurrent)
        try verifyCurrent()
    }

    // The native preparation path uses this builder before publishing its journal intent.
    static func configuration(machine: PreparationIntentStore, account: AccountPreparationIntent, material: GatewayMaterialReference,
                              choices: GatewaySetupPreparationChoices, selection: GatewayRuntimeSettingsSelection) throws -> GatewayConfigurationBundle {
        guard let foreground = try machine.runtimeActivation(accountID: account.accountID).plan,
              let inventory = try machine.inventory(), material.runtime.services.accountID == account.accountID else {
            throw GatewayPreparationError.incomplete
        }
        return try GatewayConfigurationBundle(foreground: foreground, material: material, inventory: inventory, settings: choices.settings,
            wakeMaximumConnections: selection.maximumWakeConnections,
            wakeMaximumOperations: selection.maximumWakeOperations,
            wakeChallengeLifetimeMilliseconds: selection.wakeChallengeLifetimeMilliseconds)
    }
}
