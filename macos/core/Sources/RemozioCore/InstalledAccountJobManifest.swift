import Foundation
import RemozioProtocol

/// A fixed per-account system job. Its unsigned plist derives authority from protected setup state and signed code.
struct InstalledAccountJobManifest: Sendable {
    static let directory = "/Library/LaunchDaemons"
    let declaration: InstallationService
    let bundlePath: String
    let configurationPath: String
    let executablePath: String
    let arguments: [String]
    let userName: String
    let groupName: String
    let machServices: Set<String>
    var path: String { Self.directory + "/" + declaration.plistName! }

    /// Where the job of an account is, without the setup state that only root can read.
    static func path(accountID: Data, role: AuthorityCodeRole) throws -> String {
        directory + "/" + label(try RuntimePreparationPaths(accountID: accountID), role) + ".plist"
    }
    private static func label(_ paths: RuntimePreparationPaths, _ role: AuthorityCodeRole) -> String {
        paths.namespace + (role == .authority ? ".authority" : role == .notificationGateway ? ".gateway" : ".transport")
    }

    /// `gatewaySettingsControlEnabled` adds the gateway settings control Mach service to the Root job. Setup still uses it
    /// for the gateway settings fence, so it stays until Setup stops installing the gateway (#1185).
    init(accountID: Data, role: AuthorityCodeRole, executionUID: UInt32, userName: String,
         bundlePath: String, gatewaySettingsControlEnabled: Bool = false, settingsConsumerHostEnabled: Bool = false,
         installedReadinessEnabled: Bool = false, retainedSetupHealthEnabled: Bool = false) throws {
        let paths = try RuntimePreparationPaths(accountID: accountID)
        let serviceRole: ServiceAccountRole = role == .notificationGateway ? .gateway : .transport
        guard role == .authority || role == .transport || role == .notificationGateway,
              !gatewaySettingsControlEnabled || role == .authority,
              !installedReadinessEnabled || (role == .authority && gatewaySettingsControlEnabled),
              !retainedSetupHealthEnabled || (role == .authority && gatewaySettingsControlEnabled),
              !settingsConsumerHostEnabled || role == .transport || role == .notificationGateway,
              role == .authority ? (executionUID == 0 && userName == "root") :
                (executionUID > 0 && executionUID < UInt32.max && userName == ServiceAccountClaim.recordName(accountID: accountID, role: serviceRole)),
              bundlePath.hasPrefix("/"), bundlePath.hasSuffix(".app"), bundlePath.utf8.count < 4096, Self.validXML(bundlePath),
              bundlePath.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy({
                  !$0.isEmpty && $0 != "." && $0 != ".." && !$0.utf8.contains(0) && $0.utf8.count <= 255
              }) else { throw InstallationServiceManifestError.invalidExpectation }
        let label = Self.label(paths, role)
        declaration = try .init(role: role, kind: .daemon, domainUID: nil, executionUID: executionUID,
            label: label, plistName: label + ".plist", accountID: accountID)
        self.bundlePath = bundlePath; self.userName = userName
        groupName = role == .authority ? "wheel" : userName
        let relative = role == .authority ? InstalledAuthorityCommandConfiguration.executablePath :
            role == .notificationGateway ? "Contents/Library/LaunchServices/RemozioGateway" : "Contents/Library/LaunchServices/RemozioTransport"
        executablePath = bundlePath + "/" + relative
        configurationPath = role == .authority ? paths.privateDirectory + "/command-host.cbor" :
            role == .notificationGateway ? (settingsConsumerHostEnabled
                ? paths.serviceDirectory + "/" + GatewaySettingsConsumerHostConfiguration.gatewayFileName : paths.gatewayConfiguration) : paths.transportConfiguration
        arguments = [executablePath, role == .authority ? "--command-configuration" :
            role == .notificationGateway ? (settingsConsumerHostEnabled ? "--settings-host" : "--configuration") :
            settingsConsumerHostEnabled ? "--host" : "--pairing-configuration", configurationPath]
        machServices = role == .authority ? Set([paths.authorityService, paths.commandService, paths.presenceService]
            + (gatewaySettingsControlEnabled ? [paths.gatewaySettingsControlService] : [])
            + (installedReadinessEnabled ? [try MachineUpdateAuthorityReadinessDeclaration.serviceName(accountID: accountID)] : [])
            + (retainedSetupHealthEnabled ? [
                try MachineUpdateRetainedSetupHealthService.authority(accountID: accountID),
                try MachineUpdateRetainedSetupHealthService.transportStartupView(accountID: accountID),
              ] : [])) :
            role == .notificationGateway ? Set([paths.gatewayService, paths.gatewayWakeService]
                + (settingsConsumerHostEnabled ? [try GatewaySettingsConsumerRole.gateway.serviceName(accountID: accountID),
                    try GatewaySettingsConsumerRole.gateway.recoveryServiceName(accountID: accountID)] : [])) :
                Set([paths.pairingService] + (settingsConsumerHostEnabled ? [try GatewaySettingsConsumerRole.transport.serviceName(accountID: accountID),
                    try GatewaySettingsConsumerRole.transport.recoveryServiceName(accountID: accountID)] : []))
    }
    // Stable XML avoids dictionary-order differences across fresh-process recovery.
    var bytes: Data {
        let strings: [(String, String)] = [("Label", declaration.label), ("Program", executablePath),
            ("UserName", userName), ("GroupName", groupName)]
        let prefix = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n"
        var xml = prefix
        for (key, value) in strings { xml += "<key>\(key)</key><string>\(Self.escape(value))</string>\n" }
        xml += "<key>ProgramArguments</key><array>" + arguments.map { "<string>\(Self.escape($0))</string>" }.joined() + "</array>\n"
        xml += "<key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n<key>MachServices</key><dict>"
        for name in machServices.sorted() { xml += "<key>\(Self.escape(name))</key><true/>" }
        xml += "</dict>\n</dict></plist>\n"
        return Data(xml.utf8)
    }
    func validate(_ bytes: Data, inventory: InstallationInventory, release: SignedReleaseEvidence) throws {
        guard bytes.count <= 65536, !bytes.isEmpty, inventory.bundlePath == bundlePath,
              inventory.services.contains(declaration),
              let component = release.manifest.components.first(where: { $0.role == declaration.role }),
              executablePath == bundlePath + "/" + component.relativePath else { throw InstallationServiceManifestError.declarationMismatch }
        try inventory.compareRelease(release)
        guard bytes == self.bytes else { throw InstallationServiceManifestError.declarationMismatch }
    }
    private static func validXML(_ value: String) -> Bool {
        value.unicodeScalars.allSatisfy { scalar in
            let n = scalar.value
            return n == 9 || n == 10 || n == 13 || (0x20...0xd7ff).contains(n)
                || (0xe000...0xfffd).contains(n) || (0x10000...0x10ffff).contains(n)
        }
    }
    private static func escape(_ value: String) -> String {
        value.replacingOccurrences(of: "&", with: "&amp;")
            .replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
            .replacingOccurrences(of: "\r", with: "&#13;").replacingOccurrences(of: "\t", with: "&#9;").replacingOccurrences(of: "\n", with: "&#10;")
            .replacingOccurrences(of: "\"", with: "&quot;").replacingOccurrences(of: "'", with: "&apos;")
    }
}
