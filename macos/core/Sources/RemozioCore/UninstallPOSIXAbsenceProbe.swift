import Darwin
import Foundation

/// Verify removal through a fresh POSIX view. A long-lived Setup process can retain a deleted account in its cache.
public enum UninstallPOSIXAbsenceProbe {
    public static let mode = "--check-uninstall-account-absence"
    private static let executable = MachineBootstrap.bundlePath + "/" + AdministrativeSetupConfiguration.executablePath

    private enum Status: Int32 {
        case absent = 0
        case namePresent = 1
        case numberPresent = 2
    }

    static func verify(claim: ServiceAccountClaim, kind: ServiceDirectoryKind) throws {
        guard getuid() == 0, geteuid() == 0, try DynamicCodeValidation.selfPath() == executable else {
            throw UninstallDrainError.wrongInstallation
        }
        let category = kind == .user ? "user" : "group"
        let result = try BoundedNativeCommand.run(executable: executable,
            arguments: [mode, category, claim.name, String(claim.number)], timeoutMilliseconds: 3_000, maximumOutputBytes: 512)
        try requireAbsence(result)
    }

    static func requireAbsence(_ result: BoundedNativeCommand.Result) throws {
        guard result.output.isEmpty, result.errorOutput.isEmpty else { throw ServiceAccountProvisioningError.unavailable }
        switch Status(rawValue: result.exitCode) {
        case .absent: return
        case .namePresent: throw UninstallDirectoryConflict.check(.posixName)
        case .numberPresent: throw UninstallDirectoryConflict.check(.posixNumber)
        case nil: throw ServiceAccountProvisioningError.unavailable
        }
    }

    /// The child reads only the two supplied indexes and emits no account data.
    public static func exitCode(for arguments: [String]) -> Int32 {
        let directory = ServiceAccountPOSIXDirectory()
        return exitCode(for: arguments) { kind, index in
            switch kind {
            case .user: return try directory.user(index) != nil
            case .group: return try directory.group(index) != nil
            }
        }
    }

    static func exitCode(for arguments: [String], exists: (ServiceDirectoryKind, ServiceAccountPOSIXDirectory.Index) throws -> Bool)
        -> Int32 {
        guard arguments.count == 3 else { return EX_USAGE }
        let kind: ServiceDirectoryKind
        switch arguments[0] {
        case "user": kind = .user
        case "group": kind = .group
        default: return EX_USAGE
        }
        let name = arguments[1]
        guard name.utf8.count == 31, name.hasPrefix("_rmz_t_") || name.hasPrefix("_rmz_g_"),
              name.utf8.dropFirst(7).allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
              let number = UInt32(arguments[2]), number > 0, number < UInt32.max, number != 80,
              String(number) == arguments[2] else { return EX_USAGE }
        do {
            if try exists(kind, .name(name)) { return Status.namePresent.rawValue }
            if try exists(kind, .number(number)) { return Status.numberPresent.rawValue }
            return Status.absent.rawValue
        } catch { return EX_UNAVAILABLE }
    }
}
