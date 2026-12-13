import Darwin
import Foundation
import OSLog
import RemozioCore

@main
struct SetupMain {
    // Exit 0 reports successful one-shot setup or actual orderly service closure.
    static func main() async {
        if CommandLine.arguments.dropFirst().first == UninstallPOSIXAbsenceProbe.mode {
            exit(UninstallPOSIXAbsenceProbe.exitCode(for: Array(CommandLine.arguments.dropFirst(2))))
        }
        if Array(CommandLine.arguments.dropFirst()) == [UninstallFinalizerEntry.mode] {
            guard getuid() == 0, geteuid() == 0 else { fail("Setup finalizer requires the Root account.", code: EX_NOPERM) }
            do { try UninstallFinalizerEntry.run(); return }
            catch { fail("Setup finalizer could not complete its authorized handoff.", code: EX_CONFIG) }
        }
        // Exit 64 reports invalid command usage.
        guard CommandLine.arguments.count == 3,
              ["--configuration", "--bootstrap-installation", "--prepare-package", "--inspect-package", "--ensure-app-entry", "--preview-uninstall", "--recover-uninstall-package", "--disable-pairing-v2"].contains(CommandLine.arguments[1]) else {
            fail("Usage: RemozioSetup --configuration /absolute/protected/setup.cbor | --bootstrap-installation PUBLISHER_TEAM_ID | --prepare-package|--inspect-package|--ensure-app-entry|--preview-uninstall|--recover-uninstall-package PINNED_PROFILE | --disable-pairing-v2 ACCOUNT_ID", code: EX_USAGE)
        }
        let operation = CommandLine.arguments[1]
        let packageOperation = PackageBootstrap.Operation(rawValue: operation)
        // Exit 77 refuses a caller outside the Root account.
        guard getuid() == 0, geteuid() == 0 else {
            if let packageOperation {
                logPackageMessage(packageOperation.failureMessage(stage: .callerIdentity, error: JournalLeaseError.rootRequired))
            } else if operation == "--bootstrap-installation" {
                logPackageMessage(MachineBootstrap.failureMessage(stage: .callerIdentity, error: JournalLeaseError.rootRequired))
            }
            fail("Setup startup requires the Root account.", code: EX_NOPERM)
        }
        // Exit 78 reports configuration or startup failure.
        if let packageOperation {
            let profile: PackageBootstrapProfile
            do { profile = try PackageBootstrapProfile(argument: CommandLine.arguments[2]) }
            catch {
                logPackageMessage(packageOperation.failureMessage(stage: .profileArgument, error: error))
                failPackage()
            }
            var failureStage: PackageBootstrap.FailureStage = .unclassified
            var treeFailure: InstalledTreeFailure?
            func report(_ stage: PackageBootstrap.FailureStage) { failureStage = stage }
            func reportTree(_ stage: PackageBootstrap.FailureStage, _ detail: InstalledTreeFailure) {
                failureStage = stage
                treeFailure = detail
            }
            func reportTreeRetry(_ stage: PackageBootstrap.FailureStage, _ detail: InstalledTreeFailure, _ attempt: Int) {
                logPackageMessage(PackageBootstrap.installedTreeRetryMessage(stage: stage, failure: detail, attempt: attempt))
            }
            do {
                switch packageOperation {
                case .prepare: try PackageBootstrap.preparePayload(profile, onFailure: report)
                case .inspect:
                    print(try PackageBootstrap.inspectInstalled(profile, onTreeFailure: reportTree,
                        onTreeRetry: reportTreeRetry, onFailure: report).rawValue)
                case .ensureEntry:
                    try PackageBootstrap.ensureApplicationEntry(profile, onTreeFailure: reportTree,
                        onTreeRetry: reportTreeRetry, onFailure: report)
                case .recoverUninstall:
                    let recovered = try PackageBootstrap.recoverUninstall(profile, onFailure: report)
                    print(recovered ? "Remozio uninstall recovery completed." : "No pending Remozio uninstall recovery was found.")
                case .previewUninstall:
                    let snapshot = try PackageBootstrap.previewUninstall(profile, onTreeFailure: reportTree, onFailure: report)
                    failureStage = .resultEncoding
                    let encoder = JSONEncoder()
                    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
                    FileHandle.standardOutput.write(try encoder.encode(snapshot) + Data([10]))
                }
                return
            } catch {
                logPackageMessage(packageOperation.failureMessage(stage: failureStage, treeFailure: treeFailure, error: error))
                if packageOperation == .recoverUninstall {
                    fail("Uninstall recovery could not complete. Retained custody needs attended review.", code: EX_CONFIG)
                }
                if (error as? PackageBootstrapError) == .uninstallRecoveryRequired {
                    fail("Remozio uninstall recovery is pending. Run Remozio Uninstall Recovery.pkg before installing.", code: EX_CONFIG)
                }
                if (error as? UninstallPreviewError) == .unstable {
                    fail("The uninstall preview became unstable.", code: EX_TEMPFAIL)
                }
                failPackage()
            }
        }
        if CommandLine.arguments[1] == "--disable-pairing-v2" {
            do {
                let result = try PairingColdDisableSetup.run(accountIdentifier: CommandLine.arguments[2])
                if result == .retiredObsoleteIntent {
                    print("Retired an obsolete pairing disable record. The current pairing configuration remains active.")
                }
                return
            } catch PairingColdDisableSetup.RecoveryError.originalJobsRestored {
                fail("Pairing disable stopped before publication. Setup restored the original jobs. You can retry.", code: EX_TEMPFAIL)
            } catch PairingColdDisableSetup.RecoveryError.originalJobsRestorationFailed {
                fail("Pairing disable stopped before publication. Setup could not confirm restoration of both original jobs.", code: EX_CONFIG)
            } catch {
                fail("Pairing disable did not complete. Verify the installed account before retrying.", code: EX_CONFIG)
            }
        }
        if operation == "--bootstrap-installation" {
            var failureStage: MachineBootstrap.FailureStage = .callerIdentity
            var treeFailure: InstalledTreeFailure?
            do {
                _ = try MachineBootstrap.run(teamID: CommandLine.arguments[2], onTreeFailure: { treeFailure = $0 },
                    onTreeRetry: { failure, attempt in
                        logPackageMessage(MachineBootstrap.installedTreeRetryMessage(failure: failure, attempt: attempt))
                    }, willStage: { stage in
                        failureStage = stage
                        treeFailure = nil
                    })
                FileHandle.standardError.write(Data("Machine bootstrap prepared. Account enrollment and service registration remain separate.\n".utf8))
                return
            } catch {
                logPackageMessage(MachineBootstrap.failureMessage(stage: failureStage, treeFailure: treeFailure, error: error))
                fail("Machine bootstrap refused or failed. Retained installation state was not reset.", code: EX_CONFIG)
            }
        }
        let path = CommandLine.arguments[2]
        let termination: DaemonTermination
        do { termination = try DaemonTermination() }
        catch { fail("Setup could not install its termination handler.", code: EX_OSERR) }
        do { try await termination.run { try await run(path: path, termination: termination) } }
        catch is CancellationError { exit(EX_OK) }
        catch { fail("Setup service could not start or remain available. Check protected installation and configuration.", code: EX_CONFIG) }
    }
    private static func run(path: String, termination: DaemonTermination) async throws {
        let service = try AdministrativeSetupService.open(configurationPath: path)
        do {
            try termination.checkCancellation()
            try service.start(terminate: { code in
                // Exit 75 is a recovery-deadline crash. It does not prove closure or release the durable drain.
                fail("Setup recovery did not join before its retirement deadline.", code: code)
            })
            try termination.checkCancellation()
            FileHandle.standardError.write(Data("Local setup status is available. Recovery can still keep normal requests pending.\n".utf8))
            await withTaskCancellationHandler {
                await service.waitUntilStopped()
            } onCancel: { service.requestRetirement() }
        } catch {
            let failure = error
            try await service.close()
            throw failure
        }
    }
    private static let packageLog = Logger(subsystem: "dev.sebastiano.remozio.macos.setup-controller", category: "package-bootstrap")

    private static func logPackageMessage(_ message: String) {
        packageLog.error("\(message, privacy: .public)")
        FileHandle.standardError.write(Data((message + "\n").utf8))
    }

    private static func failPackage() -> Never {
        fail("Package preparation refused or failed. Existing code and setup state were not replaced.", code: EX_CONFIG)
    }

    private static func fail(_ message: String, code: Int32) -> Never {
        FileHandle.standardError.write(Data((message + "\n").utf8)); exit(code)
    }
}
