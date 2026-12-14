import CryptoKit
import Darwin
import Foundation

/// Reuses the native stop session and protected plist identity checks for the sealed account jobs.
final class UninstallNativeJobEffects {
    private let plan: UninstallRemovalPlan
    private let policy: AuthorityCodePolicy
    private let activity: ReleaseActivityToken
    private let verify: () throws -> Void
    private var stops: [String: RuntimeJobStopSession] = [:]

    init(plan: UninstallRemovalPlan, policy: AuthorityCodePolicy, activity: ReleaseActivityToken,
         verify: @escaping () throws -> Void) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        guard plan.preview.bundlePath == MachineBootstrap.bundlePath else { throw UninstallDrainError.wrongInstallation }
        try activity.validateExclusive()
        try verify()
        self.plan = plan
        self.policy = policy
        self.activity = activity
        self.verify = verify
    }

    func inspect(_ effect: UninstallRemovalPlan.Effect) throws -> UninstallRemovalExecution.TargetState {
        try verify()
        switch effect {
        case .stopJob(let expected):
            if let job = try journalManifest(expected) {
                switch try GatewayJournalSetupJobRegistration.inspect(job) {
                case .absent: return .absent
                case .matchingActive, .matchingStopped: return .exact
                case .conflicting: throw RuntimeActivationError.conflictingPlan
                }
            }
            let (matches, loaded) = try observeJob(expected)
            guard loaded else {
                if let stop = stops[expected.label] { try stop.requireRemoved() }
                return .absent
            }
            guard matches != nil else { throw RuntimeActivationError.conflictingPlan }
            return .exact
        case .removePlist(let expected):
            return try inspectPlist(expected) == nil ? .absent : .exact
        default:
            throw UninstallDrainError.invalidRecord
        }
    }

    func perform(_ effect: UninstallRemovalPlan.Effect) throws {
        try verify()
        switch effect {
        case .stopJob(let expected):
            if let job = try journalManifest(expected) {
                try Self.waitForStop(request: {
                    try GatewayJournalSetupJobRegistration.stopForUninstall(job, verifyCurrent: verifyMutation)
                }, observe: {
                    try inspect(effect) == .absent
                })
                return
            }
            let (manifest, loaded) = try observeJob(expected)
            guard loaded else { return }
            guard let manifest else { throw RuntimeActivationError.conflictingPlan }
            let stop: RuntimeJobStopSession
            if let retained = stops[expected.label] {
                stop = retained
            } else {
                stop = try RuntimeJobStopSession.open(job: manifest, policy: policy, rootActivity: activity,
                    verifyOwnerAndFence: { [verify] in
                        try verify()
                        try UninstallRemovalPermission.requireFullDiskAccess()
                    })
                stops[expected.label] = stop
            }
            try Self.waitForStop(request: { try stop.poll() == .registrationRemoved },
                observe: { try stop.observeRemoval() == .registrationRemoved })
        case .removePlist(let expected):
            try removePlist(expected)
        default:
            throw UninstallDrainError.invalidRecord
        }
    }

    /// Issue one removal request, then observe settlement within the same uninstall effect.
    static func waitForStop(request: () throws -> Bool, observe: () throws -> Bool,
                            now: () -> ContinuousClock.Instant = { .now }, pause: () -> Void = { _ = usleep(100_000) }) throws {
        if try request() { return }
        let deadline = now() + .seconds(5)
        while now() < deadline {
            pause()
            guard now() < deadline else { break }
            if try observe() { return }
        }
        throw JournalLeaseError.busy
    }

    /// Detects a stopped Root account-job executable that survived the launchd registration.
    func requireRootAccountProcessesAbsent() throws {
        try verify()
        let rootJobs = plan.preview.recordedJobs.filter { $0.accountID != nil && $0.executionUID == 0 }
        let executables = Set(try rootJobs.flatMap { try manifests($0).map(\.executablePath) })
        guard !executables.isEmpty else { return }
        let capacity = 8_192
        let capacityBytes = capacity * MemoryLayout<pid_t>.stride
        var pids = [pid_t](repeating: 0, count: capacity)
        for filter in [PROC_UID_ONLY, PROC_RUID_ONLY] {
            errno = 0
            let bytes = pids.withUnsafeMutableBytes { buffer in
                proc_listpids(UInt32(filter), 0, buffer.baseAddress, Int32(capacityBytes))
            }
            let code = errno
            guard code == 0, bytes >= 0, Int(bytes) < capacityBytes, bytes % Int32(MemoryLayout<pid_t>.stride) == 0 else {
                throw JournalLeaseError.system(code == 0 ? EIO : code)
            }
            for pid in pids.prefix(Int(bytes) / MemoryLayout<pid_t>.stride) where pid > 1 {
                // Darwin defines PROC_PIDPATHINFO_MAXSIZE as four times PATH_MAX.
                var path = [CChar](repeating: 0, count: 4 * Int(PATH_MAX))
                errno = 0
                let size = path.withUnsafeMutableBytes { buffer in
                    proc_pidpath(pid, buffer.baseAddress, UInt32(buffer.count))
                }
                let error = errno
                if size == 0 && error == ESRCH { continue }
                guard size > 0 else { throw JournalLeaseError.system(error == 0 ? EIO : error) }
                guard let name = path.withUnsafeBufferPointer({ buffer in
                    buffer.baseAddress.flatMap { String(validatingCString: $0) }
                }) else { throw JournalLeaseError.unsafeMetadata }
                guard !executables.contains(name) else { throw JournalLeaseError.busy }
            }
        }
        try verify()
    }

    private func verifyMutation() throws {
        try verify()
        try UninstallRemovalPermission.requireFullDiskAccess()
    }

    private func journalManifest(_ expected: UninstallPreview.Job) throws -> GatewayJournalSetupJobManifest? {
        guard case .gatewayJournalSetup(let intentID) = expected.kind else { return nil }
        guard plan.preview.recordedJobs.contains(expected), let id = expected.accountID else { throw UninstallDrainError.invalidRecord }
        let job = try GatewayJournalSetupJobManifest(accountID: id, intentID: intentID, bundlePath: plan.preview.bundlePath)
        guard job.label == expected.label, job.path == expected.plistPath,
              Data(SHA256.hash(data: job.bytes)) == expected.plistDigest else { throw UninstallDrainError.invalidRecord }
        return job
    }

    private func manifests(_ expected: UninstallPreview.Job) throws -> [InstalledAccountJobManifest] {
        guard plan.preview.recordedJobs.contains(expected), let accountID = expected.accountID,
              case .service(let raw) = expected.kind, let role = AuthorityCodeRole(rawValue: raw), expected.domainUID == nil else {
            throw UninstallDrainError.invalidRecord
        }
        let name: String
        if role == .authority {
            name = "root"
        } else {
            let serviceRole: ServiceAccountRole = role == .notificationGateway ? .gateway : .transport
            guard plan.preview.dedicatedAccounts.contains(where: {
                $0.accountID == accountID && $0.role == serviceRole.rawValue && $0.number == expected.executionUID
            }) else { throw UninstallDrainError.invalidRecord }
            name = ServiceAccountClaim.recordName(accountID: accountID, role: serviceRole)
        }
        func make(gatewayControl: Bool = false, settingsHost: Bool = false,
                  readiness: Bool = false, setupHealth: Bool = false) throws -> InstalledAccountJobManifest {
            try .init(accountID: accountID, role: role, executionUID: expected.executionUID, userName: name,
                bundlePath: plan.preview.bundlePath, gatewaySettingsControlEnabled: gatewayControl,
                settingsConsumerHostEnabled: settingsHost, installedReadinessEnabled: readiness,
                retainedSetupHealthEnabled: setupHealth)
        }
        let ordinary = try make()
        guard ordinary.declaration.label == expected.label, ordinary.path == expected.plistPath else {
            throw UninstallDrainError.invalidRecord
        }
        if role == .authority {
            return [ordinary, try make(gatewayControl: true), try make(gatewayControl: true, readiness: true),
                    try make(gatewayControl: true, setupHealth: true),
                    try make(gatewayControl: true, readiness: true, setupHealth: true)]
        }
        return [ordinary, try make(settingsHost: true)]
    }

    private func observeJob(_ expected: UninstallPreview.Job) throws -> (InstalledAccountJobManifest?, Bool) {
        try verify()
        let candidates = try manifests(expected)
        let target = "system/" + expected.label
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", target])
        if RuntimeJobStopSession.isExactAbsence(result, label: expected.label) { return (nil, false) }
        guard result.exitCode == 0, result.errorOutput.isEmpty else { throw RuntimeActivationError.unavailable }
        let loaded = try LaunchdJobObservation.decode(result.output, target: target)
        let matches = candidates.filter { loaded.matches($0) }
        guard matches.count == 1 else { throw RuntimeActivationError.conflictingPlan }
        return (matches[0], true)
    }

    private func inspectPlist(_ expected: UninstallPreview.Job) throws -> ProtectedServiceConfiguration.IdentityRead? {
        guard let path = try journalManifest(expected)?.path ?? manifests(expected).first?.path else { throw UninstallDrainError.invalidRecord }
        guard let retained = try ProtectedServiceConfiguration.readOptionalInstalledJob(path: path) else { return nil }
        guard let identity = expected.plistIdentity, let digest = expected.plistDigest,
              retained.identity == PreparationFileIdentity(device: identity.device, inode: identity.inode),
              Data(SHA256.hash(data: retained.bytes)) == digest else { throw JournalLeaseError.identityChanged }
        return retained
    }

    private func removePlist(_ expected: UninstallPreview.Job) throws {
        guard let retained = try inspectPlist(expected) else { return }
        let parent = try ProtectedSetupDirectory(anchor: "/", relativePath: String(InstalledAccountJobManifest.directory.dropFirst()),
            owner: 0, visibility: .sharedMetadata, createIfMissing: false)
        defer { parent.close() }
        if let job = try journalManifest(expected) {
            _ = try GatewayJournalSetupJobArtifacts.removeJobFile(job: job, jobs: parent, owner: 0, expectedIdentity: retained.identity,
                jobIsAbsent: { try GatewayJournalSetupJobRegistration.isAbsent(job) }, verifyCurrent: verifyMutation)
        } else {
            guard case .service(let raw) = expected.kind, let role = AuthorityCodeRole(rawValue: raw),
                  let accountID = expected.accountID else { throw UninstallDrainError.invalidRecord }
            guard try !observeJob(expected).1 else { throw JournalLeaseError.busy }
            try AdministrativeSetupPublication.removeUninstallJobPlist(retained, accountID: accountID, role: role,
                directory: parent, verify: verifyMutation)
        }
    }
}
