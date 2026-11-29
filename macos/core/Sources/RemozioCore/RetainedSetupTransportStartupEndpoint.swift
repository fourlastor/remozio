import Darwin
import Foundation

/// Owns one read-only request. Listener routing and startup remain with the installed host.
final class RetainedSetupTransportStartupEndpoint: NSObject, RetainedSetupTransportStartupXPCProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var used = false
    private var closed = false
    private let scope: RetainedSetupTransportStartupScope
    private let authenticate: () throws -> Void
    private let onHandshake: @Sendable () -> Void
    private let classify: () throws -> RetainedSetupTransportStartupProjection

    static func native(connection: NSXPCConnection, scope: RetainedSetupTransportStartupScope,
        authorityJob: InstalledAccountJobManifest, candidate: SignedReleaseEvidence, promotedOrdinary: Bool,
        requireReadScope: @escaping () throws -> Void, onHandshake: @escaping @Sendable () -> Void = {},
        onClose: @escaping @Sendable () -> Void = {}) throws -> RetainedSetupTransportStartupEndpoint {
        try requireReadScope()
        guard authorityJob.declaration.role == .authority, authorityJob.declaration.executionUID == 0,
              authorityJob.declaration.accountID == scope.binding.accountID,
              authorityJob.bundlePath == scope.job.bundlePath,
              authorityJob.machServices.contains(try MachineUpdateRetainedSetupHealthService.transportStartupView(accountID: scope.binding.accountID)),
              candidate.codeDirectoryHashes[.authority] == scope.authorityCode.codeDirectoryHash,
              candidate.codeDirectoryHashes[.transport] == scope.transportCode.codeDirectoryHash else {
            throw XPCPeerPolicyError.wrongPeer
        }
        let authority = try observe(authorityJob, code: scope.authorityCode, pid: getpid())
        let transportCode = scope.transportCode
        let policy = try XPCPeerPolicy(teamID: transportCode.teamID, componentIdentifier: transportCode.identifier,
            approvedCodeDirectoryHashes: [transportCode.codeDirectoryHash], expectedUserID: scope.job.declaration.executionUID)
        policy.configure(connection)
        let guardScope = XPCInvocationGuard(connection: connection, policy: policy)
        var transport: RuntimeJobProcessObservation?
        let endpoint = RetainedSetupTransportStartupEndpoint(scope: scope, authenticate: {
            let peer = try guardScope.verifyInvocation()
            try requireReadScope()
            if transport == nil { transport = try observe(scope.job, code: transportCode, pid: peer.processID) }
            guard let transport, transport.processID == peer.processID,
                  try !authority.hasExited(), try !transport.hasExited(),
                  try guardScope.verifyInvocation() == peer else { throw XPCPeerPolicyError.wrongPeer }
        }, onHandshake: onHandshake, classify: {
            let owner = try LocalAccountDirectory.lookup(uid: scope.binding.ownerUID)
            let projection = try MachineUpdateRetainedSetupRuntimeNativeContext.withOpenedMachine(open: {
                try MachineUpdateRetainedSetupRuntimeNativeContext.openNativeMachine(macID: scope.binding.macID,
                    opening: .retainedPolicyVerification)
            }, perform: { machine in
                try machine.retainedSetupTransportStartupProjection(scope: scope, owner: owner, candidate: candidate)
            })
            if projection == .ordinary, scope.completedBinding != nil, !promotedOrdinary { return .promotionPending }
            return projection
        })
        try guardScope.observeConnectionLifetime { [weak endpoint] in endpoint?.close(); onClose() }
        connection.exportedInterface = NSXPCInterface(with: RetainedSetupTransportStartupXPCProtocol.self)
        connection.exportedObject = endpoint
        return endpoint
    }

    static func observe(_ job: InstalledAccountJobManifest, code: AuthorityCodeEntry,
        pid: pid_t) throws -> RuntimeJobProcessObservation {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let target = "system/" + job.declaration.label
        let result = try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", target],
            timeoutMilliseconds: 1000)
        guard case .matching(let observed?) = try RuntimeJobStopSession.classify(result, job: job), observed == pid else {
            throw XPCPeerPolicyError.wrongPeer
        }
        return try RuntimeJobProcessObservation.open(job: job, code: code, processID: pid)
    }

    /// Owned fixtures can supply the peer and store controls. They cannot authorize installed startup.
    init(scope: RetainedSetupTransportStartupScope, authenticate: @escaping () throws -> Void,
        onHandshake: @escaping @Sendable () -> Void = {}, classify: @escaping () throws -> RetainedSetupTransportStartupProjection) {
        self.scope = scope
        self.authenticate = authenticate
        self.onHandshake = onHandshake
        self.classify = classify
        super.init()
    }

    func readTransportStartupMode(_ challenge: Data, reply: @escaping @Sendable (UInt64, Data?) -> Void) {
        let (mode, bytes): (UInt64, Data?) = lock.withLock {
            guard !used, !closed else { return (0, nil) }
            used = true
            do {
                guard challenge.count == 32 else { throw MachineUpdateRoleChallengeError.invalidMessage }
                try authenticate()
                onHandshake()
                let projection = try classify()
                try authenticate()
                return try projection.reply(scope: scope, challenge: challenge)
            } catch { return (0, nil) }
        }
        reply(mode, bytes)
    }

    func close() { lock.withLock { closed = true } }
    func closeAndWait() async throws { close() }
}

extension RetainedSetupTransportStartupEndpoint: MachineUpdateHealthEndpoint {}
