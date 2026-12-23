import Darwin
import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

/// Measures the CPU time of the checks that an idle Authority and Transport repeat (#1200).
/// A normal run makes a few calls, which only keeps the fixtures working. Set REMOZIO_IDLE_CHECK_COST=1 to measure.
/// The results have no limit: they depend on the machine, so they are printed and never asserted.
final class IdleCheckCostTests: XCTestCase {
    private enum Fault: Error { case fixture }
    private static let measuring = ProcessInfo.processInfo.environment["REMOZIO_IDLE_CHECK_COST"] == "1"
    private static let warmUpCalls = measuring ? 100 : 1
    private static let measuredCalls = measuring ? 1000 : 3
    // Every lease checks each directory of its path again, so the fixtures repeat the depth of the installed paths.
    private static let shared = "Library/Application Support/Remozio"
    private static let accountName = String(repeating: "02", count: 16)

    private static let mac = Data(repeating: 1, count: 16), account = Data(repeating: 2, count: 16)
    private static let epoch = Data(repeating: 3, count: 16)
    private static var limits: CBORLimits { get throws { try .init(maxBytes: 16384, maxDepth: 8, maxItems: 512) } }

    private struct CPUTime {
        let user: Double, system: Double
        /// Microseconds that this process has used on the CPU. Time spent waiting does not count.
        static func current() throws -> CPUTime {
            var usage = rusage()
            guard getrusage(RUSAGE_SELF, &usage) == 0 else { throw Fault.fixture }
            func microseconds(_ value: timeval) -> Double { Double(value.tv_sec) * 1_000_000 + Double(value.tv_usec) }
            return CPUTime(user: microseconds(usage.ru_utime), system: microseconds(usage.ru_stime))
        }
    }

    private func measureCPU(_ name: String, _ call: () throws -> Void) throws {
        for _ in 0..<Self.warmUpCalls { try call() }
        let clock = ContinuousClock(), started = clock.now, before = try CPUTime.current()
        for _ in 0..<Self.measuredCalls { try call() }
        let after = try CPUTime.current(), elapsed = started.duration(to: clock.now)
        guard Self.measuring else { return }
        let calls = Double(Self.measuredCalls), user = (after.user - before.user) / calls, system = (after.system - before.system) / calls
        let wall = (Double(elapsed.components.seconds) * 1_000_000 + Double(elapsed.components.attoseconds) / 1e12) / calls
        print(String(format: "REMOZIO_IDLE_CHECK_COST %@: user %.1f us, system %.1f us, CPU %.1f us, elapsed %.1f us per call (%ld calls)",
            name, user, system, user + system, wall, Self.measuredCalls))
    }

    private func withRoot(_ body: (URL) throws -> Void) throws {
        guard let canonical = realpath(FileManager.default.temporaryDirectory.path, nil) else { throw Fault.fixture }
        defer { free(canonical) }
        let root = URL(fileURLWithPath: String(cString: canonical)).appendingPathComponent("remozio-idle-cost-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: root) }
        try body(root)
    }

    // MARK: Authority

    private static let journalDirectory = shared + "/Accounts/" + accountName + "/Authority/Journal"
    private static let continuityDirectory = shared + "/Accounts/" + accountName + "/Authority/Continuity"

    private static func openJournal(_ root: URL, initial: AuthorityJournalInitialization? = nil) throws -> sending JournalDatabase {
        let limits = try limits
        return try JournalDatabase(lease: ProtectedJournalLease(anchor: root.path, relativeDirectory: journalDirectory, owner: getuid()),
            macID: mac, accountID: account, recordLimits: limits, descriptorLimits: limits, decisionLimits: limits,
            maximumConsumptions: 10, busyMilliseconds: 100, initialize: initial != nil, initialAuthority: initial)
    }

    private static func openContinuity(_ root: URL, initial: ContinuityCheckpoint? = nil,
                                excluding: ProtectedStorageLease.DirectoryIdentity? = nil) throws -> sending ContinuityStore {
        try ContinuityStore(lease: ProtectedContinuityLease(anchor: root.path, relativeDirectory: continuityDirectory,
            owner: getuid(), excludingDirectory: excluding), macID: mac, accountID: account, initialize: initial)
    }

    private static func openStorage(_ root: URL) throws -> sending AuthorityStorage {
        try AuthorityStorage(openJournal: { try openJournal(root) }, openContinuity: { try openContinuity(root, excluding: $0) })
    }

    /// The storage of a new account: its first audit epoch and code policy, no phone and no request.
    private static func createAccount(_ root: URL) throws {
        for (directory, database) in [(journalDirectory, "journal.sqlite"), (continuityDirectory, "continuity.sqlite")] {
            let path = root.appendingPathComponent(directory)
            try FileManager.default.createDirectory(at: path, withIntermediateDirectories: true)
            guard chmod(path.path, 0o700) == 0 else { throw Fault.fixture }
            for file in ["writer.lock", database] {
                let fd = Darwin.open(path.appendingPathComponent(file).path, O_CREAT | O_EXCL | O_WRONLY, 0o600)
                guard fd >= 0 else { throw Fault.fixture }
                Darwin.close(fd)
            }
        }
        let limits = try limits, contract = try RequestContract(requestKind: .command, wireVersion: 1, schemaVersion: 3)
        let descriptor = try AuditEpochDescriptor.decode(DeterministicCBOR.encode(.map([
            0: .unsigned(1), 1: .bytes(mac), 2: .bytes(account), 3: .bytes(epoch),
            4: .unsigned(1), 5: .unsigned(1), 6: .null, 7: .null, 8: .null]), limits: limits), limits: limits)
        let policy = try AuthorityCodePolicy(entries: [.init(role: .authority, teamID: "ABCDEFGHIJ",
            identifier: "dev.sebastiano.remozio.macos.authority", installedGeneration: 1, minimumGeneration: 1,
            codeDirectoryHash: Data(repeating: 4, count: 20), active: true)])
        let database = try openJournal(root, initial: AuthorityJournalInitialization(descriptor: descriptor, codePolicy: policy,
            capabilities: ContractCapabilities(contracts: [contract: []]), allowedContracts: [contract]))
        let checkpoint = try database.read {
            try CheckpointedJournal.checkpoint(transaction: $0, epoch: epoch, generation: 1, authorityGeneration: 1)
        }
        try database.close()
        try openContinuity(root, initial: checkpoint).close()
    }

    func testVerifiedJournalReadCost() throws {
        try withRoot { root in
            try Self.createAccount(root)
            let journal = try AuthorityJournal(storage: Self.openStorage(root))
            // Installed accounts use the permanent replay format, which adds tables to both digests.
            XCTAssertEqual(try journal.installPermanentReplay(), .installed)
            // The command receiver makes this read before every wait. Its signature check is not part of it.
            try measureCPU("journal, command receiver policy read") {
                try journal.read { transaction in
                    _ = try AuthoritySelfValidation.requirement(transaction: transaction)
                    _ = try transaction.directApprovalTrust(maximumPayloadBytes: 65536)
                    _ = try transaction.codePolicy()
                }
            }
            try measureCPU("journal, verified read only") { try journal.read { _ in } }
            try journal.close()

            // The parts of a verified read, to show what its cost depends on.
            let database = try Self.openJournal(root), continuity = try Self.openContinuity(root)
            try measureCPU("part, journal transaction without digests") { try database.read { _ in } }
            try measureCPU("part, journal transaction with both digests") { try database.read { _ = try $0.continuityDigests() } }
            try measureCPU("part, continuity store read") { _ = try continuity.read() }
            continuity.close(); try database.close()
        }
    }

    // MARK: Transport

    /// Repeats the steps of `GatewaySettingsConsumerNativeScope.validateMetadata(polling: true)`.
    /// The real scope needs a Root-owned installation and a service account, so this copy must follow that method.
    private final class LightCheck: @unchecked Sendable {
        private let root: String, bytes: Data, placement: ReleaseDestinationLease, bundle: PreparationFileIdentity
        private let trust: ServiceAccountTrust, lock = NSRecursiveLock()
        private static let bundleName = "Remozio.app"
        private static let configuration = services + "/transport-host.cbor"
        static let services = IdleCheckCostTests.shared + "/Services/" + IdleCheckCostTests.accountName

        init(root: URL) throws {
            let applications = IdleCheckCostTests.shared + "/Applications"
            try FileManager.default.createDirectory(at: root.appendingPathComponent(applications + "/" + Self.bundleName),
                withIntermediateDirectories: true)
            try FileManager.default.createDirectory(at: root.appendingPathComponent(Self.services), withIntermediateDirectories: true)
            self.root = root.path
            // The size is a guess. It changes only one small read.
            bytes = Data(repeating: 7, count: 4096)
            let file = root.appendingPathComponent(Self.configuration)
            try bytes.write(to: file)
            guard chmod(file.path, 0o644) == 0 else { throw Fault.fixture }
            placement = try ReleaseDestinationLease(anchor: root.path, relativeDirectory: applications, owner: getuid())
            bundle = try placement.preparationCopyIdentity(name: Self.bundleName)
            trust = try ServiceAccountTrust(check: {}, lost: {})
            trust.start()
        }
        func close() { trust.stop(); placement.close() }

        func validate() throws {
            try lock.withLock {
                try trust.require()
                guard try ProtectedServiceConfiguration.read(anchor: root, relativePath: Self.configuration, owner: getuid(),
                    privateFile: false) == bytes else { throw Fault.fixture }
                try placement.validate()
                guard try placement.preparationCopyIdentity(name: Self.bundleName) == bundle else { throw Fault.fixture }
            }
        }
    }

    func testTransportPollingCheckCost() throws {
        try withRoot { root in
            let check = try LightCheck(root: root)
            defer { check.close() }
            let path = root.appendingPathComponent(LightCheck.services + "/" + ServiceReleaseActivityBarrier.fileName(.transport)).path
            let fd = Darwin.open(path, O_RDONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o440)
            guard fd >= 0 else { throw Fault.fixture }
            defer { Darwin.close(fd) }
            var info = stat()
            guard fchmod(fd, 0o440) == 0, fstat(fd, &info) == 0 else { throw Fault.fixture }
            let barrier = try ServiceReleaseActivityBarrier(
                directory: ReleaseDestinationLease(anchor: root.path, relativeDirectory: LightCheck.services, owner: getuid()),
                role: .transport, owner: getuid(), group: info.st_gid, reader: getuid(),
                expected: .init(device: UInt32(bitPattern: info.st_dev), inode: info.st_ino), exclusiveAllowed: false,
                verifyCurrent: { try check.validate() }, verifyPolling: { try check.validate() })
            let token = try barrier.acquireShared()
            defer { token.close() }
            try measureCPU("transport, light check") { try check.validate() }
            // One poll makes the light check twice and inspects the activity lock between them.
            try measureCPU("transport, whole validatePolling call") { try token.validatePolling() }
        }
    }
}
