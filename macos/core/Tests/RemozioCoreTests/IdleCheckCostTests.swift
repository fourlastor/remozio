import Darwin
import Foundation
import RemozioProtocol
import Security
import Synchronization
import XCTest
@testable import RemozioCore

/// Measures the CPU time of the checks that an idle Authority and Transport repeat (#1200).
/// A normal run makes a few calls, which only keeps the fixtures working. Set REMOZIO_IDLE_CHECK_COST=1 to measure
/// calls without a pause, or REMOZIO_IDLE_PACE=1 to measure Authority's calls at its idle pace, about one minute per test.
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

    private static func openNewAccount(_ root: URL) throws -> AuthorityJournal {
        try createAccount(root)
        let journal = try AuthorityJournal(storage: openStorage(root))
        // Installed accounts use the permanent replay format, which adds tables to both digests.
        XCTAssertEqual(try journal.installPermanentReplay(), .installed)
        return journal
    }

    /// The command receiver makes this read before every wait. Its signature check is not part of it.
    @Sendable private static func receiverRead(_ journal: AuthorityJournal) throws {
        try journal.read { transaction in
            _ = try AuthoritySelfValidation.requirement(transaction: transaction)
            _ = try transaction.directApprovalTrust(maximumPayloadBytes: 65536)
            _ = try transaction.codePolicy()
        }
    }

    func testVerifiedJournalReadCost() throws {
        try withRoot { root in
            let journal = try Self.openNewAccount(root)
            try measureCPU("journal, command receiver policy read") { try Self.receiverRead(journal) }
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

    // MARK: Authority at its idle pace

    private static let pacing = ProcessInfo.processInfo.environment["REMOZIO_IDLE_PACE"] == "1"
    /// The command receiver waits 250 ms between two reads. The maintenance loop accepts no interval below 100 ms.
    private static let idleInterval = pacing ? 250 : 100

    /// Counts the calls of one loop and reads the CPU time of the whole process between the first and the last measured one.
    /// So the total includes waking up for each call. The process must do nothing else. `inside` is the part of the call itself.
    private final class PacedCalls: Sendable {
        private struct State {
            var made = 0, finished = false, inside = 0.0, priority = "unknown"
            var before: (CPUTime, ContinuousClock.Instant)?, after: (CPUTime, ContinuousClock.Instant)?
            var error: (any Error)?
        }
        struct Result { let calls: Int, user: Double, system: Double, inside: Double, wall: Double, priority: String }
        private let state = Mutex(State()), done = DispatchSemaphore(value: 0)
        private let warmUp: Int, calls: Int, call: @Sendable () throws -> Void
        init(warmUp: Int, calls: Int, call: @escaping @Sendable () throws -> Void) {
            self.warmUp = warmUp; self.calls = calls; self.call = call
        }
        /// Microseconds that this thread has used on the CPU.
        private static func threadTime() throws -> Double {
            var value = timespec()
            guard clock_gettime(CLOCK_THREAD_CPUTIME_ID, &value) == 0 else { throw Fault.fixture }
            return Double(value.tv_sec) * 1_000_000 + Double(value.tv_nsec) / 1000
        }
        /// Returns false when no more calls are needed.
        @discardableResult func turn() -> Bool {
            guard !state.withLock({ $0.finished }) else { return false }
            let used = Swift.Result { () throws -> Double in
                let began = try Self.threadTime(); try call()
                return try Self.threadTime() - began
            }
            let more = state.withLock { state in
                do {
                    let used = try used.get()
                    if state.made >= warmUp { state.inside += used }
                    state.made += 1
                    if state.made == warmUp { state.before = (try CPUTime.current(), .now) }
                    guard state.made == warmUp + calls else { return true }
                    state.after = (try CPUTime.current(), .now)
                    // The priority that this thread really has, not only the one that the queue was given.
                    state.priority = DispatchQoS.QoSClass(rawValue: qos_class_self()).map { "\($0)" } ?? "unknown"
                } catch { state.error = error }
                state.finished = true
                return false
            }
            if !more { done.signal() }
            return more
        }
        func result(within seconds: Int) throws -> Result {
            guard done.wait(timeout: .now() + .seconds(seconds)) == .success else { throw Fault.fixture }
            return try state.withLock { state in
                if let error = state.error { throw error }
                guard let before = state.before, let after = state.after else { throw Fault.fixture }
                let wall = before.1.duration(to: after.1).components
                return Result(calls: calls, user: after.0.user - before.0.user, system: after.0.system - before.0.system, inside: state.inside,
                    wall: Double(wall.seconds) * 1_000_000 + Double(wall.attoseconds) / 1e12, priority: state.priority)
            }
        }
    }

    /// A queue with the priority of the real receiver's queue, which this reads from a worker that never starts.
    private func receiverQueue() throws -> DispatchQueue {
        let worker = try AuthorityCommandReceiveWorker(submissionLimits: Self.limits, makeHost: { throw Fault.fixture },
            admit: { _, _, _ in throw Fault.fixture })
        let real = try XCTUnwrap(Mirror(reflecting: worker).descendant("queue") as? DispatchQueue, "The receiver has no queue property")
        return DispatchQueue(label: "dev.remozio.tests.idle-pace", qos: real.qos)
    }

    private func start(_ calls: PacedCalls, on queue: DispatchQueue, everyMilliseconds interval: Int) {
        queue.async { while calls.turn() { if interval > 0 { Thread.sleep(forTimeInterval: Double(interval) / 1000) } } }
    }

    private func report(_ name: String, _ result: PacedCalls.Result, everyMilliseconds interval: Int) {
        guard Self.pacing else { return }
        let calls = Double(result.calls)
        print(String(format: "REMOZIO_IDLE_PACE %@: priority %@, "
            + "user %.1f us, system %.1f us, CPU %.1f us per call, of which %.1f us inside it (%ld calls, %@)",
            name, result.priority, result.user / calls, result.system / calls, (result.user + result.system) / calls,
            result.inside / calls, result.calls,
            interval > 0 ? "\(interval) ms apart" : "no pause"))
        fflush(nil)
    }

    /// Without a pause first, then at the idle pace. Both use the receiver's priority, so only the pause differs.
    func testIdlePaceOfTheReceiverRead() throws {
        try withRoot { root in
            let journal = try Self.openNewAccount(root), queue = try receiverQueue()
            let busy = PacedCalls(warmUp: Self.pacing ? 100 : 1, calls: Self.pacing ? 1000 : 2) { try Self.receiverRead(journal) }
            start(busy, on: queue, everyMilliseconds: 0)
            report("receiver policy read", try busy.result(within: 120), everyMilliseconds: 0)
            let idle = PacedCalls(warmUp: Self.pacing ? 8 : 1, calls: Self.pacing ? 240 : 2) { try Self.receiverRead(journal) }
            start(idle, on: queue, everyMilliseconds: Self.idleInterval)
            report("receiver policy read", try idle.result(within: 180), everyMilliseconds: Self.idleInterval)
            try journal.close()
        }
    }

    /// Runs in the real maintenance loop, which has its own queue without an explicit priority.
    func testIdlePaceOfTheMaintenanceRead() throws {
        try withRoot { root in
            let journal = try Self.openNewAccount(root)
            let calls = PacedCalls(warmUp: Self.pacing ? 8 : 1, calls: Self.pacing ? 240 : 2) { try journal.read { _ in } }
            let loop = try AuthorityMaintenanceLoop(intervalMilliseconds: Self.idleInterval, work: { calls.turn() }, failed: {})
            try loop.start(); defer { loop.close() }
            report("verified read in the maintenance loop", try calls.result(within: 180), everyMilliseconds: Self.idleInterval)
            loop.close(); try journal.close()
        }
    }

    /// The requirement that this test process already satisfies. Authority's own needs the signed release.
    private static func ownRequirement() throws -> String {
        var code: SecCode?, file: SecStaticCode?, requirement: SecRequirement?, text: CFString?
        guard SecCodeCopySelf([], &code) == errSecSuccess, let code,
              SecCodeCopyStaticCode(code, [], &file) == errSecSuccess, let file,
              SecCodeCopyDesignatedRequirement(file, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &text) == errSecSuccess, let text else { throw Fault.fixture }
        return text as String
    }

    /// The idle receiver repeats this check once per reuse limit.
    func testIdlePaceOfTheSignatureCheck() throws {
        let requirement = try Self.ownRequirement(), queue = try receiverQueue()
        let limit = Int(CommandReceiveSelfCheck.reuseLimit.components.seconds) * 1000
        for (interval, calls) in Self.pacing ? [(0, 100), (limit, 12)] : [(0, 2), (100, 2)] {
            let check = PacedCalls(warmUp: 1, calls: calls) { try DynamicCodeValidation.validateSelf(requirement: requirement) }
            start(check, on: queue, everyMilliseconds: interval)
            report("signature check", try check.result(within: 180), everyMilliseconds: interval)
        }
    }

    /// Four receiver reads and four maintenance reads per second for 90 seconds, for a profiler to record.
    func testIdlePaceOfBothReadsForAProfile() throws {
        try withRoot { root in
            let journal = try Self.openNewAccount(root), queue = try receiverQueue(), count = Self.pacing ? 360 : 2
            let receiver = PacedCalls(warmUp: 1, calls: count) { try Self.receiverRead(journal) }
            let maintenance = PacedCalls(warmUp: 1, calls: count) { try journal.read { _ in } }
            let loop = try AuthorityMaintenanceLoop(intervalMilliseconds: Self.idleInterval, work: { maintenance.turn() }, failed: {})
            if Self.pacing { print("REMOZIO_IDLE_PACE profile: process \(getpid()) starts, for about 90 seconds"); fflush(nil) }
            start(receiver, on: queue, everyMilliseconds: Self.idleInterval)
            try loop.start(); defer { loop.close() }
            let first = try receiver.result(within: 240); _ = try maintenance.result(within: 240)
            loop.close(); try journal.close()
            guard Self.pacing else { return }
            print(String(format: "REMOZIO_IDLE_PACE profile: user %.2f %%, system %.2f %%, CPU %.2f %% of one core with both reads",
                first.user / first.wall * 100, first.system / first.wall * 100, (first.user + first.system) / first.wall * 100))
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
