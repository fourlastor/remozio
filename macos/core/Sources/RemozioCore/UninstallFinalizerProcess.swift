import Darwin
import Foundation

/// The verified Setup daemon and its child share only the private channel and an exclusive custody descriptor.
struct UninstallFinalizerProcess {
    static let mode = "--finalize-uninstall"
    private static let executable = MachineBootstrap.bundlePath + "/" + AdministrativeSetupConfiguration.executablePath

    struct Ready {
        let pid: pid_t
        let channel: UninstallFinalizerChannel
    }

    static func spawn(installation: Data, binding: UninstallFinalizerBinding, custody: Int32,
                      until deadline: ContinuousClock.Instant, verify: () throws -> Void,
                      retainChild: (pid_t) throws -> Void) throws -> Ready {
        guard getuid() == 0, geteuid() == 0, getppid() == 1, binding.daemonPID == getpid(),
              try DynamicCodeValidation.selfPath() == executable else { throw UninstallDrainError.wrongInstallation }
        try verify()
        let pair = try UninstallFinalizerChannel.pair()
        let lease = fcntl(custody, F_DUPFD_CLOEXEC, 32)
        guard lease >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = Darwin.close(lease) }
        var actions: posix_spawn_file_actions_t?
        var attributes: posix_spawnattr_t?
        try checked(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try checked(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        var defaults = sigset_t(), mask = sigset_t()
        sigemptyset(&defaults); sigemptyset(&mask)
        for signal in [SIGTERM, SIGINT, SIGHUP, SIGPIPE, SIGALRM] { sigaddset(&defaults, signal) }
        try checked(posix_spawnattr_setsigdefault(&attributes, &defaults))
        try checked(posix_spawnattr_setsigmask(&attributes, &mask))
        try checked(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK)))
        try checked(posix_spawn_file_actions_adddup2(&actions, pair.child.handle.fileDescriptor, UninstallFinalizerChannel.childDescriptor))
        try checked(posix_spawn_file_actions_adddup2(&actions, lease, UninstallFinalizerChannel.leaseDescriptor))
        try checked(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0))
        try checked(posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0))
        try checked(posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0))
        try checked(posix_spawn_file_actions_addchdir(&actions, "/"))
        let argv = [executable, mode].map { $0.withCString { strdup($0) } } + [nil]
        let env = ["LC_ALL=C".withCString { strdup($0) }, nil]
        defer { for pointer in argv + env { free(pointer) } }
        guard (argv.dropLast() + env.dropLast()).allSatisfy({ $0 != nil }) else { throw JournalLeaseError.system(ENOMEM) }
        var pid: pid_t = 0
        try verify()
        guard ContinuousClock.now < deadline else { throw UninstallFinalizerExecution.Failure.expired }
        try checked(argv.withUnsafeBufferPointer { args in
            env.withUnsafeBufferPointer { values in
                posix_spawn(&pid, executable, &actions, &attributes, args.baseAddress!, values.baseAddress!)
            }
        })
        let child = pid
        DispatchQueue.global(qos: .utility).async {
            var status: Int32 = 0
            while waitpid(child, &status, 0) < 0 && errno == EINTR {}
        }
        try pair.child.handle.close()
        try pair.driver.send(.prepare(installation: installation, binding: binding), until: deadline)
        guard try pair.driver.receive(until: deadline) == .ready(attempt: binding.attempt, pid: child) else {
            throw UninstallFinalizerExecution.Failure.wrongAttempt
        }
        try retainChild(child)
        try verify()
        return .init(pid: child, channel: pair.driver)
    }

    /// Run before reading the handoff or opening any targets. Default SIGALRM exits even if a syscall stalls.
    static func beginChild() throws -> (started: ContinuousClock.Instant, parent: pid_t,
                                         session: UninstallFinalizerExecution.Session, channel: UninstallFinalizerChannel) {
        let started = ContinuousClock.now
        alarm(180)
        let parent = getppid(), pid = getpid()
        guard getuid() == 0, geteuid() == 0, parent > 1,
              try DynamicCodeValidation.selfPath() == executable,
              fcntl(UninstallFinalizerChannel.leaseDescriptor, F_GETFD) >= 0 else { throw UninstallDrainError.wrongInstallation }
        guard setsid() == pid else { throw JournalLeaseError.system(errno) }
        let session = UninstallFinalizerExecution.Session(pid: pid, processGroup: getpgrp(), session: getsid(0))
        try session.verify(daemon: parent)
        return (started, parent, session, try .init(taking: UninstallFinalizerChannel.childDescriptor))
    }

    private static func checked(_ result: Int32) throws {
        guard result == 0 else { throw JournalLeaseError.system(result) }
    }
}
