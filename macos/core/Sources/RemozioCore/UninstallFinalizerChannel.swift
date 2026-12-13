import Darwin
import Foundation
import RemozioProtocol

/// The connected descriptors carry only this finalizer attempt's fixed protocol. The driver transfers one endpoint.
final class UninstallFinalizerChannel: Sendable {
    enum Message: Equatable {
        case prepare(installation: Data, binding: UninstallFinalizerBinding)
        case ready(attempt: UUID, pid: pid_t)
        case serviceManagementCleared(attempt: UUID)
        case completed(attempt: UUID, fullDiskAccessReset: Bool)

        private static let limits = try! CBORLimits(maxBytes: 256, maxDepth: 1, maxItems: 9)

        func encode() throws -> Data {
            let fields: [UInt64: CBORValue]
            switch self {
            case let .prepare(installation, binding):
                guard installation.count == 16 else { throw UninstallDrainError.invalidRecord }
                fields = [0: .unsigned(1), 1: .bytes(installation), 2: .bytes(try binding.bytes)]
            case let .ready(attempt, pid):
                guard pid > 1 else { throw UninstallDrainError.invalidRecord }
                fields = [0: .unsigned(2), 1: .bytes(ServiceAccountPlan.bytes(attempt)), 2: .unsigned(UInt64(pid))]
            case .serviceManagementCleared(let attempt):
                fields = [0: .unsigned(3), 1: .bytes(ServiceAccountPlan.bytes(attempt))]
            case let .completed(attempt, fullDiskAccessReset):
                fields = [0: .unsigned(4), 1: .bytes(ServiceAccountPlan.bytes(attempt)), 2: .boolean(fullDiskAccessReset)]
            }
            return try DeterministicCBOR.encode(.map(fields), limits: Self.limits)
        }

        static func decode(_ bytes: Data) throws -> Self {
            guard case .map(let fields) = try DeterministicCBOR.decode(bytes, limits: limits),
                  case .bytes(let id) = fields[1], id.count == 16 else { throw UninstallDrainError.invalidRecord }
            let result: Self
            switch fields[0] {
            case .unsigned(1):
                guard fields.count == 3, case .bytes(let binding) = fields[2] else { throw UninstallDrainError.invalidRecord }
                result = .prepare(installation: id, binding: try UninstallFinalizerBinding.decode(binding))
            case .unsigned(2):
                guard fields.count == 3, case .unsigned(let raw) = fields[2], let pid = pid_t(exactly: raw) else { throw UninstallDrainError.invalidRecord }
                result = .ready(attempt: uuid(id), pid: pid)
            case .unsigned(3):
                guard fields.count == 2 else { throw UninstallDrainError.invalidRecord }
                result = .serviceManagementCleared(attempt: uuid(id))
            case .unsigned(4):
                guard fields.count == 3, case .boolean(let fullDiskAccessReset) = fields[2] else {
                    throw UninstallDrainError.invalidRecord
                }
                result = .completed(attempt: uuid(id), fullDiskAccessReset: fullDiskAccessReset)
            default:
                throw UninstallDrainError.invalidRecord
            }
            guard try result.encode() == bytes else { throw UninstallDrainError.invalidRecord }
            return result
        }

        private static func uuid(_ bytes: Data) -> UUID {
            UUID(uuid: bytes.withUnsafeBytes { $0.loadUnaligned(as: uuid_t.self) })
        }
    }

    static let childDescriptor: Int32 = 3
    static let leaseDescriptor: Int32 = 4
    private static let maximumFrame = 256
    let handle: FileHandle

    init(taking descriptor: Int32) throws {
        handle = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
        let flags = fcntl(descriptor, F_GETFL)
        var enabled: Int32 = 1
        guard flags >= 0, fcntl(descriptor, F_SETFL, flags | O_NONBLOCK) == 0,
              fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0,
              setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size)) == 0 else {
            throw JournalLeaseError.system(errno)
        }
    }

    static func pair() throws -> (driver: UninstallFinalizerChannel, child: UninstallFinalizerChannel) {
        var pair: [Int32] = [-1, -1]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else { throw JournalLeaseError.system(errno) }
        defer { for descriptor in pair { _ = Darwin.close(descriptor) } }
        let driver = fcntl(pair[0], F_DUPFD_CLOEXEC, 32)
        guard driver >= 0 else { throw JournalLeaseError.system(errno) }
        let driverChannel = try UninstallFinalizerChannel(taking: driver)
        let child = fcntl(pair[1], F_DUPFD_CLOEXEC, 32)
        guard child >= 0 else { throw JournalLeaseError.system(errno) }
        return (driverChannel, try UninstallFinalizerChannel(taking: child))
    }

    func send(_ message: Message, until deadline: ContinuousClock.Instant) throws {
        let payload = try message.encode()
        var length = UInt16(payload.count).bigEndian
        var frame = withUnsafeBytes(of: &length) { Data($0) }
        frame.append(payload)
        try move(&frame, sending: true, until: deadline)
    }

    func receive(until deadline: ContinuousClock.Instant) throws -> Message {
        var header = Data(count: MemoryLayout<UInt16>.size)
        try move(&header, sending: false, until: deadline)
        let length = Int(header.withUnsafeBytes { UInt16(bigEndian: $0.loadUnaligned(as: UInt16.self)) })
        guard (1...Self.maximumFrame).contains(length) else { throw UninstallDrainError.invalidRecord }
        var payload = Data(count: length)
        try move(&payload, sending: false, until: deadline)
        return try Message.decode(payload)
    }

    func waitForCompletion(attempt: UUID, until deadline: ContinuousClock.Instant) async throws -> Bool {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .utility).async { [self] in
                do {
                    try send(.serviceManagementCleared(attempt: attempt), until: deadline)
                    guard case let .completed(completedAttempt, reset) = try receive(until: deadline),
                          completedAttempt == attempt else {
                        throw UninstallFinalizerExecution.Failure.wrongAttempt
                    }
                    continuation.resume(returning: reset)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func move(_ frame: inout Data, sending: Bool, until deadline: ContinuousClock.Instant) throws {
        let descriptor = handle.fileDescriptor
        try frame.withUnsafeMutableBytes { bytes in
            var offset = 0
            while offset < bytes.count {
                let remaining = ContinuousClock.now.duration(to: deadline)
                guard remaining > .zero else { throw UninstallFinalizerExecution.Failure.expired }
                let parts = remaining.components
                let milliseconds = Int32(clamping: parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000 + 1)
                let event = Int16(sending ? POLLOUT : POLLIN)
                var signal = pollfd(fd: descriptor, events: event, revents: 0)
                let ready = poll(&signal, 1, milliseconds)
                if ready < 0 && errno == EINTR { continue }
                guard ready >= 0 else { throw JournalLeaseError.system(errno) }
                guard ready > 0 else { throw UninstallFinalizerExecution.Failure.expired }
                guard signal.revents & event != 0, ContinuousClock.now < deadline else { throw JournalLeaseError.invalidated }
                let base = bytes.baseAddress!.advanced(by: offset)
                let length = bytes.count - offset
                let count = sending ? Darwin.write(descriptor, base, length) : Darwin.read(descriptor, base, length)
                if count < 0 && (errno == EINTR || errno == EAGAIN) { continue }
                guard count >= 0 else { throw JournalLeaseError.system(errno) }
                guard count != 0 else { throw JournalLeaseError.invalidated }
                offset += count
            }
        }
    }
}
