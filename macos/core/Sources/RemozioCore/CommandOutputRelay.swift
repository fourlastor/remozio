import Darwin
import Foundation
import os
import RemozioMach

/// Root's side of the helper process that copies one output stream of a command to the caller's pipe or socket.
/// The helper keeps the command running after its caller is gone (#1439). It lives as long as the command, or a
/// program that the command left behind, holds the private pipe, so it can outlive this object.
final class CommandOutputRelay {
    private static let logger = Logger(subsystem: "dev.sebastiano.remozio.macos.authority", category: "command-output")
    struct Caller { let userID: uid_t, groupID: gid_t, process: remozio_output_relay_caller_t }
    /// The writing end for the command. The owner closes it as soon as the command has its copy.
    private(set) var source: Int32
    private var channel: Int32
    private var asked = false

    init(helperPath: String, destination: Int32, caller: Caller) throws {
        var process: pid_t = -1, source: Int32 = -1, channel: Int32 = -1, identity = caller.process
        let status = remozio_output_relay_spawn(helperPath, destination, caller.userID, caller.groupID, &identity,
                                                &process, &source, &channel)
        guard status == 0 else { throw CommandExecutionError.native(status) }
        self.source = source; self.channel = channel
        let exit = DispatchSource.makeProcessSource(identifier: process, eventMask: .exit, queue: .global(qos: .utility))
        exit.setEventHandler {
            var status: Int32 = 0
            while waitpid(process, &status, 0) < 0, errno == EINTR { }
            if status != 0 { Self.logger.error("The output helper ended with status \(status, privacy: .public)") }
            exit.cancel()
        }
        exit.resume()
    }
    deinit { close() }

    /// Only a pipe or a socket has a reader that can go away.
    static func isNeeded(for descriptor: Int32) throws -> Bool {
        let type = try information(descriptor).st_mode & S_IFMT
        return type == S_IFIFO || type == S_IFSOCK
    }
    /// macOS gives every TCP socket the inode 0, so two of them can never be recognized as one stream.
    static func isSameStream(_ first: Int32, _ second: Int32) throws -> Bool {
        let first = try information(first), second = try information(second)
        return first.st_ino != 0 && first.st_dev == second.st_dev && first.st_ino == second.st_ino && first.st_mode & S_IFMT == second.st_mode & S_IFMT
    }
    private static func information(_ descriptor: Int32) throws -> stat {
        var value = stat()
        guard fstat(descriptor, &value) == 0 else { throw CommandExecutionError.native(errno) }
        return value
    }

    /// Call only after the command ended. True when everything that it wrote has left, or when the helper is gone.
    func hasPassedOnEverything() -> Bool {
        guard channel >= 0 else { return true }
        var byte: UInt8 = 0
        if !asked {
            asked = true
            _ = Darwin.write(channel, &byte, 1)
        }
        if Darwin.read(channel, &byte, 1) < 0, errno == EAGAIN || errno == EINTR { return false }
        _ = Darwin.close(channel); channel = -1
        return true
    }
    func closeSource() { if source >= 0 { _ = Darwin.close(source); source = -1 } }
    func close() { closeSource(); if channel >= 0 { _ = Darwin.close(channel); channel = -1 } }
}
