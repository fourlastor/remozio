import Darwin
import Foundation

/// Owns bounded private IO inside the serialized execution controller. This owner cannot release or repeat a command.
final class CommandPTYStreamPump {
    static let maximumControlsPerTurn = 4
    private let pty: RetainedCommandPTY
    private let channel: MachCommandStreamAuthority
    private var input = Data()
    private var inputAllowance = CommandStreamFrame.inputWindow
    private var pendingCredit = 0
    private var inputEnded = false
    private var inputUnavailable = false
    private var eof = CommandPTYEOFDelivery()
    private var eofWritten = false
    private var output: Data?
    private var outputEOF = false
    private var outputEndSent = false
    private var keyReader = CommandPTYKeyReader()
    private(set) var opened = false
    private(set) var connected = true

    init(pty: RetainedCommandPTY, channel: MachCommandStreamAuthority) {
        self.pty = pty; self.channel = channel
    }
    var outputInterrupted: Bool { opened && !connected && !(outputEndSent && channel.outputDrained) }
    var readyForTerminal: Bool { !opened || !connected || outputEndSent && channel.outputDrained }
    func open() throws -> Bool {
        guard connected else { throw CommandStreamError.closed }
        if opened { return true }
        opened = try channel.send(.opened)
        return opened
    }
    func observeJobState(_ value: CommandJobStatePayload?) throws {
        if connected { try channel.observeJobState(value) }
    }
    // The callbacks run only within this bounded turn. The pump never retains its native process owner.
    func poll(expression: String, userID: uid_t, auditSessionID: au_asid_t?, allowInput: Bool, checkCaller: () throws -> Void,
              checkControlPolicy: () throws -> Void, applyControl: (CommandStreamFrame.Body) throws -> Void,
              currentJob: () throws -> CommandCurrentJobState = { .unknown }) throws {
        guard opened else { return }
        if connected {
            do {
                try checkCaller()
                for _ in 0..<Self.maximumControlsPerTurn {
                    guard let body = try channel.receiveControl(expression: expression, userID: userID, auditSessionID: auditSessionID) else { break }
                    try checkControlPolicy()
                    switch body {
                    case .input(let bytes):
                        guard !inputEnded, bytes.count <= inputAllowance,
                              input.count <= CommandStreamFrame.inputWindow - bytes.count else { throw CommandStreamError.capacity }
                        inputAllowance -= bytes.count; input.append(bytes)
                    case .inputEnd: inputEnded = true
                    case .signal, .resize, .cancel: try applyControl(body)
                    case .outputDrained: break
                    case .queryCurrentJob: break
                    default: throw CommandStreamError.malformed
                    }
                }
            } catch { detach(); throw error }
        }
        if connected {
            try channel.flushCurrentJob(expression: expression, userID: userID, auditSessionID: auditSessionID,
                checkPolicy: checkControlPolicy, currentState: currentJob)
            try channel.flushJobState(checkPolicy: checkControlPolicy)
        }
        for _ in 0..<4 {
            if allowInput { try pumpInput() }
            if connected, !outputEndSent, pendingCredit > 0 {
                let credit = pendingCredit
                if try channel.send(.inputCredit(UInt32(credit))) {
                    pendingCredit -= credit; inputAllowance += credit
                }
            }
            if let bytes = output {
                if connected {
                    guard try channel.send(.output(bytes)) else { break }
                }
                output = nil
            }
            if !outputEOF {
                switch try pty.read(maximumBytes: CommandStreamFrame.maximumChunk) {
                case .waiting: break
                case .bytes(let bytes): output = bytes
                case .end: outputEOF = true
                }
            }
            if outputEOF, output == nil, pendingCredit == 0, connected, !outputEndSent {
                outputEndSent = try channel.send(.outputEnd)
            }
        }
    }
    private func pumpInput() throws {
        if outputEOF || inputUnavailable { input = Data(); return }
        do { try writeInput() }
        catch RetainedCommandPTYError.native(let error) where error == EPIPE || error == EIO {
            input = Data(); inputUnavailable = true; eofWritten = true
        }
    }
    private func writeInput() throws {
        if !input.isEmpty {
            let bytes = Data(input.prefix(CommandStreamFrame.maximumChunk))
            let written = try pty.write(bytes)
            if written > 0 {
                let remaining = input.count - written
                var retained = Data(count: remaining)
                if remaining > 0 {
                    retained.withUnsafeMutableBytes { destination in
                        input.copyBytes(to: destination.bindMemory(to: UInt8.self), from: written..<input.count)
                    }
                }
                input = retained
                if connected { pendingCredit += written }
            }
        }
        if inputEnded, input.isEmpty, !eofWritten {
            eofWritten = try eof.flush(to: pty) { try pty.write($0) }
        }
    }
    func detach() {
        guard connected else { return }
        connected = false; inputEnded = true; pendingCredit = 0; output = nil; channel.close()
        // Accepted input stays bounded and is flushed for a selected continuing command. Native cancellation belongs to the controller.
    }
    func signalForeground(_ number: Int32) throws { try pty.signalForeground(number) }
    func foregroundGroup() throws -> pid_t? { try pty.foregroundGroup() }
    /// Without its caller, nobody can press a key for this command. A program that waits for one gets the hangup of
    /// a closed terminal. Call it on each turn: a shell gets it when its last job ended and the prompt is back.
    func hangUpKeyReader(at now: AuthorityMoment) {
        guard opened, !connected, pty.startedWithLines else { return }
        let group = (try? pty.readsKeys()) == true ? (try? pty.foregroundGroup()) ?? nil : nil
        if keyReader.shouldHangUp(group, at: now) { try? pty.signalForeground(SIGHUP) }
    }
    func resize(_ size: winsize) throws { try pty.resize(size) }
    func finishDelivery() { channel.close(); connected = false }
    func close() { channel.close(); pty.close() }
}

/// Decides when the foreground group of a terminal without a caller waits for single keys, and not only passes through
/// that mode, as a shell does between two jobs. Each group gets one hangup for each time that it stays in the mode.
struct CommandPTYKeyReader {
    static let settledMilliseconds: UInt64 = 1000
    private var waiting: (group: pid_t, since: AuthorityMoment, done: Bool)?
    /// `group` is nil while the foreground program reads whole lines.
    mutating func shouldHangUp(_ group: pid_t?, at now: AuthorityMoment) -> Bool {
        guard let group else { waiting = nil; return false }
        guard let current = waiting, current.group == group, current.since.epoch == now.epoch,
              current.since.milliseconds <= now.milliseconds else { waiting = (group, now, false); return false }
        guard !current.done, now.milliseconds - current.since.milliseconds >= Self.settledMilliseconds else { return false }
        waiting?.done = true
        return true
    }
}

/// Retains progress only. Every retry queries the application's current terminal mode and enabled EOF character.
struct CommandPTYEOFDelivery {
    private var remaining = 2
    mutating func flush(to pty: RetainedCommandPTY, write: (Data) throws -> Int) throws -> Bool {
        guard remaining > 0 else { return true }
        guard let current = try pty.currentCanonicalEOFSequence() else { return false }
        let bytes = Data(current.prefix(remaining)), written = try write(bytes)
        guard (0...bytes.count).contains(written) else { throw RetainedCommandPTYError.native(EIO) }
        remaining -= written
        return remaining == 0
    }
}
