import Foundation
import Synchronization

enum PhoneRelayMessage: Sendable, Equatable { case text(String), data(Data) }

protocol PhoneRelaySocket: Sendable {
    /// Both calls fail after `close`, and a cancelled caller closes the socket.
    func receive() async throws -> PhoneRelayMessage
    func send(_ message: PhoneRelayMessage) async throws
    func close()
}

enum PhoneRelaySocketError: Error, Equatable {
    /// The host answered the upgrade with this status. The seconds come from `Retry-After`.
    case refused(status: Int, retryAfterSeconds: Int?)
    case failed
}

/// One WebSocket to the relay. It follows no redirect and keeps no cookie, cache or credential.
final class PhoneRelayWebSocket: NSObject, PhoneRelaySocket, URLSessionWebSocketDelegate, @unchecked Sendable {
    private let opening = Mutex<CheckedContinuation<Void, any Error>?>(nil)
    private let closed = Mutex(false)
    private let subprotocol: String
    // Set once in `open`, before anything else can use the object.
    private var session: URLSession!
    private var task: URLSessionWebSocketTask!

    private init(subprotocol: String) { self.subprotocol = subprotocol }

    static func open(_ request: URLRequest, subprotocol: String, timeout: Duration = .seconds(10)) async throws -> PhoneRelayWebSocket {
        let socket = PhoneRelayWebSocket(subprotocol: subprotocol)
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil; configuration.urlCredentialStorage = nil; configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.waitsForConnectivity = false
        var request = request
        // URLSession also applies this limit to a quiet open connection. The callers measure silence themselves.
        request.timeoutInterval = 86_400; configuration.timeoutIntervalForRequest = 86_400
        socket.session = URLSession(configuration: configuration, delegate: socket, delegateQueue: nil)
        socket.task = socket.session.webSocketTask(with: request)
        socket.task.maximumMessageSize = 2 * PhoneRelayProtocol.maximumMessageBytes
        let timer = Task { do { try await Task.sleep(for: timeout) } catch { return }; socket.close() }
        defer { timer.cancel() }
        do {
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    socket.opening.withLock { $0 = continuation }
                    socket.task.resume()
                    if socket.closed.withLock({ $0 }) { socket.opened(.failure(PhoneRelaySocketError.failed)) }
                }
            } onCancel: { socket.close() }
            try Task.checkCancellation()
        } catch { socket.close(); throw error }
        return socket
    }

    func receive() async throws -> PhoneRelayMessage {
        try await withTaskCancellationHandler {
            switch try await task.receive() {
            case .string(let text): return .text(text)
            case .data(let data): return .data(data)
            @unknown default: throw PhoneRelaySocketError.failed
            }
        } onCancel: { close() }
    }

    func send(_ message: PhoneRelayMessage) async throws {
        try await withTaskCancellationHandler {
            switch message {
            case .text(let text): try await task.send(.string(text))
            case .data(let data): try await task.send(.data(data))
            }
        } onCancel: { close() }
    }

    func close() {
        guard closed.withLock({ if $0 { return false }; $0 = true; return true }) else { return }
        opened(.failure(PhoneRelaySocketError.failed))
        task.cancel(with: .normalClosure, reason: nil)
        let session = session!
        session.finishTasksAndInvalidate()
        // A host that no longer answers must not keep the connection.
        Task { try? await Task.sleep(for: .seconds(5)); session.invalidateAndCancel() }
    }

    private func opened(_ result: Result<Void, any Error>) {
        opening.withLock { let waiting = $0; $0 = nil; return waiting }?.resume(with: result)
    }

    func urlSession(_ session: URLSession, webSocketTask: URLSessionWebSocketTask, didOpenWithProtocol value: String?) {
        opened(value == subprotocol ? .success(()) : .failure(PhoneRelaySocketError.failed))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: (any Error)?) {
        guard let response = task.response as? HTTPURLResponse, response.statusCode != 101 else {
            opened(.failure(PhoneRelaySocketError.failed)); return
        }
        let wait = response.value(forHTTPHeaderField: "Retry-After").flatMap { Int($0) }.flatMap { (0...86_400).contains($0) ? $0 : nil }
        opened(.failure(PhoneRelaySocketError.refused(status: response.statusCode, retryAfterSeconds: wait)))
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
