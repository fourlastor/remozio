import Foundation

/// Where Root sends a request that waits for a decision, and why it stays on this Mac.
/// This is information for the person at the command line. It cannot approve, start or cancel anything.
public enum CommandRequestRoute: UInt64, Equatable, Sendable {
    case phones = 1
    /// The user selected "This Mac".
    case macSelected = 2
    case macInUse = 3
    case macRemoteDesktop = 4
    /// Root cannot tell if the user is at the Mac.
    case macPresenceUnknown = 5

    init(_ routing: PresenceRouting) {
        switch (routing.destination, routing.reason) {
        case (.phones, _): self = .phones
        case (.localMac, .manualPresent): self = .macSelected
        case (.localMac, .active): self = .macInUse
        case (.localMac, .remoteDesktop): self = .macRemoteDesktop
        case (.localMac, _): self = .macPresenceUnknown
        }
    }
    var staysOnMac: Bool { self != .phones }
}

/// Root's messages about the route of one waiting request. They come before `opened` in the same ordered channel.
struct CommandRouteMessages {
    /// The caller's queue has this many extra places, so these messages can never keep out the final result.
    /// A caller that is stopped does not empty its queue.
    static let maximum = 8
    private(set) var sequence = CommandStreamReceiveSequence(direction: .toFrontend)
    private var last: CommandRequestRoute?

    /// Sends the first route, and then only a change of the destination. A message that was not queued is tried again
    /// at the next call, with the route of that moment.
    mutating func update(_ route: CommandRequestRoute, binding: CommandStreamBinding, send: (Data) throws -> Bool) throws {
        guard last?.staysOnMac != route.staysOnMac, sequence.next < UInt64(Self.maximum) else { return }
        let frame = CommandStreamFrame(sequence: sequence.next, body: .route(route.rawValue))
        guard try send(frame.encode(binding: binding)) else { return }
        try sequence.accept(frame)
        last = route
    }
}

/// Selects what the command line says while a request waits.
struct CommandRouteText {
    /// Root decides the route about once a second.
    static let firstRouteMilliseconds: UInt64 = 1_500
    /// `assumed` is the text about the phone without a route from Root.
    private enum Shown { case nothing, assumed, phones, mac }
    private var shown = Shown.nothing
    private let lifetimeMinutes: UInt64
    init(lifetimeMilliseconds: UInt64) { lifetimeMinutes = lifetimeMilliseconds / 60_000 }

    var isWaitingForFirstRoute: Bool { shown == .nothing }

    /// For an authority that sends no route, or none in time.
    mutating func withoutRoute() -> String? {
        guard shown == .nothing else { return nil }
        shown = .assumed
        return "Waiting for approval on your phone, for up to \(lifetimeMinutes) minutes."
    }

    /// A route that this version does not know changes nothing.
    mutating func update(_ route: CommandRequestRoute?) -> String? {
        guard let route else { return withoutRoute() }
        let previous = shown
        guard let reason = Self.reason(route) else {
            let first = withoutRoute()
            shown = .phones
            return previous == .mac ? "Waiting for approval on your phone." : first
        }
        guard previous != .mac else { return nil }
        shown = .mac
        if previous == .phones {
            return "New requests now stay on this Mac. A phone that already shows this request can still answer it."
        }
        return "This request stays on this Mac, because \(reason). Approval on the Mac is not available yet. "
            + "To approve it on your phone, open Remozio and set \"Send new requests to\" to \"My phones\". "
            + "The request expires after up to \(lifetimeMinutes) minutes."
    }

    private static func reason(_ route: CommandRequestRoute) -> String? {
        switch route {
        case .phones: nil
        case .macSelected: "\"This Mac\" is selected in Remozio"
        case .macInUse: "you are using this Mac"
        case .macRemoteDesktop: "someone uses this Mac through remote desktop"
        case .macPresenceUnknown: "Remozio cannot tell if you are at this Mac"
        }
    }
}
