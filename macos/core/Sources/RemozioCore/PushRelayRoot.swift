import CryptoKit
import Foundation
import RemozioHostCore
import RemozioProtocol
import Synchronization

/// What the app shows about the relay. It is a local diagnostic, not proof of delivery to a phone.
public enum PushRelayStatus: Equatable, Sendable {
    case notConfigured
    case checking
    case ready(projectID: String, packageName: String)
    case macNotAllowed
    case relayMisconfigured
    case clockRejected
    case unreachable
    /// The relay refused a request as invalid. Root stops sending until the owner changes the address or selects Check.
    case requestRefused
    /// Cloudflare Access refused a request before the relay saw it. The owner must enter a valid token.
    case accessRefused
}

/// The relay key. In Root it is a Secure Enclave key that only Root can use.
protocol PushRelaySigning: Sendable {
    var publicKey: Data { get }
    /// A raw 64-byte P-256 signature (r || s).
    func sign(_ input: Data) throws -> Data
}
extension EnclaveAuthorityRequestSigner: PushRelaySigning {}

/// The journal state of one relay turn, from one verified read.
struct PushRelayTurn: Sendable {
    let settings: PushRelaySettings?
    let phones: [PushRelayPhone]
    let relayPhones: [RelayPhone]
    let revocations: [Data]
    let mode: RoutingMode
    let trust: RequestDeliveryTrust
}

/// Root's push relay sender. Root decides every request and signs it with the relay key.
/// Transport fetches signed requests, sends them, and returns the HTTP results. Transport cannot change a signed byte.
///
/// Durable state (the relay URL, phone tokens, registration progress and pending removals) is in the journal.
/// The queue itself is rebuilt from that state, except one-shot wakes, which only matter while their request is open.
public final class PushRelayRoot: @unchecked Sendable {
    static let maximumBatch = 8
    static let leaseMilliseconds: UInt64 = 30_000
    static let failureBackoffMilliseconds: UInt64 = 60_000
    /// A new Access application or token needs about half a minute. After the first two minutes, Root asks rarely.
    static let accessRetryMilliseconds: UInt64 = 10_000
    static let accessRetryPeriodMilliseconds: UInt64 = 120_000
    static let slowAccessRetryMilliseconds: UInt64 = 600_000
    /// Between two secrets of the same phone. Each one closes the connections of that phone at the relay.
    static let allowIntervalMilliseconds: UInt64 = 10_000

    /// Called inside the journal's request serialization, with the routing mode just read from the same journal.
    typealias Routing = @Sendable (ApprovalRequestCoordinator, RoutingMode, AuthorityMoment) throws -> PresenceRouting

    enum Kind: Equatable, Sendable {
        case info(PushRelayEndpoint)
        case register(phoneID: Data, candidate: Data)
        case challenge(phoneID: Data, candidate: Data)
        /// Without a delivery, the wake tells a phone that a request it shows has ended.
        case wake(delivery: UUID?, phoneID: Data)
        case revoke(handle: Data)
        case allow(phoneID: Data, secretHash: Data)
    }
    private struct Item: Sendable {
        let kind: Kind
        let fields: PushRelayFields
        /// The relay request id. An attempt without an answer is repeated with it, so the relay's dedupe catches the repeat.
        var requestID = PushRelayRegistration.random(16)
        var notBefore: UInt64 = 0
        var leasedUntil: UInt64 = 0
        /// Monotonic deadline for a wake. Other kinds stay while the journal still needs them.
        var expiresAt: UInt64?
        /// Wakes and repair registrations are not derived from journal state, so a turn does not remove them.
        var oneShot = false
        /// The relay may have received it, also when no answer came back.
        var attempted = false
        /// It waits until Access lets this Mac through again.
        var accessRefused = false
        /// The recall that this wake answers.
        var recall: UUID?
        func isDue(at wallNow: UInt64) -> Bool { notBefore <= wallNow && leasedUntil <= wallNow }
    }
    private struct Recall: Sendable {
        let id = UUID()
        let delivery: PhoneRequestDelivery
    }
    private struct State {
        var items: [UUID: Item] = [:]
        var order: [UUID] = []
        var status = PushRelayStatus.notConfigured
        /// Open deliveries whose wake the relay accepted. Every delivery ends with a withdrawal, which removes it here.
        var accepted: Set<UUID> = []
        /// By phone: a request that the phone may still show has ended, and no later wake has a result yet.
        var recalls: [Data: Recall] = [:]
        /// Ends with the answer and not with the request, so a lost answer is asked for again.
        var infoRequested = true
        /// Since when Root repeats `info` because Access does not work yet, and when it asks next.
        var accessWait: (since: UInt64, next: UInt64)?
        /// Transport already got a signature for a control connection since the relay allowed them.
        var controlSigned = false
        /// By phone: when the next secret may go out.
        var nextAllow: [Data: UInt64] = [:]
        /// The relay whose last `info` answer allowed connections of phones. Root asks again after each start.
        var phoneRelay: PushRelayEndpoint?
        var closed = false

        mutating func repeatInfo(after now: UInt64) {
            let since = accessWait?.since ?? now
            let wait = now < since + PushRelayRoot.accessRetryPeriodMilliseconds
                ? PushRelayRoot.accessRetryMilliseconds : PushRelayRoot.slowAccessRetryMilliseconds
            infoRequested = true; accessWait = (since, now + wait)
        }
    }

    private let state = Mutex(State())
    private let journal: AuthorityJournal
    private let signer: any PushRelaySigning
    private let registration: PushRelayRegistration
    private let clock: @Sendable () throws -> AuthorityMoment
    private let wall: @Sendable () throws -> UInt64
    private let routing: Routing
    private let session = UUID()
    let publicKey: Data

    init(journal: AuthorityJournal, signer: any PushRelaySigning, registration: PushRelayRegistration,
         clock: @escaping @Sendable () throws -> AuthorityMoment, wall: @escaping @Sendable () throws -> UInt64,
         routing: @escaping Routing) {
        self.journal = journal; self.signer = signer; self.registration = registration
        self.clock = clock; self.wall = wall; self.routing = routing; publicKey = signer.publicKey
    }

    var status: PushRelayStatus { state.withLock { $0.status } }
    var allowsPhones: Bool { state.withLock { $0.phoneRelay != nil } }

    func start() throws {
        try journal.withRequests { [session] in try $0.beginWakePublicationSession(session) }
    }

    func close() {
        state.withLock { $0.closed = true; $0.phoneRelay = nil; $0.items.removeAll(); $0.order.removeAll(); $0.accepted.removeAll(); $0.recalls.removeAll() }
        try? journal.withRequests { [session] in $0.endWakePublicationSession(session) }
    }

    // MARK: App

    func settings() throws -> PushRelaySettings? { try journal.withRequests { try $0.pushRelaySnapshot().settings } }

    /// Sets or clears the relay. A new relay is checked with `info` before any phone registers there.
    func setEndpoint(_ endpoint: PushRelayEndpoint?) throws {
        let changed = try journal.withRequests { try $0.updatePushRelay { try $0.setEndpoint(endpoint) } }
        state.withLock {
            $0.infoRequested = true; $0.accessWait = nil
            if changed { $0.phoneRelay = nil; $0.items.removeAll(); $0.order.removeAll(); $0.accepted.removeAll(); $0.recalls.removeAll(); $0.status = endpoint == nil ? .notConfigured : .checking }
        }
    }

    /// Saves or removes the Access token of the current relay. Everything that Access refused is sent again.
    /// Changes nothing when the owner saw another address than the current one.
    func setAccess(_ token: PushRelayAccessToken?, shown: String? = nil) throws {
        let saved = try journal.withRequests { try $0.updatePushRelay { relay in
            if let shown, let current = try relay.settings()?.endpoint.origin, current != shown { return false }
            try relay.setAccess(token)
            return true
        } }
        guard saved else { return }
        state.withLock { current in
            current.phoneRelay = nil
            // A late answer to a question with the old token says nothing about the new one.
            for (id, item) in current.items { if case .info = item.kind { current.items.removeValue(forKey: id) } }
            current.order.removeAll { current.items[$0] == nil }
        }
        check()
    }

    /// The owner selected Check. The next work batch asks the relay for `info` again, and refused requests are tried again.
    func check() {
        state.withLock { current in
            current.infoRequested = true; current.accessWait = nil
            if current.status != .notConfigured { current.status = .checking }
            for id in current.order {
                guard var item = current.items[id] else { continue }
                if case .info = item.kind { item.notBefore = 0 }
                if item.notBefore == .max { item.notBefore = 0; item.accessRefused = false }
                current.items[id] = item
            }
        }
    }

    // MARK: Phones

    /// Answers an authenticated phone that asks for relay access. The answer has the headers for the relay, so it goes
    /// only over that phone's own connection.
    func phoneRelay(_ request: PhoneRelayFrame, owner: ApprovalRequestCoordinator, binding: AuthorityPeerBinding,
                    validateTransport: (JournalTransaction) throws -> Void) throws -> PhoneRelayFrame {
        try state.withLock { guard !$0.closed else { throw AuthorityWakeError.closed } }
        return try owner.phoneRelay(request, binding: binding, mac: Data(SHA256.hash(data: publicKey)), now: clock(),
                                    validateTransport: validateTransport)
    }

    // MARK: Publisher turn

    /// One bounded turn. It reads journal state and open wake work, and queues the requests the relay needs.
    /// It runs about once per second all day, so an idle turn makes one verified read (#1200).
    /// A failed read, routing decision or wake reconciliation leaves the queue as it was.
    func reconcile() throws {
        try state.withLock { guard !$0.closed else { throw AuthorityWakeError.closed } }
        // Wakes follow the existing request delivery rules, also without a relay. The clock is read under the journal
        // lock, so another request operation cannot move the owner's time past it.
        let (snapshot, wakes, route, moment) = try journal.withRequests { [session, routing, clock] owner in
            try owner.requireWakePublicationSession(session)
            let turn = try owner.pushRelayTurn(), now = try clock()
            let route = try routing(owner, turn.mode, now)
            let wakes = try owner.reconcileWakePublications(routing: route, now: now, receiptTimeMs: nil, trust: turn.trust)
            owner.sendCommandRoutes(CommandRequestRoute(route))
            return (turn, wakes, route, now)
        }
        guard let settings = snapshot.settings else {
            state.withLock { $0.phoneRelay = nil; $0.items.removeAll(); $0.order.removeAll(); $0.accepted.removeAll(); $0.recalls.removeAll(); $0.status = .notConfigured }
            _ = try acknowledgeWithdrawals(wakes)
            return
        }
        var standing: [(Kind, PushRelayFields)] = []
        let needsInfo = state.withLock { $0.infoRequested } || settings.projectID == nil
        if needsInfo { standing.append((.info(settings.endpoint), .info)) }
        let ready = settings.projectID != nil
        if ready {
            // A relay that comes back first forgets what it kept of this phone. Then the phone registers again.
            for phone in snapshot.phones where !snapshot.revocations.contains(phone.handle) {
                switch phone.state {
                case .register:
                    standing.append((.register(phoneID: phone.phoneID, candidate: phone.candidate),
                                     .register(phone: phone.handle, token: phone.token)))
                case .challenge:
                    let binding = try candidateBinding(phone.candidate)
                    standing.append((.challenge(phoneID: phone.phoneID, candidate: phone.candidate),
                                     .challenge(phone: phone.handle, candidate: binding.candidateID, challenge: binding.challenge,
                                                enrollment: binding.enrollmentTag)))
                case .awaitingProof, .active: break
                }
            }
            for handle in snapshot.revocations { standing.append((.revoke(handle: handle), .revoke(phone: handle))) }
            if state.withLock({ $0.phoneRelay == settings.endpoint }) {
                for phone in snapshot.relayPhones where phone.state != .ready {
                    standing.append((.allow(phoneID: phone.phoneID, secretHash: phone.secretHash),
                                     .relayAllow(phone: phone.handle, secretHash: phone.secretHash)))
                }
            }
        }
        state.withLock { current in
            let wanted = standing.map(\.0)
            for id in current.order where !current.items[id]!.oneShot && !wanted.contains(current.items[id]!.kind) {
                current.items.removeValue(forKey: id)
            }
            for (kind, fields) in standing where !current.items.values.contains(where: { $0.kind == kind }) {
                let id = UUID()
                var item = Item(kind: kind, fields: fields)
                if case .info = kind { item.notBefore = current.accessWait?.next ?? 0 }
                if case .allow(let phone, _) = kind { item.notBefore = current.nextAllow[phone] ?? 0 }
                current.items[id] = item; current.order.append(id)
            }
            current.order.removeAll { current.items[$0] == nil }
        }
        let recalled = try acknowledgeWithdrawals(wakes)
        guard ready else { return }
        let phones = snapshot.phones.filter { $0.state == .active }
        if route.destination == .phones { try queueWakes(wakes.registrations, phones: phones, now: moment) }
        try queueRecalls(recalled, phones: phones, now: moment)
    }

    /// Returns the deliveries whose phone was woken and may still show a request that ended without its answer.
    private func acknowledgeWithdrawals(_ wakes: RetainedWakePublicationSnapshot) throws -> [PhoneRequestDelivery] {
        var recalled: [PhoneRequestDelivery] = []
        for delivery in wakes.withdrawals {
            _ = try journal.withRequests { [session] owner in
                try owner.requireWakePublicationSession(session)
                return try owner.acknowledgeWakeWithdrawal(delivery)
            }
            let woken = state.withLock { current in
                var woken = current.accepted.remove(delivery.id) != nil
                for (id, item) in current.items {
                    guard case .wake(delivery.id, _) = item.kind else { continue }
                    if item.attempted { woken = true }
                    current.items.removeValue(forKey: id)
                }
                current.order.removeAll { current.items[$0] == nil }
                return woken
            }
            if woken, wakes.recalledDeliveryIDs.contains(delivery.id) { recalled.append(delivery) }
        }
        return recalled
    }

    /// The phone fetches the complete set of open requests after any wake, and removes the others. The wake carries no
    /// reason. One wake that is not sent yet does this for every request of its phone. The phone stays in `recalls`
    /// until that wake has a result, because the wake can also end first.
    private func queueRecalls(_ recalled: [PhoneRequestDelivery], phones: [PushRelayPhone], now: AuthorityMoment) throws {
        let waiting = state.withLock { current in
            for delivery in recalled {
                let phone = delivery.recipient.phoneID, kept = current.recalls[phone]?.delivery
                let latest = kept.map { $0.deadlineMilliseconds > delivery.deadlineMilliseconds ? $0 : delivery } ?? delivery
                current.recalls[phone] = Recall(delivery: latest)
            }
            current.recalls = current.recalls.filter { $0.value.delivery.deadlineMilliseconds > now.milliseconds }
            return current.recalls.filter { phone, recall in
                !current.items.values.contains {
                    if case .wake(_, phone) = $0.kind { !$0.attempted || $0.recall == recall.id } else { false }
                }
            }.values.map(\.delivery)
        }
        for delivery in waiting {
            guard let (phone, fields) = try wake(for: delivery, phones: phones, now: now) else { continue }
            state.withLock {
                let id = UUID()
                $0.items[id] = Item(kind: .wake(delivery: nil, phoneID: phone.phoneID), fields: fields,
                    expiresAt: delivery.deadlineMilliseconds, oneShot: true)
                $0.order.append(id)
            }
        }
    }

    private func wake(for delivery: PhoneRequestDelivery, phones: [PushRelayPhone],
                      now: AuthorityMoment) throws -> (PushRelayPhone, PushRelayFields)? {
        guard let phone = phones.first(where: {
            $0.phoneID == delivery.recipient.phoneID && $0.enrollmentEpoch == delivery.recipient.enrollmentEpoch
        }), delivery.deadlineMilliseconds > now.milliseconds else { return nil }
        return (phone, .wake(phone: phone.handle, wake: PushRelayRegistration.random(32),
            enrollment: try candidateBinding(phone.candidate).enrollmentTag,
            ttlSeconds: Self.wakeTTL(until: delivery.deadlineMilliseconds, now: now.milliseconds)))
    }

    /// A delivery to a phone without an active relay registration waits.
    private func queueWakes(_ registrations: [PhoneRequestDelivery], phones: [PushRelayPhone], now: AuthorityMoment) throws {
        for delivery in registrations {
            guard let (phone, fields) = try wake(for: delivery, phones: phones, now: now) else { continue }
            let acknowledged = try journal.withRequests { [session, routing, clock] owner in
                try owner.requireWakePublicationSession(session)
                let mode = try owner.localRoutingState().mode, moment = try clock()
                return try owner.acknowledgeWakeRegistration(delivery, routing: routing(owner, mode, moment), now: moment, receiptTimeMs: nil)
            }
            guard acknowledged else { continue }
            state.withLock {
                let id = UUID()
                $0.items[id] = Item(kind: .wake(delivery: delivery.id, phoneID: phone.phoneID), fields: fields,
                    expiresAt: delivery.deadlineMilliseconds, oneShot: true)
                $0.order.append(id)
            }
        }
    }

    private static func wakeTTL(until deadline: UInt64, now: UInt64) -> Int {
        let remaining = deadline > now ? (deadline - now) / 1000 : 0
        return Int(min(UInt64(PushRelayFields.maximumWakeTTLSeconds), max(1, remaining)))
    }

    private func candidateBinding(_ candidate: Data) throws -> GatewayTokenBinding {
        try GatewayTokenCandidate.decode(candidate, limits: CBORLimits(maxBytes: 4096, maxDepth: 8, maxItems: 128)).binding
    }

    // MARK: Transport

    /// Signs up to `maximumBatch` due requests with a fresh time and ID. A leased request is handed out again
    /// only after its lease ends without a result. Transport asks about once per second, so a call without due work
    /// reads nothing. The settings are read before any lease: a failed read must not block the due requests.
    func work() throws -> PushRelayWorkBatch {
        let wallNow = try wall(), moment = try clock()
        let hasDueWork = state.withLock { current in
            for id in current.order {
                if let expires = current.items[id]?.expiresAt, expires <= moment.milliseconds { current.items.removeValue(forKey: id) }
            }
            current.order.removeAll { current.items[$0] == nil }
            return !current.closed && current.items.values.contains { $0.isDue(at: wallNow) }
        }
        let phoneRelay = state.withLock { $0.phoneRelay }
        guard hasDueWork, let settings = try settings() else { return PushRelayWorkBatch(items: [], phoneRelay: phoneRelay) }
        let endpoint = settings.endpoint
        let due: [(UUID, Data, PushRelayFields)] = state.withLock { current in
            guard !current.closed else { return [] }
            var batch: [(UUID, Data, PushRelayFields)] = []
            // Items go out in the order they were queued. A repair registration is queued at the front.
            // Order does not protect a removed phone: removal deletes its relay state here at once, and its wake
            // fails at the relay after the revoke, or at the phone, which drops wakes for pairings it does not know.
            for id in current.order where batch.count < Self.maximumBatch {
                guard var item = current.items[id], item.isDue(at: wallNow) else { continue }
                item.leasedUntil = wallNow + Self.leaseMilliseconds
                // A repeat has the same request ID. The relay may answer it without a new push, so only the first attempt counts.
                if !item.attempted, case .wake(_, let phone) = item.kind { item.recall = current.recalls[phone]?.id }
                item.attempted = true
                if case .allow(let phone, _) = item.kind { current.nextAllow[phone] = wallNow + Self.allowIntervalMilliseconds }
                current.items[id] = item
                var fields = item.fields
                // A push must not outlive its request, also when an earlier attempt failed.
                if case .wake(let phone, let wake, let enrollment, _) = fields, let expires = item.expiresAt {
                    fields = .wake(phone: phone, wake: wake, enrollment: enrollment, ttlSeconds: Self.wakeTTL(until: expires, now: moment.milliseconds))
                }
                batch.append((id, item.requestID, fields))
            }
            return batch
        }
        return PushRelayWorkBatch(items: try due.map { id, requestID, fields in
            let request = try PushRelayRequest(fields, timestamp: Int64(wallNow / 1000), id: requestID)
            let signature = try signer.sign(request.signedBytes(for: endpoint))
            return PushRelayWorkItem(workID: id, request: try PushRelaySignedRequest(endpoint: endpoint,
                operation: request.operation, body: request.body, publicKey: publicKey, signature: signature, access: settings.access))
        }, phoneRelay: phoneRelay)
    }

    /// Signs the Mac's control connection, or its side of one phone connection that the relay named. Nil while the relay
    /// may not carry connections of phones. The signature lets Transport reach the relay. It says nothing about a phone.
    func phoneRelayUpgrade(connection: Data?) throws -> PhoneRelayUpgrade? {
        guard let settings = try settings() else { return nil }
        let allowed = state.withLock { current in
            guard current.phoneRelay == settings.endpoint else { return false }
            if connection == nil {
                // The last control connection ended or did not open, and only Transport saw why. `info` tells Root.
                if current.controlSigned { current.infoRequested = true }
                current.controlSigned = true
            }
            return true
        }
        guard allowed else { return nil }
        return try .signed(endpoint: settings.endpoint, access: settings.access, connection: connection, timestamp: Int64(wall() / 1000),
            id: PushRelayRegistration.random(16), publicKey: publicKey, sign: signer.sign)
    }

    /// Applies one HTTP result. A result for a request that is no longer queued changes nothing.
    func result(_ result: PushRelayWorkResult) throws {
        let wallNow = try wall()
        guard let item = state.withLock({ $0.items[result.workID] }) else { return }
        let reply = result.status == 0 ? PushRelayReply.retry(afterSeconds: nil)
            : PushRelayReply.parse(operation: item.fields.operation, status: result.status, retryAfter: result.retryAfter, body: result.body)
        // Asked only for these two answers, so a usual result needs no extra read.
        let hasAccess: Bool = switch reply { case .accessRefused, .info: try settings()?.access != nil; default: false }
        var done = false
        switch (item.kind, reply) {
        case (.info(let endpoint), .info(let project, let package, let phoneRelay)):
            try journal.withRequests { try $0.updatePushRelay { try $0.recordInfo(endpoint: endpoint, projectID: project, packageName: package) } }
            state.withLock {
                $0.status = .ready(projectID: project, packageName: package)
                // The owner may have changed the address since this answer.
                guard $0.items[result.workID] != nil else { return }
                if $0.phoneRelay == nil { $0.controlSigned = false }
                $0.phoneRelay = phoneRelay ? endpoint : nil
                // With a token saved, the owner waits for Access to protect the relay.
                if hasAccess, !phoneRelay { $0.repeatInfo(after: wallNow) } else { $0.infoRequested = false; $0.accessWait = nil }
                for id in $0.order where $0.items[id]?.accessRefused == true { $0.items[id]?.accessRefused = false; $0.items[id]?.notBefore = 0 }
            }
            done = true
        case (.info, .accessRefused) where hasAccess:
            state.withLock { if $0.items[result.workID] != nil { $0.repeatInfo(after: wallNow) } }
            done = true
        case (.register(let phone, let candidate), .ok):
            try advance(phone, candidate, .register, .challenge); done = true
        case (.challenge(let phone, let candidate), .sent):
            try advance(phone, candidate, .challenge, .awaitingProof); done = true
        case (.challenge(let phone, let candidate), .unknownPhone):
            try advance(phone, candidate, .challenge, .register); done = true
        case (.register(let phone, let candidate), .phoneLimit):
            // The relay is full. Keep the phone and try again later; the owner can remove another phone.
            _ = (phone, candidate)
        case (.wake(let delivery, _), .sent):
            // A withdrawal that came first already saw this wake as sent.
            if let delivery { state.withLock { if $0.items[result.workID] != nil { $0.accepted.insert(delivery) } } }
            done = true
        case (.wake(_, let phone), .unknownPhone):
            // The relay lost this phone, for example after the owner replaced its token key. The phone already
            // proved this token, so registering the same token again is enough.
            if let stored = try journal.withRequests({ try $0.pushRelaySnapshot().phones.first { $0.phoneID == phone } }),
               stored.state == .active {
                state.withLock {
                    let kind = Kind.register(phoneID: stored.phoneID, candidate: stored.candidate)
                    guard !$0.items.values.contains(where: { $0.kind == kind }) else { return }
                    let id = UUID()
                    $0.items[id] = Item(kind: kind, fields: .register(phone: stored.handle, token: stored.token), oneShot: true)
                    $0.order.insert(id, at: 0)
                }
            }
            done = true
        case (.wake(_, let phone), .unregistered), (.wake(_, let phone), .wrongProject):
            if let stored = try journal.withRequests({ try $0.pushRelaySnapshot().phones.first { $0.phoneID == phone } }) {
                try journal.withRequests { try $0.updatePushRelay { try $0.forget(phoneID: stored.phoneID, candidate: stored.candidate) } }
            }
            done = true
        case (.register(let phone, let candidate), .unregistered), (.register(let phone, let candidate), .wrongProject),
             (.challenge(let phone, let candidate), .unregistered), (.challenge(let phone, let candidate), .wrongProject):
            try journal.withRequests { try $0.updatePushRelay { try $0.forget(phoneID: phone, candidate: candidate) } }
            done = true
        case (.allow(let phone, let hash), .ok): try recordRelayAnswer(phone, hash, .ready); done = true
        case (.allow(let phone, let hash), .phoneLimit): try recordRelayAnswer(phone, hash, .full)
        case (.allow, .accessRequired):
            // `info` tells when Access is in front of the relay again. Then this phone's secret is queued again.
            state.withLock { $0.phoneRelay = nil; $0.repeatInfo(after: wallNow) }
            done = true
        case (.revoke(let handle), .ok):
            try journal.withRequests { try $0.updatePushRelay { try $0.completeRevocation(handle) } }
            done = true
        default: break
        }
        let failure: PushRelayStatus? = switch reply {
        case .macNotAllowed, .badSignature: .macNotAllowed
        case .accessRefused: .accessRefused
        case .relayMisconfigured: .relayMisconfigured
        case .badTime: .clockRejected
        case .retry: result.status == 0 ? .unreachable : nil
        case .badRequest, .unexpected: .requestRefused
        default: nil
        }
        // Only a network failure, a 5xx or a rate limit is worth sending again on its own. Any other refusal waits
        // for the owner: a new address or Check sends it again.
        let transient: Bool = switch reply { case .retry, .phoneLimit, .relayMisconfigured: true; default: false }
        state.withLock { current in
            if let failure { current.status = failure }
            // A refused push or removal also starts the questions, so it goes out when Access works again.
            if reply == .accessRefused, hasAccess, current.accessWait == nil { current.repeatInfo(after: wallNow) }
            let final = done || (!transient && item.oneShot)
            if final, case .wake(_, let phone) = item.kind, let recall = item.recall, current.recalls[phone]?.id == recall {
                current.recalls.removeValue(forKey: phone)
            }
            if done { current.items.removeValue(forKey: result.workID); current.order.removeAll { $0 == result.workID }; return }
            guard var retained = current.items[result.workID] else { return }
            guard transient || !retained.oneShot else {
                current.items.removeValue(forKey: result.workID); current.order.removeAll { $0 == result.workID }; return
            }
            let wait: UInt64 = if case .retry(let seconds?) = reply { UInt64(seconds) * 1000 } else { Self.failureBackoffMilliseconds }
            retained.leasedUntil = 0; retained.notBefore = transient ? wallNow + wait : .max
            retained.accessRefused = reply == .accessRefused
            // The relay remembers this answer for the ID and would only repeat it.
            if reply == .phoneLimit { retained.requestID = PushRelayRegistration.random(16) }
            current.items[result.workID] = retained
        }
    }

    private func recordRelayAnswer(_ phone: Data, _ hash: Data, _ answer: PhoneRelayRoute.State) throws {
        // A full relay gives the same answer again and again, and that needs no write.
        try journal.withRequests { owner in
            guard try owner.pushRelaySnapshot().relayPhones.contains(where: {
                $0.phoneID == phone && $0.secretHash == hash && $0.state != answer
            }) else { return }
            try owner.updatePushRelay { try $0.recordRelayAnswer(phoneID: phone, secretHash: hash, state: answer) }
        }
    }
    private func advance(_ phone: Data, _ candidate: Data, _ from: PushRelayPhone.State, _ to: PushRelayPhone.State) throws {
        try journal.withRequests { try $0.updatePushRelay { _ = try $0.advance(phoneID: phone, candidate: candidate, from: from, to: to) } }
    }
}
