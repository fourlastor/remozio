import CryptoKit
import Foundation
import RemozioProtocol
import Synchronization
import XCTest
@testable import RemozioCore

final class DirectApprovalRequestDeliveryTests: XCTestCase, @unchecked Sendable {
    private static func id(_ value: UInt8, _ count: Int = 16) -> Data { Data(repeating: value, count: count) }
    private static func capability(features: Set<UInt64> = []) throws -> ChannelRequestCapability {
        try .init(kind: 0, wireVersion: 1, schemaVersion: 1, features: features)
    }
    private static func scope(phone: UInt8 = 3) throws -> ChannelScope {
        try .init(macID: id(1), accountID: id(2), phoneID: id(phone), enrollmentEpoch: id(4))
    }
    private static func frame(_ request: UInt8, features: Set<UInt64> = [], bodyBytes: Int? = nil, signingKey: P256.Signing.PrivateKey? = nil) throws -> (Data, P256.Signing.PublicKey) {
        let limits = try CBORLimits(maxBytes: 4096, maxDepth: 12, maxItems: 256)
        func payload(_ capture: Data) throws -> IssuedRequestPayload {
            try IssuedRequestPayload(contract: .init(requestKind: .command, wireVersion: 1, schemaVersion: 1),
                macID: id(1), accountID: id(2), requestID: id(request), challenge: Data(repeating: 9, count: 32),
                requiredFeatures: features, createdUnixMilliseconds: 1000, expiresUnixMilliseconds: 2000,
                canonicalCapture: capture, permittedActions: [.init(choice: .execute, scope: .currentRequest)],
                bodyLimits: limits, captureLimits: limits)
        }
        var requestPayload = try payload(Data([0xa0]))
        if let bodyBytes {
            var found = false
            for padding in 0..<bodyBytes {
                let capture = try DeterministicCBOR.encode(.map([0: .bytes(Data(count: padding))]), limits: limits)
                let candidate = try payload(capture)
                if try candidate.encode(limits: limits).count == bodyBytes {
                    requestPayload = candidate; found = true; break
                }
            }
            guard found else { throw ApprovalChannelError.invalidInput }
        }
        let payload = requestPayload
        let body = try payload.encode(limits: limits), key = signingKey ?? P256.Signing.PrivateKey()
        let input = try SigningInput.make(wireVersion: 1, messageType: .request, purpose: .issuedRequest,
            canonicalPayload: body, payloadLimits: limits, inputLimits: limits)
        let bytes = try ApprovalMessage(wireVersion: 1, type: .request, purpose: .issuedRequest, body: body,
            signature: key.signature(for: input).rawRepresentation).encode(maximumBodyBytes: 3968)
        return (bytes, key.publicKey)
    }
    private final class Driver: AuthorityXPCDriver, @unchecked Sendable {
        private let lock = NSLock()
        let trust: DirectApprovalTrust
        private var ids: [Data]
        private var frames: [Data: Data]
        private var statuses: [Data: Data]
        private var decisions: [Data: Data]
        private var refusals: [Data: Data] = [:]
        let exchangeSupported: Bool
        private var exchanges: [AuthorityRequestExchange.Query] = []
        private var exchangeHeld: (@Sendable (AuthorityXPCReply) -> Void)?
        private var holdExchangeReply = false
        let exchanged = XCTestExpectation(description: "exchange held")
        let discovered = XCTestExpectation(description: "first discovery")
        private var held: (@Sendable (AuthorityXPCReply) -> Void)?
        private var hold = false
        private var queries: [Data] = []
        private var discoveries = 0
        var recoveryVersionValue: UInt64? = 0
        private var recoveryVersions = 0
        private var recoveryFrames = 0
        var recoveryCounts: (Int, Int) { lock.withLock { (recoveryVersions, recoveryFrames) } }
        func recoveryVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { recoveryVersions += 1 }
            if let recoveryVersionValue { reply(.recoveryVersion(recoveryVersionValue)) } else { reply(.failed) }
        }
        func recovery(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { recoveryFrames += 1 }
            do {
                let request = try PhonePushRecoveryFrame.decode(frame)
                guard case .resume = request else { return reply(.failed) }
                reply(.recovery(try PhonePushRecoveryFrame.outcome(correlationID: request.correlationID, failure: .expired).encode()))
            } catch { reply(.failed) }
        }
        /// The answer of Root to a phone that asks for relay access. Without one, Root does not support the question.
        let relayAnswer = Mutex<(@Sendable (AuthorityXPCReply, @escaping @Sendable (AuthorityXPCReply) -> Void) -> Void)?>(nil)
        let relayHashes = Mutex<[Data]>([])
        func relayVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.relayVersion(relayAnswer.withLock { $0 } == nil ? 0 : 1)) }
        func relay(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            guard let answer = relayAnswer.withLock({ $0 }), case .allow(let id, let hash) = try? PhoneRelayFrame.decode(frame),
                  let route = try? DirectApprovalRequestDeliveryTests.relayRoute(id, trust.peers[0]).encode() else { return reply(.failed) }
            relayHashes.withLock { $0.append(hash) }
            answer(.relay(route), reply)
        }
        var routingVersionValue: UInt64? = 0
        private var routingCalls = 0
        private var routingHeld: (@Sendable (AuthorityXPCReply) -> Void)?
        private var routingResult: Data?
        private var holdRoutingReply = false
        private let routingKey = P256.Signing.PrivateKey()
        let routingRequested = XCTestExpectation(description: "routing requested")
        var routingCount: Int { lock.withLock { routingCalls } }
        var routingPublicKey: Data { routingKey.publicKey.x963Representation }
        func holdRouting() { lock.withLock { holdRoutingReply = true } }
        func finishRouting() {
            let result = lock.withLock { () -> ((@Sendable (AuthorityXPCReply) -> Void)?, Data?) in
                let old = (routingHeld, routingResult); routingHeld = nil; routingResult = nil; return old
            }
            if let reply = result.0, let bytes = result.1 { reply(.routing(bytes)) }
        }
        func routingVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            if let routingVersionValue { reply(.routingVersion(routingVersionValue)) } else { reply(.failed) }
        }
        func routing(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { routingCalls += 1 }
            do {
                let request = try PhoneRoutingFrame.decode(frame)
                let payload = try RoutingStatusResponse(scope: trust.peers[0].scope, queryNonce: request.queryNonce, outcome: .status,
                    clockEpoch: Data(repeating: 30, count: 16), sampledAtMilliseconds: 100,
                    state: .init(mode: .present, revision: 3, destination: .localMac, reason: .manualPresent, detectionLimited: false)).encode()
                let input = try RoutingStatusSigningInput.make(wireVersion: 1, canonicalPayload: payload,
                    inputLimits: .init(maxBytes: 3200, maxDepth: 2, maxItems: 16))
                let result = try PhoneRoutingFrame.response(queryNonce: request.queryNonce, canonicalPayload: payload,
                    signature: routingKey.signature(for: input).rawRepresentation).encode()
                let held = lock.withLock {
                    if holdRoutingReply { routingHeld = reply; routingResult = result; return true }; return false
                }
                if held { routingRequested.fulfill() } else { reply(.routing(result)) }
            } catch { reply(.failed) }
        }
        var updateSchedulingVersionValue: UInt64? = 0
        private var updateSchedulingCalls = 0
        private var updateSchedulingHeld: (@Sendable (AuthorityXPCReply) -> Void)?
        private var updateSchedulingResult: Data?
        private var holdUpdateSchedulingReply = false
        private let updateSchedulingKey = P256.Signing.PrivateKey()
        let updateSchedulingRequested = XCTestExpectation(description: "updateScheduling requested")
        var updateSchedulingCount: Int { lock.withLock { updateSchedulingCalls } }
        var updateSchedulingPublicKey: Data { updateSchedulingKey.publicKey.x963Representation }
        func holdUpdateScheduling() { lock.withLock { holdUpdateSchedulingReply = true } }
        func finishUpdateScheduling() {
            let result = lock.withLock { () -> ((@Sendable (AuthorityXPCReply) -> Void)?, Data?) in
                let old = (updateSchedulingHeld, updateSchedulingResult); updateSchedulingHeld = nil; updateSchedulingResult = nil; return old
            }
            if let reply = result.0, let bytes = result.1 { reply(.updateScheduling(bytes)) }
        }
        func updateSchedulingVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            if let updateSchedulingVersionValue { reply(.updateSchedulingVersion(updateSchedulingVersionValue)) } else { reply(.failed) }
        }
        func updateScheduling(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { updateSchedulingCalls += 1 }
            do {
                let request = try PhoneUpdateSchedulingFrame.decode(frame)
                let status: UpdateSchedulingStatusResponse
                if case .apply(_, let bytes, _) = request {
                    let control = try UpdateSchedulingControl.decode(bytes, limits: .init(maxBytes: 1024, maxDepth: 2, maxItems: 32))
                    let next = control.expectedRevision.addingReportingOverflow(1)
                    guard !next.overflow else { throw ApprovalChannelError.invalidInput }
                    status = try .init(scope: trust.peers[0].scope, queryNonce: request.queryNonce,
                        updateID: control.updateID, generation: control.expectedGeneration, revision: next.partialValue,
                        requestedAction: control.action, controlDigest: Data(SHA256.hash(data: bytes)))
                } else {
                    status = try .init(scope: trust.peers[0].scope, queryNonce: request.queryNonce,
                        updateID: Data(repeating: 31, count: 32), generation: 1, revision: 0,
                        requestedAction: nil, controlDigest: nil)
                }
                let payload = try status.encode()
                let input = try UpdateSchedulingStatusSigningInput.make(wireVersion: 1, canonicalPayload: payload,
                    inputLimits: .init(maxBytes: 3200, maxDepth: 2, maxItems: 16))
                let result = try PhoneUpdateSchedulingFrame.stateResponse(queryNonce: request.queryNonce, canonicalPayload: payload,
                    signature: updateSchedulingKey.signature(for: input).rawRepresentation).encode()
                let held = lock.withLock {
                    if holdUpdateSchedulingReply { updateSchedulingHeld = reply; updateSchedulingResult = result; return true }; return false
                }
                if held { updateSchedulingRequested.fulfill() } else { reply(.updateScheduling(result)) }
            } catch { reply(.failed) }
        }
        var auditVersionValue: UInt64? = 0
        private let auditKey = P256.Signing.PrivateKey()
        var auditPublicKey: Data { auditKey.publicKey.x963Representation }
        private var auditCalls = 0
        var auditCount: Int { lock.withLock { auditCalls } }
        private var holdAuditReply = false
        private var auditHeld: (@Sendable (AuthorityXPCReply) -> Void)?
        private var auditResult: Data?
        let auditRequested = XCTestExpectation(description: "audit requested")
        func holdAudit() { lock.withLock { holdAuditReply = true } }
        func finishAudit() {
            let result = lock.withLock { let result = (auditHeld, auditResult); auditHeld = nil; auditResult = nil; return result }
            if let reply = result.0, let bytes = result.1 { reply(.audit(bytes)) }
        }
        func auditVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            if let version = auditVersionValue { reply(.auditVersion(version)) } else { reply(.failed) }
        }
        func audit(_ binding: Data, frame: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { auditCalls += 1 }
            do {
                let request = try PhoneAuditFrame.decode(frame)
                let bounds = try AuditReplyLimits.phoneFrame(maximumBytes: 4096)
                let descriptor = try AuditEpochDescriptor.decode(DeterministicCBOR.encode(.map([
                    0: .unsigned(1), 1: .bytes(Data(repeating: 1, count: 16)), 2: .bytes(Data(repeating: 2, count: 16)),
                    3: .bytes(Data(repeating: 7, count: 16)), 4: .unsigned(8), 5: .unsigned(1), 6: .null, 7: .null, 8: .null,
                ]), limits: bounds.descriptor), limits: bounds.descriptor)
                let read = try AuditEpochRead(descriptor: descriptor, retainedAfter: 0, head: 0)
                let builder = try AuditReplyBuilder(macID: descriptor.macID, accountID: descriptor.accountID,
                    authorityPublicKey: auditPublicKey, limits: bounds, signer: { try self.auditKey.signature(for: $0).rawRepresentation })
                let response: PhoneAuditFrame
                switch request {
                case .historyQuery(let nonce, let epoch, let after):
                    let signed = try builder.history(.init(nonce: nonce, epoch: epoch, after: after), current: read)
                    response = .historyResponse(queryNonce: nonce, canonicalPayload: signed.canonicalBody, signature: signed.signature)
                case .pageQuery(let nonce, let epoch, let generation, let after):
                    let signed = try builder.page(.init(nonce: nonce, epoch: epoch, generation: generation, after: after), epoch: read, canonicalRecords: [])
                    response = .pageResponse(queryNonce: nonce, canonicalPayload: signed.canonicalBody, signature: signed.signature)
                default: throw ApprovalChannelError.invalidInput
                }
                let result = try response.encode()
                let held = lock.withLock {
                    if holdAuditReply { auditHeld = reply; auditResult = result; return true }; return false
                }
                if held { auditRequested.fulfill() } else { reply(.audit(result)) }
            } catch { reply(.failed) }
        }
        private var receiptQueries: [Data] = []
        private var receiptReply: (@Sendable (AuthorityXPCReply) -> Void)?
        private var holdReceiptReply = false
        let receiptRequested = XCTestExpectation(description: "receipt requested")
        private var receiptValue = Data(repeating: 8, count: 64)
        var receiptBytes: Data {
            get { lock.withLock { receiptValue } }
            set { lock.withLock { receiptValue = newValue } }
        }
        var receiptIDs: [Data] { lock.withLock { receiptQueries } }
        func holdReceipt() { lock.withLock { holdReceiptReply = true } }
        func finishReceipt() {
            let callback = lock.withLock { let value = receiptReply; receiptReply = nil; return value }
            callback?(.receipt(receiptBytes))
        }
        func receiptVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            reply(.receiptVersion(1))
        }
        func receipt(_ binding: Data, setupID: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            let held = lock.withLock {
                receiptQueries.append(setupID)
                if holdReceiptReply { receiptReply = reply; return true }
                return false
            }
            receiptRequested.fulfill()
            if !held { reply(.receipt(receiptBytes)) }
        }
        let requested = XCTestExpectation(description: "frame requested")
        init(trust: DirectApprovalTrust, ids: [Data], frames: [Data: Data], exchangeSupported: Bool = false,
             statuses: [Data: Data] = [:], decisions: [Data: Data] = [:]) {
            self.trust = trust; self.ids = ids; self.frames = frames
            self.exchangeSupported = exchangeSupported; self.statuses = statuses; self.decisions = decisions
        }
        private var recordedRepairNotices: [Data] = []
        var repairNotices: [Data] { lock.withLock { recordedRepairNotices } }
        func phoneRepairNotice(_ binding: Data, notice: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            lock.withLock { recordedRepairNotices.append(notice) }
            reply(.phoneRepairNotice(true))
        }
        var exchangeQueries: [AuthorityRequestExchange.Query] { lock.withLock { exchanges } }
        func setPending(_ ids: [Data]) { lock.withLock { self.ids = ids } }
        func setDecisionRefusal(_ id: Data, _ response: Data) { lock.withLock { refusals[id] = response } }
        func setStatus(_ id: Data, _ bytes: Data, retireCapture: Bool = true) {
            lock.withLock { statuses[id] = bytes; if retireCapture { frames[id] = nil; ids.removeAll { $0 == id } } }
        }
        func holdExchange() { lock.withLock { holdExchangeReply = true } }
        func finishExchange(_ frame: Data) {
            lock.withLock { let callback = exchangeHeld; exchangeHeld = nil; return callback }?(.exchange(frame))
        }
        func exchangeVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.exchangeVersion(exchangeSupported ? AuthorityRequestExchange.version : 0)) }
        func exchange(_ binding: Data, query: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            let claim = try! AuthorityRequestExchange.decode(query)
            let bytes: Data? = lock.withLock {
                exchanges.append(claim)
                if holdExchangeReply { exchangeHeld = reply; return nil }
                if claim.refusalAttempt != nil, let refusal = refusals[claim.requestID] { return refusal }
                if claim.decisionFrame != nil, let decision = decisions[claim.requestID] {
                    statuses[claim.requestID] = decision; frames[claim.requestID] = nil; ids.removeAll { $0 == claim.requestID }
                }
                return statuses[claim.requestID] ?? Data()
            }
            if let bytes { reply(.exchange(bytes)) } else { exchanged.fulfill() }
        }
        var frameIDs: [Data] { lock.withLock { queries } }
        var discoveryCount: Int { lock.withLock { discoveries } }
        func holdFrame() { lock.withLock { hold = true } }
        func finishFrame(_ bytes: Data) {
            let callback = lock.withLock { let value = held; held = nil; return value }
            callback?(.requestFrame(bytes))
        }
        func start(invalidated: @escaping @Sendable () -> Void) { }
        func hello(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.hello(1)) }
        func snapshot(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            reply(.snapshot(try! AuthorityTrustCodec.encodeSnapshot(trust)))
        }
        func validate(_ binding: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.validation(true)) }
        func discoveryVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.discoveryVersion(1)) }
        func deliveryVersion(_ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) { reply(.deliveryVersion(1)) }
        func pendingRequests(_ bytes: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            let snapshot = lock.withLock { discoveries += 1; if discoveries == 1 { discovered.fulfill() }; return ids }
            let binding = try! AuthorityTrustCodec.decodeBinding(bytes, expectedMacID: SelfID.mac, expectedAccountID: SelfID.account)
            reply(.pendingRequests(try! AuthorityPendingRequests.encode(snapshot, binding: binding)))
        }
        func requestFrame(_ binding: Data, requestID: Data, _ reply: @escaping @Sendable (AuthorityXPCReply) -> Void) {
            let waiting = lock.withLock {
                queries.append(requestID)
                if hold { held = reply; return true }; return false
            }
            if waiting { requested.fulfill() } else { reply(.requestFrame(lock.withLock { frames[requestID] ?? Data() })) }
        }
        func close() { }
    }
    private enum SelfID { static let mac = id(1), account = id(2) }
    private final class Listener: OwnedDirectListener, @unchecked Sendable {
        func start() throws { }
        func close() { }
        func closeAndWait() async { close() }
    }
    private final class Factory: @unchecked Sendable {
        private let lock = NSLock()
        private var callback: (@Sendable (DirectApprovalPeer, NegotiatedNetworkChannel) async throws -> Void)?
        private var incarnation: UUID?
        var generation: UUID { lock.withLock { incarnation! } }
        func make(_ generation: UUID, _ handler: @escaping @Sendable (DirectApprovalPeer, NegotiatedNetworkChannel) async throws -> Void) -> Listener {
            lock.withLock { incarnation = generation; callback = handler }
            return Listener()
        }
        func run(_ peer: DirectApprovalPeer, _ channel: NegotiatedNetworkChannel) async throws {
            let handler = lock.withLock { callback! }
            try await handler(peer, channel)
        }
    }
    private actor Phone: ApprovalByteStream {
        let owner: ChannelNegotiation
        let maximum: Int
        let failWrite: Bool
        let holdWrite: Bool
        let writing = XCTestExpectation(description: "write held")
        var writeReply: CheckedContinuation<Void, Error>?
        var input: [Data]
        var output = Data()
        var phase = 0
        var payloads: [Data] = []
        var closed = false
        let persistent: Bool
        var readReply: CheckedContinuation<Data?, Error>?
        var sentSequence: UInt64 = 0
        var expectations: [(Int, XCTestExpectation)] = []
        var expectedPayload: (Data, XCTestExpectation)?
        var stagedReplies: (Data, [Data])?
        init(scope: ChannelScope, requests: [ChannelRequestCapability], maximum: Int = 4096,
             failWrite: Bool = false, holdWrite: Bool = false, persistent: Bool = false, auditVersions: Set<UInt64> = []) throws {
            self.maximum = maximum; self.failWrite = failWrite; self.holdWrite = holdWrite; self.persistent = persistent
            owner = try ChannelNegotiation(local: ChannelOffer(role: .phone, scope: scope, nonce: Data(repeating: 7, count: 32),
                envelopeVersions: [1], requests: requests, auditVersions: auditVersions), trustedMinimum: 1)
            input = [Self.frame(try owner.offer())]
        }
        func awaitOpen(timeoutMilliseconds: UInt64) async throws { }
        func receive() async throws -> Data? {
            if closed { return nil }
            if !input.isEmpty { return input.removeFirst() }
            guard persistent else { throw ApprovalChannelError.closed }
            return try await withCheckedThrowingContinuation { readReply = $0 }
        }
        func send(_ bytes: Data) async throws {
            guard !closed else { throw ApprovalChannelError.closed }
            if phase >= 2 {
                if failWrite { throw ApprovalChannelError.closed }
                if holdWrite {
                    writing.fulfill()
                    try await withCheckedThrowingContinuation { writeReply = $0 }
                    return
                }
            }
            output.append(bytes)
            guard output.count >= 4 else { return }
            let count = output.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
            guard output.count == count + 4 else { return }
            let body = Data(output.dropFirst(4)); output.removeAll()
            switch phase {
            case 0: try owner.receiveOffer(body); input.append(Self.frame(try owner.confirmation()))
            case 1: try owner.receiveConfirmation(body)
            default:
                let envelope = try SessionEnvelope.decode(body, maximumPayloadBytes: maximum)
                XCTAssertEqual(envelope.sessionID, try owner.confirmed().sessionID)
                XCTAssertEqual(envelope.sequence, UInt64(payloads.count))
                payloads.append(envelope.payload)
                if let (payload, expectation) = expectedPayload, envelope.payload == payload {
                    expectedPayload = nil
                    expectation.fulfill()
                }
                if let (trigger, replies) = stagedReplies, envelope.payload == trigger {
                    stagedReplies = nil
                    for reply in replies { try submit(reply) }
                }
                let ready = expectations.filter { payloads.count >= $0.0 }
                expectations.removeAll { payloads.count >= $0.0 }
                ready.forEach { $0.1.fulfill() }
            }
            phase += 1
        }
        func close() async {
            closed = true; owner.close()
            writeReply?.resume(throwing: ApprovalChannelError.closed); writeReply = nil
            readReply?.resume(returning: nil); readReply = nil
        }
        func submit(_ payload: Data) throws {
            let bytes = try SessionEnvelope(sessionID: owner.confirmed().sessionID, sequence: sentSequence, payload: payload)
                .encode(maximumPayloadBytes: maximum)
            sentSequence += 1; enqueue(Self.frame(bytes))
        }
        func oversizedHeader() { enqueue(Data([0, 1, 0, 0])) }
        private func enqueue(_ bytes: Data) {
            for start in stride(from: 0, to: bytes.count, by: 32_768) {
                let chunk = Data(bytes[start..<min(start + 32_768, bytes.count)])
                if let readReply { self.readReply = nil; readReply.resume(returning: chunk) }
                else { input.append(chunk) }
            }
        }
        func replyOnce(to trigger: Data, payloads: [Data]) { stagedReplies = (trigger, payloads) }

        func expectPayload(_ payload: Data) -> XCTestExpectation {
            let expected = XCTestExpectation(description: "received the expected payload")
            if payloads.contains(payload) { expected.fulfill() }
            else { expectedPayload = (payload, expected) }
            return expected
        }

        func expectPayloads(_ count: Int) -> XCTestExpectation {
            let expected = XCTestExpectation(description: "received \(count) frames")
            if payloads.count >= count { expected.fulfill() } else { expectations.append((count, expected)) }
            return expected
        }
        static func frame(_ body: Data) -> Data {
            let count = UInt32(body.count)
            return Data([UInt8(truncatingIfNeeded: count >> 24), UInt8(truncatingIfNeeded: count >> 16),
                UInt8(truncatingIfNeeded: count >> 8), UInt8(truncatingIfNeeded: count)]) + body
        }
    }
    private func setup(ids: [Data], frames: [Data: Data], maximum: Int = 4096, features: Set<UInt64> = [],
                       automatic: Bool = true, exchangeSupported: Bool = false, statuses: [Data: Data] = [:],
                       decisions: [Data: Data] = [:], refreshMilliseconds: UInt64 = 5000, recoveryVersion: UInt64? = 0, routingVersion: UInt64? = 0, routingOnly: Bool = false,
                       auditVersion: UInt64? = 0, auditOnly: Bool = false,
                       updateSchedulingVersion: UInt64? = 0, updateSchedulingOnly: Bool = false,
                       handler: @escaping @Sendable (DirectApprovalSession, NegotiatedNetworkChannel) async throws -> Void = { _, _ in }) async throws -> (DirectApprovalTransportService, DirectApprovalTransportHost, Driver, Factory, DirectApprovalPeer) {
        let peer = try DirectApprovalPeer(scope: Self.scope(), transportPublicKey: P256.Signing.PrivateKey().publicKey.derRepresentation,
            requests: (routingOnly || auditOnly || updateSchedulingOnly) ? [] : [Self.capability(features: features)], auditVersions: auditOnly ? [1] : [], maximumPayloadBytes: maximum)
        let trust = DirectApprovalTrust(macID: Self.id(1), accountID: Self.id(2), revision: UUID(), peers: [peer])
        let driver = Driver(trust: trust, ids: ids, frames: frames, exchangeSupported: exchangeSupported, statuses: statuses, decisions: decisions), factory = Factory()
        driver.recoveryVersionValue = recoveryVersion; driver.routingVersionValue = routingVersion; driver.auditVersionValue = auditVersion
        driver.updateSchedulingVersionValue = updateSchedulingVersion
        let feed = AuthorityTrustFeed(macID: Self.id(1), accountID: Self.id(2), factory: { AuthorityXPCChannel(driver: driver, onClose: $0) })
        let host = DirectApprovalTransportHost(macID: Self.id(1), accountID: Self.id(2),
            factory: { generation, _, _, handler in factory.make(generation, handler) },
            validatePeer: { try await feed.validatePeer($0, revision: $1) }, handler: handler)
        let service = DirectApprovalTransportService(feed: feed, host: host, useDefaultDelivery: automatic, requestRefreshMilliseconds: refreshMilliseconds)
        try await service.start()
        return (service, host, driver, factory, peer)
    }
    private func connect(_ phone: Phone, _ peer: DirectApprovalPeer,
                         purpose: EnrolledChannelPurpose = .approvals) async throws -> NegotiatedNetworkChannel {
        try await NegotiatedNetworkChannel.accept(stream: phone, scope: peer.scope, requests: (purpose == .pushRecovery || purpose == .relay || purpose == .routing || purpose == .audit || purpose == .updateScheduling) ? [] : peer.requests, auditVersions: purpose == .audit ? [1] : [],
            maximumPayloadBytes: peer.channelMaximumPayloadBytes(for: purpose), purpose: purpose)
    }
    private func recoveryResume(_ id: Data = DirectApprovalRequestDeliveryTests.id(32)) throws -> PhonePushRecoveryFrame {
        try .resume(correlationID: id, offer: PhonePushTokenOffer(token: "synthetic-token", projectID: "project",
            senderID: "123", packageName: "dev.sebastiano.remozio.android"))
    }
    func testRecoveryPreflightPrecedesResumeAndUsesTheDefaultPurposeHandler() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], recoveryVersion: 2)
        let phone = try Phone(scope: peer.scope, requests: [], maximum: 8192, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pushRecovery)
        let delivery = Task { try await factory.run(peer, channel) }
        try await phone.submit(PhonePushRecoveryFrame.probe(correlationID: Self.id(31)).encode())
        await fulfillment(of: [await phone.expectPayloads(1)], timeout: 2)
        let preflight = await phone.payloads
        guard case .ready(let id) = try PhonePushRecoveryFrame.decode(preflight[0]) else { return XCTFail("Missing readiness") }
        XCTAssertEqual(id, Self.id(31)); XCTAssertEqual(driver.recoveryCounts.0, 1); XCTAssertEqual(driver.recoveryCounts.1, 0)
        try await phone.submit(recoveryResume().encode()); try await delivery.value
        let replies = await phone.payloads
        XCTAssertEqual(replies.count, 2)
        guard case .outcome(let replyID, let failure) = try PhonePushRecoveryFrame.decode(replies[1]) else { return XCTFail("Missing outcome") }
        XCTAssertEqual(replyID, Self.id(32)); XCTAssertEqual(failure, .expired); XCTAssertEqual(driver.recoveryCounts.1, 1)
        let closed = await phone.closed; XCTAssertTrue(closed); await service.close()
    }
    func testRecoveryDistinguishesUnsupportedAndUnavailableWithoutPrivateInvocation() async throws {
        for version: UInt64? in [0, 1, 3, nil] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], recoveryVersion: version)
            let phone = try Phone(scope: peer.scope, requests: [], maximum: 8192, persistent: true)
            let channel = try await connect(phone, peer, purpose: .pushRecovery)
            try await phone.submit(PhonePushRecoveryFrame.probe(correlationID: Self.id(31)).encode())
            try await factory.run(peer, channel)
            let replies = await phone.payloads; XCTAssertEqual(replies.count, 1)
            guard case .outcome(_, let failure) = try PhonePushRecoveryFrame.decode(replies[0]) else { return XCTFail("Missing refusal") }
            XCTAssertEqual(failure, version == nil ? .unavailable : .incompatible)
            XCTAssertEqual(driver.recoveryCounts.1, 0)
            let admitted = try await host.admit(peer, generation: factory.generation)
            let ordinaryIDs = try await service.pendingRequestIDs(for: admitted)
            XCTAssertTrue(ordinaryIDs.isEmpty)
            await service.close()
        }
    }
    func testRecoveryRejectsPrivateFirstFrameAndRepeatedCorrelationBeforeRoot() async throws {
        for privateFirst in [false, true] {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], recoveryVersion: 2)
            let phone = try Phone(scope: peer.scope, requests: [], maximum: 8192, persistent: true)
            let channel = try await connect(phone, peer, purpose: .pushRecovery)
            let delivery = Task { try await factory.run(peer, channel) }
            if !privateFirst {
                try await phone.submit(PhonePushRecoveryFrame.probe(correlationID: Self.id(31)).encode())
                await fulfillment(of: [await phone.expectPayloads(1)], timeout: 2)
            }
            try await phone.submit(recoveryResume(Self.id(31)).encode())
            do { try await delivery.value; XCTFail("Invalid exchange accepted") } catch {}
            XCTAssertEqual(driver.recoveryCounts.0, privateFirst ? 0 : 1); XCTAssertEqual(driver.recoveryCounts.1, 0)
            let closed = await phone.closed; XCTAssertTrue(closed); await service.close()
        }
    }
    func testRecoveryCancellationAfterReadyDoesNotInventOrReplayResume() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], recoveryVersion: 2)
        let phone = try Phone(scope: peer.scope, requests: [], maximum: 8192, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pushRecovery)
        let delivery = Task { try await factory.run(peer, channel) }
        try await phone.submit(PhonePushRecoveryFrame.probe(correlationID: Self.id(31)).encode())
        await fulfillment(of: [await phone.expectPayloads(1)], timeout: 2)
        delivery.cancel(); do { try await delivery.value; XCTFail("Cancelled exchange completed") } catch {}
        XCTAssertEqual(driver.recoveryCounts.1, 0)
        let closed = await phone.closed; XCTAssertTrue(closed); await service.close()
    }
    func testDefaultHandlerWritesExactSignedFramesAndSkipsAbsentRequests() async throws {
        let (first, key) = try Self.frame(8), second = try Self.frame(10).0
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8), Self.id(9), Self.id(10)],
            frames: [Self.id(8): first, Self.id(10): second])
        let phone = try Phone(scope: peer.scope, requests: peer.requests), channel = try await connect(phone, peer)
        try await factory.run(peer, channel)
        let payloads = await phone.payloads
        XCTAssertEqual(payloads, [first, second]); XCTAssertEqual(driver.discoveryCount, 1)
        XCTAssertEqual(driver.frameIDs, [Self.id(8), Self.id(9), Self.id(10)])
        let message = try ApprovalMessage.decode(payloads[0], maximumBodyBytes: 3968)
        let limits = try CBORLimits(maxBytes: 4096, maxDepth: 12, maxItems: 256)
        XCTAssertTrue(try ApprovalSignature.verify(signature: message.signature, publicKey: key.x963Representation,
            wireVersion: 1, messageType: .request, purpose: .issuedRequest, canonicalPayload: message.body,
            payloadLimits: limits, inputLimits: limits))
        await channel.closeAndWait(); await service.close()
    }
    func testReservedBodyBudgetFitsPeerPayloadLimit() async throws {
        let maximum = 1024, bodyMaximum = maximum - ApprovalMessage.overheadBytes
        let frame = try Self.frame(8, bodyBytes: bodyMaximum).0
        let message = try ApprovalMessage.decode(frame, maximumBodyBytes: bodyMaximum)
        XCTAssertEqual(message.body.count, bodyMaximum); XCTAssertLessThanOrEqual(frame.count, maximum)
        let (service, _, _, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], maximum: maximum)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, maximum: maximum), channel = try await connect(phone, peer)
        try await factory.run(peer, channel)
        let payloads = await phone.payloads
        XCTAssertEqual(payloads, [frame])
        await channel.closeAndWait(); await service.close()
    }
    func testWrongScopeAndNoCommonContractCloseBeforeDiscovery() async throws {
        for wrongScope in [false, true] {
            let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:])
            let phoneScope = try Self.scope(phone: wrongScope ? 5 : 3)
            let phone = try Phone(scope: phoneScope, requests: wrongScope ? peer.requests : [])
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: phoneScope, requests: peer.requests,
                auditVersions: [], maximumPayloadBytes: 4096)
            do { try await factory.run(peer, channel); XCTFail("Unbound channel delivered") } catch { }
            let closed = await phone.closed, payloads = await phone.payloads
            XCTAssertTrue(closed); XCTAssertTrue(payloads.isEmpty); XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }
    func testRuntimeFeaturesOmitUnsupportedFrame() async throws {
        let frame = try Self.frame(8, features: [1]).0
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], features: [1])
        let phone = try Phone(scope: peer.scope, requests: [Self.capability()]), channel = try await connect(phone, peer)
        try await factory.run(peer, channel)
        let payloads = await phone.payloads
        XCTAssertTrue(payloads.isEmpty); XCTAssertEqual(driver.frameIDs, [Self.id(8)])
        await channel.closeAndWait(); await service.close()
    }
    func testRetiredOrClosedSessionCannotWriteLateFrame() async throws {
        for closeService in [false, true] {
            let frame = try Self.frame(8).0
            let (service, host, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:])
            driver.holdFrame()
            let phone = try Phone(scope: peer.scope, requests: peer.requests), channel = try await connect(phone, peer)
            let delivery = Task { try await factory.run(peer, channel) }
            await fulfillment(of: [driver.requested], timeout: 2)
            if closeService { await service.close() }
            else { try await host.replaceTrust(driver.trust) }
            driver.finishFrame(frame)
            do { try await delivery.value; XCTFail("Retired session wrote") } catch { }
            let payloads = await phone.payloads, closed = await phone.closed
            XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed)
            await service.close()
        }
    }
    func testFailedWriteDoesNotFetchAnotherFrame() async throws {
        let first = try Self.frame(8).0, second = try Self.frame(9).0
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8), Self.id(9)],
            frames: [Self.id(8): first, Self.id(9): second])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, failWrite: true), channel = try await connect(phone, peer)
        do { try await factory.run(peer, channel); XCTFail("Failed write succeeded") } catch { }
        XCTAssertEqual(driver.frameIDs, [Self.id(8)])
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }
    func testDeadlineClosesBlockedWrite() async throws {
        let frame = try Self.frame(8).0
        let (service, host, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame])
        let session = try await host.admit(peer, generation: factory.generation)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, holdWrite: true), channel = try await connect(phone, peer)
        do {
            try await service.deliverPendingRequests(for: session, over: channel, timeoutMilliseconds: 100)
            XCTFail("Blocked write exceeded deadline")
        } catch ApprovalChannelError.timedOut { }
        let closed = await phone.closed; XCTAssertTrue(closed)
        XCTAssertEqual(driver.frameIDs, [Self.id(8)])
        await service.close()
    }
    func testCancellationClosesBlockedWrite() async throws {
        let frame = try Self.frame(8).0
        let (service, _, _, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, holdWrite: true), channel = try await connect(phone, peer)
        let delivery = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [phone.writing], timeout: 2)
        delivery.cancel()
        do { try await delivery.value; XCTFail("Cancelled write succeeded") } catch { }
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }
    func testPayloadLimitClosesBeforeFirstWrite() async throws {
        let frame = try Self.frame(8).0
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], maximum: 128)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, maximum: 128), channel = try await connect(phone, peer)
        do { try await factory.run(peer, channel); XCTFail("Oversized frame sent") } catch { }
        let payloads = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed); XCTAssertEqual(driver.frameIDs, [Self.id(8)])
        await service.close()
    }
    func testCustomHandlerRemainsInControl() async throws {
        let expected = Data([42])
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:], automatic: false,
            handler: { _, channel in try await channel.send(expected) })
        let phone = try Phone(scope: peer.scope, requests: peer.requests), channel = try await connect(phone, peer)
        try await factory.run(peer, channel)
        let payloads = await phone.payloads
        XCTAssertEqual(payloads, [expected]); XCTAssertEqual(driver.discoveryCount, 0)
        await channel.closeAndWait(); await service.close()
    }
    func testHandlerCannotChangeAfterHostStarts() async throws {
        let (service, host, _, _, _) = try await setup(ids: [], frames: [:])
        do { try await host.configureHandler { _, _ in }; XCTFail("Live handler replaced") } catch { }
        await service.close()
    }

    func testReceiptHandlerReturnsOneReceiptWithoutDiscoveringCommands() async throws {
        for available in [false, true] {
            let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:])
            if !available { driver.receiptBytes = Data() }
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
            let channel = try await connect(phone, peer, purpose: .pairingReceipt)
            try await phone.submit(PairingReceiptFrame.query(setupID: Self.id(31)).encode())
            try await phone.submit(PairingReceiptFrame.query(setupID: Self.id(32)).encode())
            try await factory.run(peer, channel)
            let payloads = await phone.payloads, closed = await phone.closed
            XCTAssertEqual(payloads, [try PairingReceiptFrame.response(setupID: Self.id(31),
                signature: available ? driver.receiptBytes : nil).encode()])
            XCTAssertEqual(driver.receiptIDs, [Self.id(31)])
            XCTAssertEqual(driver.discoveryCount, 0); XCTAssertTrue(driver.frameIDs.isEmpty)
            XCTAssertTrue(closed)
            await service.close()
        }
    }

    func testReceiptHandlerRejectsInvalidQueriesBeforeAuthorityAccess() async throws {
        let invalid = [Data([0xa0]), try PairingReceiptFrame.response(setupID: Self.id(31), signature: nil).encode(),
                       Data(repeating: 0, count: PairingReceiptFrame.maximumBytes + 1)]
        for query in invalid {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
            let channel = try await connect(phone, peer, purpose: .pairingReceipt)
            try await phone.submit(query)
            do { try await factory.run(peer, channel); XCTFail("Invalid receipt query accepted") } catch { }
            let closed = await phone.closed, payloads = await phone.payloads
            XCTAssertTrue(closed); XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(driver.receiptIDs.isEmpty)
            XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }

    func testReceiptHandlerRejectsWrongPurposeAndScopeBeforeAuthorityAccess() async throws {
        for wrongPurpose in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:])
            let session = try await host.admit(peer, generation: factory.generation)
            let scope = try Self.scope(phone: wrongPurpose ? 3 : 5)
            let phone = try Phone(scope: scope, requests: [], persistent: true)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope,
                requests: [], auditVersions: [], maximumPayloadBytes: 4096,
                purpose: wrongPurpose ? .approvals : .pairingReceipt)
            do { try await service.runPairingReceiptRecovery(for: session, over: channel); XCTFail("Unbound receipt accepted") } catch { }
            let closed = await phone.closed
            XCTAssertTrue(closed); XCTAssertTrue(driver.receiptIDs.isEmpty); XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }

    func testReceiptCannotBeSentAfterTransportSessionRetires() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:])
        driver.holdReceipt()
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
        let channel = try await connect(phone, peer, purpose: .pairingReceipt)
        try await phone.submit(PairingReceiptFrame.query(setupID: Self.id(31)).encode())
        let recovery = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.receiptRequested], timeout: 2)
        try await host.replaceTrust(driver.trust)
        driver.finishReceipt()
        do { try await recovery.value; XCTFail("Retired receipt sent") } catch { }
        let payloads = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed)
        XCTAssertEqual(driver.receiptIDs, [Self.id(31)]); XCTAssertEqual(driver.discoveryCount, 0)
        await service.close()
    }

    func testReceiptDeadlineAndCancellationClosePendingRead() async throws {
        for cancelled in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:])
            let session = try await host.admit(peer, generation: factory.generation)
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
            let channel = try await connect(phone, peer, purpose: .pairingReceipt)
            let recovery = Task { try await service.runPairingReceiptRecovery(for: session, over: channel,
                timeoutMilliseconds: cancelled ? 5000 : 100) }
            if cancelled { recovery.cancel() }
            do { try await recovery.value; XCTFail("Pending read completed") } catch { }
            let payloads = await phone.payloads, closed = await phone.closed
            XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed)
            XCTAssertTrue(driver.receiptIDs.isEmpty); XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }

    func testReceiptDeadlineClosesBlockedResponseWrite() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:])
        let session = try await host.admit(peer, generation: factory.generation)
        let phone = try Phone(scope: peer.scope, requests: [], holdWrite: true, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pairingReceipt)
        try await phone.submit(PairingReceiptFrame.query(setupID: Self.id(31)).encode())
        do {
            try await service.runPairingReceiptRecovery(for: session, over: channel, timeoutMilliseconds: 100)
            XCTFail("Blocked receipt write exceeded deadline")
        } catch { }
        let payloads = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed)
        XCTAssertEqual(driver.receiptIDs, [Self.id(31)]); XCTAssertEqual(driver.discoveryCount, 0)
        await service.close()
    }

    private static func status(_ frame: Data, phase: RequestPhase = .presented, revision: UInt64 = 1,
                               signingKey: P256.Signing.PrivateKey) throws -> Data {
        let limits = try CBORLimits(maxBytes: 3968, maxDepth: 12, maxItems: 256)
        let issued = try IssuedRequestPayload.decode(ApprovalMessage.decode(frame, maximumBodyBytes: 3968).body,
            bodyLimits: limits, captureLimits: limits, localCapabilities: ContractCapabilities(contracts: [try RequestContract(requestKind: .command, wireVersion: 1, schemaVersion: 1): []]))
        let pending = phase == .queued || phase == .presented
        let reason: RequestStatusReason = phase == .expired ? .authorizationExpired : phase == .succeeded ? .verifiedResult : .none
        let status = try RequestStatusPayload(macID: issued.macID, accountID: issued.accountID, requestID: issued.requestID,
            requestDigest: issued.requestDigest(bodyLimits: limits, signingLimits: limits), challenge: issued.challenge,
            revision: revision, phase: phase, reason: reason, observationID: id(20), observedAgeMs: 100,
            authorizationRemainingMs: pending ? 100 : nil, estimatedLifetimeMs: nil, lateObservation: false,
            terminalAgeMs: phase.isTerminal ? 20 : nil, decisionPhoneID: phase == .authorized || phase == .succeeded ? id(3) : nil)
        let body = try status.encode(limits: limits)
        let input = try SigningInput.make(wireVersion: 1, messageType: .status, purpose: .status,
            canonicalPayload: body, payloadLimits: limits, inputLimits: limits)
        return try ApprovalMessage(wireVersion: 1, type: .status, purpose: .status, body: body,
            signature: signingKey.signature(for: input).rawRepresentation).encode(maximumBodyBytes: 3968)
    }
    private static func decision(_ frame: Data, phone: UInt8 = 3, signingKey: P256.Signing.PrivateKey) throws -> Data {
        let limits = try CBORLimits(maxBytes: 3968, maxDepth: 12, maxItems: 256)
        let issued = try IssuedRequestPayload.decode(ApprovalMessage.decode(frame, maximumBodyBytes: 3968).body,
            bodyLimits: limits, captureLimits: limits, localCapabilities: ContractCapabilities(contracts: [try RequestContract(requestKind: .command, wireVersion: 1, schemaVersion: 1): []]))
        let body = try DecisionPayload(macID: issued.macID, accountID: issued.accountID, requestID: issued.requestID,
            requestDigest: issued.requestDigest(bodyLimits: limits, signingLimits: limits), challenge: issued.challenge,
            phoneID: id(phone), keyID: id(13), action: CapturedAction(choice: .execute, scope: .currentRequest)).encode(limits: limits)
        let input = try SigningInput.make(wireVersion: 1, messageType: .decision, purpose: .biometricAuthorization,
            canonicalPayload: body, payloadLimits: limits, inputLimits: limits)
        return try ApprovalMessage(wireVersion: 1, type: .decision, purpose: .biometricAuthorization, body: body,
            signature: signingKey.signature(for: input).rawRepresentation).encode(maximumBodyBytes: 3968)
    }
    private func wait(_ phone: Phone, _ count: Int) async {
        await fulfillment(of: [phone.expectPayloads(count)], timeout: 3)
    }

    private static func deliveryResult(_ frame: Data, requestID: Data? = nil,
                                       requestDigest: Data? = nil) throws -> Data {
        let limits = try CBORLimits(maxBytes: 4096, maxDepth: 12, maxItems: 256)
        let body = try ApprovalMessage.decode(frame, maximumBodyBytes: 3968).body
        let request = try IssuedRequestPayload.decode(body, bodyLimits: limits, captureLimits: limits,
            localCapabilities: ContractCapabilities(contracts: [try RequestContract(requestKind: .command,
                wireVersion: 1, schemaVersion: 1): []]))
        return try RequestDeliveryResult(requestID: requestID ?? request.requestID,
            requestDigest: requestDigest ?? request.requestDigest(bodyLimits: limits, signingLimits: limits),
            reason: .unreadableCapture).encode()
    }

    private func deliveryResultChannel(_ phone: Phone, peer: DirectApprovalPeer, enabled: Bool) async throws
        -> NegotiatedNetworkChannel {
        let requests = try DirectApprovalListener.requestCapabilities(peer.requests, purpose: .approvals,
            enableDeliveryResults: enabled)
        return try await NegotiatedNetworkChannel.accept(stream: phone, scope: peer.scope, requests: requests,
            auditVersions: [], maximumPayloadBytes: peer.maximumPayloadBytes)
    }

    func testDeliveryResultSuppressesOnlyTheSentCaptureOnThisConnection() async throws {
        let signingKey = P256.Signing.PrivateKey()
        let frame = try Self.frame(8, signingKey: signingKey).0
        let pending = try Self.status(frame, signingKey: signingKey)
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame],
            exchangeSupported: true, statuses: [Self.id(8): pending], refreshMilliseconds: 250)
        let requests = [try Self.capability(features: [RequestDeliveryResult.capability])]
        let phone = try Phone(scope: peer.scope, requests: requests, persistent: true)
        let channel = try await deliveryResultChannel(phone, peer: peer, enabled: true)
        let result = try Self.deliveryResult(frame)
        let query = try RequestStatusQuery(requestID: Self.id(8)).encode()
        await phone.replyOnce(to: frame, payloads: [result, result, query])
        let loop = Task { try await factory.run(peer, channel) }
        await wait(phone, 5)
        let output = await phone.payloads
        XCTAssertEqual(Array(output.prefix(5)), [frame, pending, pending, pending, pending])
        XCTAssertGreaterThanOrEqual(driver.discoveryCount, 3)
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        await phone.close(); try await loop.value

        let reconnected = try Phone(scope: peer.scope, requests: requests, persistent: true)
        let nextChannel = try await deliveryResultChannel(reconnected, peer: peer, enabled: true)
        let nextLoop = Task { try await factory.run(peer, nextChannel) }
        await wait(reconnected, 2)
        let afterReconnect = await reconnected.payloads
        XCTAssertEqual(Array(afterReconnect.prefix(2)), [frame, pending])
        await reconnected.close(); try await nextLoop.value; await service.close()
    }

    func testDeliveryResultWithWrongDigestOrUnsentRequestCannotSuppressDelivery() async throws {
        let signingKey = P256.Signing.PrivateKey()
        let first = try Self.frame(8, signingKey: signingKey).0
        let second = try Self.frame(9, signingKey: signingKey).0
        let firstStatus = try Self.status(first, signingKey: signingKey)
        let secondStatus = try Self.status(second, signingKey: signingKey)
        let queryOnly = try Self.frame(10, signingKey: signingKey).0
        let queryStatus = try Self.status(queryOnly, phase: .expired, signingKey: signingKey)
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): first, Self.id(9): second],
            exchangeSupported: true, statuses: [Self.id(8): firstStatus, Self.id(9): secondStatus, Self.id(10): queryStatus],
            refreshMilliseconds: 250)
        let requests = [try Self.capability(features: [RequestDeliveryResult.capability])]
        let phone = try Phone(scope: peer.scope, requests: requests, persistent: true)
        let channel = try await deliveryResultChannel(phone, peer: peer, enabled: true)
        let loop = Task { try await factory.run(peer, channel) }
        defer { loop.cancel(); channel.close() }
        await fulfillment(of: [phone.expectPayload(firstStatus)], timeout: 3)
        try await phone.submit(Self.deliveryResult(first, requestDigest: Self.id(88, 32)))
        try await phone.submit(Self.deliveryResult(second))
        // Only the explicit query can produce this reply. It follows both results on the incoming stream.
        try await phone.submit(RequestStatusQuery(requestID: Self.id(10)).encode())
        await fulfillment(of: [phone.expectPayload(queryStatus)], timeout: 3)
        let beforeRefresh = await phone.payloads.count
        driver.setPending([Self.id(8), Self.id(9)])
        await fulfillment(of: [phone.expectPayload(secondStatus)], timeout: 3)
        let output = await phone.payloads
        XCTAssertTrue(output.dropFirst(beforeRefresh).contains(first))
        XCTAssertTrue(output.dropFirst(beforeRefresh).contains(second))
        XCTAssertTrue(output.dropFirst(beforeRefresh).contains(secondStatus))
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        _ = try await channel.negotiated()
        // The refresh loop can still be writing when the test ends. Cancel it as the session owner.
        loop.cancel()
        let termination = await loop.result
        await service.close()
        do { try termination.get() }
        catch is CancellationError { }
        catch ApprovalChannelError.closed { }
    }

    func testDeliveryResultRequiresMatchingLiveCapabilities() async throws {
        let scope = try Self.scope()
        let plain = [try Self.capability()]
        let offered = try DirectApprovalListener.requestCapabilities(plain, purpose: .approvals, enableDeliveryResults: true)
        for (purpose, local, remote, expected) in [
            (EnrolledChannelPurpose.approvals, offered, offered, Set<UInt64>([1])),
            (.approvals, offered, plain, []),
            (.approvals, plain, offered, []),
            (.pendingSnapshot, offered, offered, []),
        ] {
            let phone = try Phone(scope: scope, requests: remote)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: local,
                auditVersions: [], maximumPayloadBytes: 4096, purpose: purpose)
            let actual = try await channel.requestDeliveryResultSchemas()
            XCTAssertEqual(actual, expected)
            await channel.closeAndWait()
        }
        let snapshot = try DirectApprovalListener.requestCapabilities(offered, purpose: .pendingSnapshot,
            enableDeliveryResults: true)
        XCTAssertEqual(snapshot.first?.features, [])
    }

    func testPhoneRepairNoticeRequiresRootAndMatchingLiveCapabilities() async throws {
        let scope = try Self.scope()
        let plain = [try Self.capability()]
        let advertisedByRoot = [try Self.capability(features: [PhoneRepairNoticeFrame.capability])]
        let offered = try DirectApprovalListener.requestCapabilities(advertisedByRoot, purpose: .approvals,
            enableDeliveryResults: true, enablePhoneRepairNotices: true)
        let withoutRoot = try DirectApprovalListener.requestCapabilities(plain, purpose: .approvals,
            enableDeliveryResults: true, enablePhoneRepairNotices: true)
        let snapshot = try DirectApprovalListener.requestCapabilities(advertisedByRoot, purpose: .pendingSnapshot,
            enableDeliveryResults: true, enablePhoneRepairNotices: true)
        XCTAssertEqual(snapshot.first?.features, [])
        for (purpose, local, remote, expected) in [
            (EnrolledChannelPurpose.approvals, offered, advertisedByRoot, true),
            (.approvals, offered, plain, false),
            (.approvals, withoutRoot, advertisedByRoot, false),
            (.pendingSnapshot, offered, advertisedByRoot, false),
        ] {
            let phone = try Phone(scope: scope, requests: remote)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: local,
                auditVersions: [], maximumPayloadBytes: 4096, purpose: purpose)
            let actual = try await channel.supportsPhoneRepairNotices()
            XCTAssertEqual(actual, expected)
            await channel.closeAndWait()
        }
    }

    func testLivePhoneRepairNoticeDoesNotEnterRequestExchange() async throws {
        let id = Self.id(8)
        let root = P256.Signing.PrivateKey(), decision = P256.Signing.PrivateKey()
        let frame = try Self.frame(8, signingKey: root).0
        let pending = try Self.status(frame, signingKey: root)
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:],
            features: [PhoneRepairNoticeFrame.capability], exchangeSupported: true, statuses: [id: pending])
        let requests = try DirectApprovalListener.requestCapabilities(peer.requests, purpose: .approvals,
            enableDeliveryResults: true, enablePhoneRepairNotices: true)
        let phone = try Phone(scope: peer.scope, requests: requests, persistent: true)
        let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: peer.scope, requests: requests,
            auditVersions: [], maximumPayloadBytes: peer.maximumPayloadBytes)
        let encoded = try PhoneRepairNoticeFrame(scope: peer.scope, reason: .legacyPolicy,
            signature: decision.signature(for: PhoneRepairNoticeFrame.signingInput(scope: peer.scope, reason: .legacyPolicy))
                .rawRepresentation).encode()
        let loop = Task { try await factory.run(peer, channel) }
        defer { loop.cancel(); channel.close() }
        try await phone.submit(encoded)
        try await phone.submit(RequestStatusQuery(requestID: id).encode())
        await wait(phone, 1)
        let payloads = await phone.payloads
        XCTAssertEqual(payloads, [pending])
        XCTAssertEqual(driver.repairNotices, [encoded])
        XCTAssertEqual(driver.exchangeQueries.count, 1)
        XCTAssertNil(driver.exchangeQueries.first?.decisionFrame)
        await phone.close(); try await loop.value; await service.close()
    }

    func testLiveChannelRoutesExactDecisionAndReturnsSignedRootOutcome() async throws {
        let key = P256.Signing.PrivateKey(), phoneKey = P256.Signing.PrivateKey()
        let frame = try Self.frame(8, signingKey: key).0
        let pending = try Self.status(frame, signingKey: key), accepted = try Self.status(frame, phase: .authorized, revision: 2, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame],
            exchangeSupported: true, statuses: [Self.id(8): pending], decisions: [Self.id(8): accepted])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        await wait(phone, 2)
        let decision = try Self.decision(frame, signingKey: phoneKey)
        try await phone.submit(decision); await wait(phone, 3)
        let output = await phone.payloads
        XCTAssertEqual(output, [frame, pending, accepted])
        XCTAssertEqual(driver.exchangeQueries.compactMap(\.decisionFrame), [decision])
        let message = try ApprovalMessage.decode(output.last!, maximumBodyBytes: 3968)
        let limits = try CBORLimits(maxBytes: 4096, maxDepth: 12, maxItems: 256)
        XCTAssertTrue(try ApprovalSignature.verify(signature: message.signature, publicKey: key.publicKey.x963Representation,
            wireVersion: 1, messageType: .status, purpose: .status, canonicalPayload: message.body, payloadLimits: limits, inputLimits: limits))
        await phone.close(); try await loop.value; await service.close()
    }

    func testLiveRefusalUsesTheDecisionEnvelopeAndKeepsStatusExchangeOpen() async throws {
        let authority = P256.Signing.PrivateKey(), phoneKey = P256.Signing.PrivateKey()
        let id = Self.id(8)
        let frame = try Self.frame(8, signingKey: authority).0
        let pending = try Self.status(frame, signingKey: authority)
        let (service, _, driver, factory, peer) = try await setup(ids: [id], frames: [id: frame],
            exchangeSupported: true, statuses: [id: pending])
        let requests = try DirectApprovalListener.requestCapabilities(peer.requests, purpose: .approvals,
            enableDeliveryResults: false, enableDecisionRefusals: true)
        let phone = try Phone(scope: peer.scope, requests: requests, persistent: true)
        let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: peer.scope, requests: requests,
            auditVersions: [], maximumPayloadBytes: peer.maximumPayloadBytes)
        let negotiated = try await channel.negotiated()
        let attempt = try DecisionRefusalFrame.Attempt(sessionID: negotiated.sessionID, sequence: 0)
        let decision = try Self.decision(frame, signingKey: phoneKey)
        let message = try ApprovalMessage.decode(decision, maximumBodyBytes: 3968)
        let claim = try DecisionPayload.decode(message.body, limits: .init(maxBytes: 3968, maxDepth: 4, maxItems: 64))
        let payload = try DecisionRefusalFrame.Payload(scope: peer.scope, attempt: attempt, requestID: id,
            requestDigest: claim.requestDigest, decisionFrameDigest: Data(SHA256.hash(data: decision)), reason: .actionUnavailable)
        let refusal = try DecisionRefusalFrame(payload: payload, signature: authority.signature(for: payload.signingInput()).rawRepresentation)
        let bytes = try refusal.encode()
        driver.setDecisionRefusal(id, bytes)
        let loop = Task { try await factory.run(peer, channel) }
        await wait(phone, 2)
        try await phone.submit(decision); await wait(phone, 3)
        try await phone.submit(RequestStatusQuery(requestID: id).encode()); await wait(phone, 4)
        let output = await phone.payloads
        XCTAssertEqual(output, [frame, pending, bytes, pending])
        let query = try XCTUnwrap(driver.exchangeQueries.first { $0.decisionFrame != nil })
        XCTAssertEqual(query.decisionFrame, decision)
        XCTAssertEqual(query.refusalAttempt, attempt)
        XCTAssertTrue(try DecisionRefusalFrame.decode(output[2]).verify(authorityPublicKey: authority.publicKey.x963Representation))
        await phone.close(); try await loop.value; await service.close()
    }

    func testReconnectQueryReturnsTerminalStateAbsentFromDiscovery() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0
        let expired = try Self.status(frame, phase: .expired, revision: 2, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true, statuses: [Self.id(8): expired])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.discovered], timeout: 3)
        try await phone.submit(RequestStatusQuery(requestID: Self.id(8)).encode()); await wait(phone, 1)
        let output = await phone.payloads; XCTAssertEqual(output, [expired]); XCTAssertTrue(driver.frameIDs.isEmpty)
        XCTAssertEqual(driver.exchangeQueries.count, 1); XCTAssertNil(driver.exchangeQueries.first?.decisionFrame)
        await phone.close(); try await loop.value; await service.close()
    }

    func testAbsentQueryEmitsNoUnsignedOutcomeAndLeavesChannelUsable() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0
        let terminal = try Self.status(frame, phase: .expired, revision: 2, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true, statuses: [Self.id(8): terminal])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        try await phone.submit(RequestStatusQuery(requestID: Self.id(9)).encode())
        try await phone.submit(RequestStatusQuery(requestID: Self.id(8)).encode())
        await wait(phone, 1)
        let output = await phone.payloads; XCTAssertEqual(output, [terminal])
        XCTAssertEqual(driver.exchangeQueries.map(\.requestID), [Self.id(9), Self.id(8)])
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        await phone.close(); try await loop.value; await service.close()
    }

    func testPeriodicRefreshFindsNewRequestsAndPreservesCapacityRetry() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0, status = try Self.status(frame, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [Self.id(8): frame], exchangeSupported: true,
            statuses: [Self.id(8): status], refreshMilliseconds: 25)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.discovered], timeout: 3)
        driver.setPending([Self.id(8)])
        await wait(phone, 4)
        let output = await phone.payloads
        XCTAssertEqual(Array(output.prefix(4)), [frame, status, frame, status])
        XCTAssertGreaterThanOrEqual(driver.discoveryCount, 3)
        await phone.close(); try await loop.value; await service.close()
    }

    func testOtherPhoneOutcomeAndExpiryReachRetainedOwnersWithoutNewCaptures() async throws {
        for phase: RequestPhase in [.expired, .succeeded] {
            let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0
            let pending = try Self.status(frame, signingKey: key), terminal = try Self.status(frame, phase: phase, revision: 2, signingKey: key)
            let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], exchangeSupported: true,
                statuses: [Self.id(8): pending], refreshMilliseconds: 25)
            let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
            let loop = Task { try await factory.run(peer, channel) }
            await wait(phone, 2); driver.setStatus(Self.id(8), terminal)
            await wait(phone, 3)
            let output = await phone.payloads; XCTAssertEqual(output.last, terminal)
            await phone.close(); try await loop.value; await service.close()
        }
    }

    func testReadOnlyQueriesUseBoundedBackpressureWithoutDroppingFrames() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0
        let terminal = try Self.status(frame, phase: .expired, revision: 2, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true, statuses: [Self.id(8): terminal])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        let query = try RequestStatusQuery(requestID: Self.id(8)).encode()
        for _ in 0..<100 { try await phone.submit(query) }
        await wait(phone, 100)
        let output = await phone.payloads
        XCTAssertEqual(output, Array(repeating: terminal, count: 100)); XCTAssertEqual(driver.exchangeQueries.count, 100)
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        await phone.close(); try await loop.value; await service.close()
    }

    func testMalformedOrWrongScopeInboundFrameClosesBeforeRootExchange() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0
        let malformed = try DeterministicCBOR.encode(.map([0: .unsigned(2), 1: .text("request-state"), 2: .bytes(Self.id(8))]),
            limits: CBORLimits(maxBytes: 64, maxDepth: 1, maxItems: 7))
        for input in [malformed, frame, try Self.decision(frame, phone: 7, signingKey: key)] {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true)
            let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
            let loop = Task { try await factory.run(peer, channel) }
            try await phone.submit(input)
            do { try await loop.value; XCTFail("Invalid input accepted") } catch { }
            XCTAssertTrue(driver.exchangeQueries.isEmpty)
            let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }

    func testOversizedInboundHeaderClosesBeforeReadingItsBody() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], maximum: 32768, exchangeSupported: true)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, maximum: 32768, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }; await phone.oversizedHeader()
        do { try await loop.value; XCTFail("Oversized input accepted") } catch { }
        XCTAssertTrue(driver.exchangeQueries.isEmpty)
        await service.close()
    }

    func testLiveLoopCancellationClosesBlockedReader() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.discovered], timeout: 3); loop.cancel()
        do { try await loop.value; XCTFail("Cancelled loop stayed active") } catch { }
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }

    func testStatusWriteTimeoutDoesNotRetryIncomingDecision() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0, status = try Self.status(frame, phase: .authorized, signingKey: key)
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], exchangeSupported: true, decisions: [Self.id(8): status])
        let session = try await host.admit(peer, generation: factory.generation)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, holdWrite: true, persistent: true), channel = try await connect(phone, peer)
        let decision = try Self.decision(frame, signingKey: key)
        let loop = Task { try await service.runRequestExchange(for: session, over: channel, timeoutMilliseconds: 100) }
        try await phone.submit(decision)
        do { try await loop.value; XCTFail("Blocked status write exceeded deadline") } catch ApprovalChannelError.timedOut { }
        XCTAssertEqual(driver.exchangeQueries.compactMap(\.decisionFrame), [decision])
        await service.close()
    }

    func testLateRootStatusCannotCrossRetiredSession() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8).0, status = try Self.status(frame, signingKey: key)
        let (service, host, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], exchangeSupported: true)
        driver.holdExchange()
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true), channel = try await connect(phone, peer)
        let loop = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.exchanged], timeout: 3)
        try await host.replaceTrust(driver.trust); driver.finishExchange(status)
        do { try await loop.value; XCTFail("Retired session wrote status") } catch { }
        let output = await phone.payloads; XCTAssertEqual(output, [frame])
        await service.close()
    }
    func testPendingSnapshotDeliversCapturesAndRetainedTerminalStatuses() async throws {
        let key = P256.Signing.PrivateKey()
        let first = try Self.frame(8, signingKey: key).0, old = try Self.frame(9, signingKey: key).0
        let firstStatus = try Self.status(first, signingKey: key), terminal = try Self.status(old, phase: .expired, signingKey: key)
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): first],
            exchangeSupported: true, statuses: [Self.id(8): firstStatus, Self.id(9): terminal])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        let query = PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32), maximumFrames: 8,
            maximumBytes: 32_768, retainedRequestIDs: [Self.id(9)])
        try await phone.submit(query.encode()); try await factory.run(peer, channel)
        let output = await phone.payloads, closed = await phone.closed
        var progress = try PendingRequestSnapshotProgress(query: query)
        let frames = try output.compactMap { try progress.accept($0) }
        try progress.requireComplete()
        XCTAssertEqual(frames, [first, firstStatus, terminal]); XCTAssertTrue(closed)
        XCTAssertEqual(driver.exchangeQueries.map(\.requestID), [Self.id(8), Self.id(9)])
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        XCTAssertEqual(driver.discoveryCount, 1)
        await service.close()
    }
    func testPendingSnapshotMissingIndexedCaptureCannotComplete() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:], exchangeSupported: true)
        driver.holdFrame()
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        try await phone.submit(PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32),
            maximumFrames: 8, maximumBytes: 32_768).encode())
        let delivery = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.requested], timeout: 2)
        driver.finishFrame(Data())
        do { try await delivery.value; XCTFail("Missing indexed capture completed") } catch { }
        let output = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(output.isEmpty); XCTAssertTrue(closed); XCTAssertEqual(driver.discoveryCount, 1)
        await service.close()
    }

    func testPendingSnapshotReservesFramingWithoutIncreasingTheRawCaptureLimit() async throws {
        let maximum = 1024
        for oversized in [false, true] {
            let frame = try Self.frame(8, bodyBytes: maximum - ApprovalMessage.overheadBytes + (oversized ? 1 : 0)).0
            let (service, _, _, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame],
                maximum: maximum, exchangeSupported: true)
            let nonce = Data(repeating: 21, count: 32)
            XCTAssertGreaterThan(try PendingRequestSnapshotFrame.item(nonce: nonce, ordinal: 0, frame: frame).encode().count, maximum)
            XCTAssertEqual(peer.channelMaximumPayloadBytes(for: .approvals), maximum)
            let phone = try Phone(scope: peer.scope, requests: peer.requests,
                maximum: peer.channelMaximumPayloadBytes(for: .pendingSnapshot), persistent: true)
            let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
            let query = PendingRequestSnapshotFrame.query(nonce: nonce, maximumFrames: 8, maximumBytes: 32_768)
            try await phone.submit(query.encode())
            if oversized {
                do { try await factory.run(peer, channel); XCTFail("Raw capture limit increased") } catch { }
                let output = await phone.payloads; XCTAssertTrue(output.isEmpty)
            } else {
                try await factory.run(peer, channel)
                var progress = try PendingRequestSnapshotProgress(query: query)
                let output = await phone.payloads, frames = try output.compactMap { try progress.accept($0) }
                try progress.requireComplete(); XCTAssertEqual(frames, [frame])
            }
            await service.close()
        }
    }

    func testPendingSnapshotKeepsTheRawStatusLimit() async throws {
        let key = P256.Signing.PrivateKey(), frame = try Self.frame(8, signingKey: key).0
        let status = try Self.status(frame, signingKey: key)
        let (service, _, _, factory, peer) = try await setup(ids: [], frames: [:], maximum: 256,
            exchangeSupported: true, statuses: [Self.id(8): status])
        let phone = try Phone(scope: peer.scope, requests: peer.requests,
            maximum: peer.channelMaximumPayloadBytes(for: .pendingSnapshot), persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        try await phone.submit(PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32),
            maximumFrames: 8, maximumBytes: 32_768, retainedRequestIDs: [Self.id(8)]).encode())
        do { try await factory.run(peer, channel); XCTFail("Raw status limit increased") } catch { }
        let output = await phone.payloads; XCTAssertTrue(output.isEmpty)
        await service.close()
    }

    func testPendingSnapshotAcceptsTheLargestRetainedQueryWithinItsChannelBudget() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], maximum: 1024, exchangeSupported: true)
        let phone = try Phone(scope: peer.scope, requests: peer.requests,
            maximum: peer.channelMaximumPayloadBytes(for: .pendingSnapshot), persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        let ids = (0..<PendingRequestSnapshotFrame.maximumRetainedRequests).map { index -> Data in
            var value = Data(count: 16); value[14] = UInt8(truncatingIfNeeded: index >> 8)
            value[15] = UInt8(truncatingIfNeeded: index); return value
        }
        let query = PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32),
            maximumFrames: PendingRequestSnapshotFrame.maximumFrames,
            maximumBytes: PendingRequestSnapshotFrame.maximumSnapshotBytes, retainedRequestIDs: ids)
        try await phone.submit(query.encode()); try await factory.run(peer, channel)
        let output = await phone.payloads
        var progress = try PendingRequestSnapshotProgress(query: query)
        for frame in output { _ = try progress.accept(frame) }
        try progress.requireComplete(); XCTAssertEqual(driver.exchangeQueries.count, ids.count)
        XCTAssertTrue(driver.exchangeQueries.allSatisfy { $0.decisionFrame == nil })
        await service.close()
    }

    func testPendingSnapshotEmptySetHasExplicitCompletion() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        let nonce = Data(repeating: 21, count: 32)
        try await phone.submit(PendingRequestSnapshotFrame.query(nonce: nonce, maximumFrames: 1, maximumBytes: 1).encode())
        try await factory.run(peer, channel)
        let output = await phone.payloads
        XCTAssertEqual(output, [try PendingRequestSnapshotFrame.complete(nonce: nonce, frames: 0, bytes: 0).encode()])
        XCTAssertEqual(driver.discoveryCount, 1); XCTAssertTrue(driver.exchangeQueries.isEmpty)
        await service.close()
    }
    func testPendingSnapshotRejectsReplyFramesBeforeDiscovery() async throws {
        let nonce = Data(repeating: 21, count: 32)
        let invalid = [Data([0xa0]), try PendingRequestSnapshotFrame.complete(nonce: nonce, frames: 0, bytes: 0).encode(),
                       try PendingRequestSnapshotFrame.item(nonce: nonce, ordinal: 0, frame: Data([1])).encode()]
        for bytes in invalid {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
            let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
            let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
            try await phone.submit(bytes)
            do { try await factory.run(peer, channel); XCTFail("Invalid snapshot query accepted") } catch { }
            let output = await phone.payloads, closed = await phone.closed
            XCTAssertTrue(output.isEmpty); XCTAssertTrue(closed); XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }
    func testPendingSnapshotLimitsNeverProduceCompletionForPartialData() async throws {
        for itemLimit in [false, true] {
            let key = P256.Signing.PrivateKey()
            let frame = try Self.frame(8, signingKey: key).0
            let status = try Self.status(frame, signingKey: key)
            let (service, _, _, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame],
                exchangeSupported: true, statuses: [Self.id(8): status])
            let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
            let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
            let query = PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32), maximumFrames: itemLimit ? 1 : 8,
                maximumBytes: itemLimit ? 32_768 : 1)
            try await phone.submit(query.encode())
            do { try await factory.run(peer, channel); XCTFail("Snapshot limit ignored") } catch { }
            let output = await phone.payloads
            XCTAssertEqual(output.count, itemLimit ? 1 : 0)
            var progress = try PendingRequestSnapshotProgress(query: query)
            for bytes in output { _ = try progress.accept(bytes) }
            XCTAssertThrowsError(try progress.requireComplete())
            await service.close()
        }
    }
    func testPendingSnapshotWrongPurposeAndScopeCloseBeforeDiscovery() async throws {
        for wrongPurpose in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false)
            let scope = try wrongPurpose ? peer.scope : Self.scope(phone: 5)
            let phone = try Phone(scope: scope, requests: peer.requests, persistent: true)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: peer.requests,
                auditVersions: [], maximumPayloadBytes: 4096, purpose: wrongPurpose ? .approvals : .pendingSnapshot)
            let session = try await host.admit(peer, generation: factory.generation)
            do { try await service.runPendingRequestSnapshot(for: session, over: channel); XCTFail("Unbound snapshot accepted") } catch { }
            let closed = await phone.closed
            XCTAssertTrue(closed); XCTAssertEqual(driver.discoveryCount, 0)
            await service.close()
        }
    }
    func testPendingSnapshotTrustRetirementCannotWriteLateCapture() async throws {
        let frame = try Self.frame(8).0
        let (service, host, driver, factory, peer) = try await setup(ids: [Self.id(8)], frames: [:])
        driver.holdFrame()
        let phone = try Phone(scope: peer.scope, requests: peer.requests, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot)
        try await phone.submit(PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32), maximumFrames: 8, maximumBytes: 32_768).encode())
        let delivery = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.requested], timeout: 2)
        try await host.replaceTrust(driver.trust); driver.finishFrame(frame)
        do { try await delivery.value; XCTFail("Retired snapshot wrote") } catch { }
        let output = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(output.isEmpty); XCTAssertTrue(closed)
        await service.close()
    }
    func testPendingSnapshotBlockedWriteHasDeadline() async throws {
        let frame = try Self.frame(8).0
        let (service, host, _, factory, peer) = try await setup(ids: [Self.id(8)], frames: [Self.id(8): frame], automatic: false)
        let phone = try Phone(scope: peer.scope, requests: peer.requests, holdWrite: true, persistent: true)
        let channel = try await connect(phone, peer, purpose: .pendingSnapshot), session = try await host.admit(peer, generation: factory.generation)
        try await phone.submit(PendingRequestSnapshotFrame.query(nonce: Data(repeating: 21, count: 32), maximumFrames: 8, maximumBytes: 32_768).encode())
        let start = ContinuousClock.now
        do { try await service.runPendingRequestSnapshot(for: session, over: channel, timeoutMilliseconds: 100); XCTFail("Blocked snapshot wrote") } catch { }
        XCTAssertLessThan(start.duration(to: .now), .seconds(2))
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }
}

extension DirectApprovalRequestDeliveryTests {
    private func auditQuery(page: Bool = false) -> PhoneAuditFrame {
        page ? .pageQuery(queryNonce: Self.id(21, 32), epoch: Self.id(7), generation: 8, after: 0) :
            .historyQuery(queryNonce: Self.id(21, 32), epoch: nil, after: nil)
    }
    func testAuditDefaultHandlerReturnsSignedHistoryAndPagesWithoutCommandCapabilities() async throws {
        for page in [false, true] {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], auditVersion: 1, auditOnly: true)
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true, auditVersions: [1])
            let channel = try await connect(phone, peer, purpose: .audit), query = auditQuery(page: page)
            try await phone.submit(query.encode()); try await factory.run(peer, channel)
            let payloads = await phone.payloads; XCTAssertEqual(payloads.count, 1)
            let response = try PhoneAuditFrame.decode(XCTUnwrap(payloads.first))
            try AuthorityPhoneAuditExchange.response(response, to: query, binding: AuthorityPeerBinding(peer: peer, revision: driver.trust.revision))
            let bounds = try AuditReplyLimits.phoneFrame(maximumBytes: 4096)
            switch response {
            case .historyResponse(_, let body, let signature):
                XCTAssertFalse(page)
                XCTAssertTrue(try AuditHistoryStatusSignature.verify(signature: signature, publicKey: driver.auditPublicKey,
                    wireVersion: 1, canonicalPayload: body, payloadLimits: bounds.history, inputLimits: bounds.signing))
            case .pageResponse(_, let body, let signature):
                XCTAssertTrue(page)
                XCTAssertTrue(try AuditBatchSignature.verify(signature: signature, publicKey: driver.auditPublicKey,
                    wireVersion: 1, canonicalPayload: body, payloadLimits: bounds.batch, inputLimits: bounds.signing))
            default: XCTFail("Missing signed audit reply")
            }
            XCTAssertTrue(driver.exchangeQueries.isEmpty); XCTAssertEqual(driver.discoveryCount, 0); XCTAssertEqual(driver.auditCount, 1)
            let closed = await phone.closed; XCTAssertTrue(closed); await service.close()
        }
    }
    func testAuditUnsupportedRootReturnsIncompatibleWithoutApprovalWork() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, auditOnly: true)
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true, auditVersions: [1])
        let channel = try await connect(phone, peer, purpose: .audit), session = try await host.admit(peer, generation: factory.generation)
        let query = auditQuery(); try await phone.submit(query.encode())
        try await service.runPhoneAudit(for: session, over: channel)
        let payloads = await phone.payloads
        guard case .failure(let nonce, .incompatible) = try PhoneAuditFrame.decode(XCTUnwrap(payloads.first)) else {
            await service.close(); return XCTFail("Failure became history")
        }
        XCTAssertEqual(nonce, query.queryNonce); XCTAssertEqual(driver.auditCount, 0); XCTAssertEqual(driver.discoveryCount, 0)
        await service.close()
    }
    func testAuditRejectsWrongPurposeScopeCapabilitiesAndVersionBeforeRootWork() async throws {
        for mismatch in 0..<4 {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, auditVersion: 1, auditOnly: true)
            let scope = try mismatch == 1 ? Self.scope(phone: 5) : peer.scope
            let requests = try mismatch == 2 ? [Self.capability()] : []
            let versions: Set<UInt64> = mismatch == 3 ? [] : [1]
            let phone = try Phone(scope: scope, requests: requests, persistent: true, auditVersions: versions)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: requests,
                auditVersions: versions, maximumPayloadBytes: 4096, purpose: mismatch == 0 ? .approvals : .audit)
            let session = try await host.admit(peer, generation: factory.generation)
            do { try await service.runPhoneAudit(for: session, over: channel); XCTFail("Unbound audit accepted") } catch {}
            XCTAssertEqual(driver.auditCount, 0); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
    func testAuditRejectsMalformedResponseAndOversizedQueriesBeforeRootWork() async throws {
        let invalid = [Data([1]), Data(count: PhoneAuditFrame.maximumQueryBytes + 1),
            try PhoneAuditFrame.failure(queryNonce: Self.id(21, 32), reason: .unavailable).encode()]
        for bytes in invalid {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], auditVersion: 1, auditOnly: true)
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true, auditVersions: [1])
            let channel = try await connect(phone, peer, purpose: .audit); try await phone.submit(bytes)
            do { try await factory.run(peer, channel); XCTFail("Invalid query accepted") } catch {}
            XCTAssertEqual(driver.auditCount, 0); let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty)
            await service.close()
        }
    }
    func testAuditRetiredTrustWithholdsTheLateRootReplyWithoutReplay() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], auditVersion: 1, auditOnly: true)
        driver.holdAudit()
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true, auditVersions: [1])
        let channel = try await connect(phone, peer, purpose: .audit); try await phone.submit(auditQuery().encode())
        let operation = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.auditRequested], timeout: 2)
        try await host.replaceTrust(driver.trust); driver.finishAudit()
        do { try await operation.value; XCTFail("Retired evidence published") } catch {}
        let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty); XCTAssertEqual(driver.auditCount, 1)
        await service.close()
    }
    func testAuditFailedAndBlockedWritesCloseWithoutRepeatingRootWork() async throws {
        for blocked in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, auditVersion: 1, auditOnly: true)
            let phone = try Phone(scope: peer.scope, requests: [], failWrite: !blocked, holdWrite: blocked, persistent: true, auditVersions: [1])
            let channel = try await connect(phone, peer, purpose: .audit), session = try await host.admit(peer, generation: factory.generation)
            try await phone.submit(auditQuery().encode())
            do { try await service.runPhoneAudit(for: session, over: channel, timeoutMilliseconds: 100); XCTFail("Failed write accepted") } catch {}
            XCTAssertEqual(driver.auditCount, 1); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
}



extension DirectApprovalRequestDeliveryTests {
    /// The largest route: it does not fit into the approval limit of this phone.
    fileprivate static func relayRoute(_ correlation: Data, _ peer: DirectApprovalPeer) throws -> PhoneRelayFrame {
        .route(correlationID: correlation, route: try .init(address: "https://relay.example.com", mac: Data(repeating: 3, count: 32),
            phone: PushRelayJournal.handle(phoneID: peer.scope.phoneID, enrollmentEpoch: peer.scope.enrollmentEpoch),
            headers: (0..<4).map { try .init(name: "X-\($0)", value: String(repeating: "v", count: 1024)) }, state: .waiting))
    }
    private var relayRequest: PhoneRelayFrame { .allow(correlationID: Self.id(21), secretHash: Data(repeating: 40, count: 32)) }

    func testAPhoneGetsTheWayToTheRelayOverItsOwnChannel() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
        driver.relayAnswer.withLock { $0 = { answer, reply in reply(answer) } }
        let phone = try Phone(scope: peer.scope, requests: [], maximum: PhoneRelayFrame.maximumBytes, persistent: true), channel = try await connect(phone, peer, purpose: .relay)
        try await phone.submit(relayRequest.encode())
        try await factory.run(peer, channel)
        let payloads = await phone.payloads
        XCTAssertEqual(try payloads.map(PhoneRelayFrame.decode), [try Self.relayRoute(Self.id(21), peer)])
        XCTAssertEqual(driver.relayHashes.withLock { $0 }, [Data(repeating: 40, count: 32)])
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }

    func testAPhoneLearnsWhyItGetsNoWayToTheRelay() async throws {
        for failure in [PhoneRelayFailure.incompatible, .unavailable] {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
            if failure == .unavailable { driver.relayAnswer.withLock { $0 = { _, reply in reply(.failed) } } }
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .relay)
            try await phone.submit(relayRequest.encode())
            try await factory.run(peer, channel)
            let payloads = await phone.payloads
            XCTAssertEqual(try payloads.map(PhoneRelayFrame.decode), [.failure(correlationID: Self.id(21), failure: failure)])
            await service.close()
        }
    }

    func testAWrongQuestionAboutTheRelayDoesNotReachRoot() async throws {
        for bytes in [Data([1]), try PhoneRelayFrame.off(correlationID: Self.id(21)).encode()] {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:])
            driver.relayAnswer.withLock { $0 = { answer, reply in reply(answer) } }
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .relay)
            try await phone.submit(bytes)
            do { try await factory.run(peer, channel); XCTFail("Accepted a wrong question") } catch { }
            XCTAssertEqual(driver.relayHashes.withLock { $0 }, []); let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty)
            await service.close()
        }
    }

    func testAPhoneThatIsNoLongerTrustedGetsNoLateRelayAnswer() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:])
        let asked = expectation(description: "Root was asked"), late = Mutex<(@Sendable () -> Void)?>(nil)
        driver.relayAnswer.withLock { $0 = { answer, reply in late.withLock { $0 = { reply(answer) } }; asked.fulfill() } }
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .relay)
        try await phone.submit(relayRequest.encode())
        let operation = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [asked], timeout: 5)
        try await host.replaceTrust(driver.trust); late.withLock { $0 }?()
        do { try await operation.value; XCTFail("Sent the relay headers to an old session") } catch { }
        let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty)
        await service.close()
    }

    func testRoutingDefaultHandlerCarriesSignedStatusWithoutCommandCapabilities() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], routingVersion: 1, routingOnly: true)
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
        let channel = try await connect(phone, peer, purpose: .routing)
        let query = PhoneRoutingFrame.status(queryNonce: Data(repeating: 21, count: 32))
        try await phone.submit(query.encode())
        try await factory.run(peer, channel)
        let payloads = await phone.payloads; XCTAssertEqual(payloads.count, 1)
        guard case .response(let nonce, let body, let signature) = try PhoneRoutingFrame.decode(XCTUnwrap(payloads.first)) else {
            await service.close(); return XCTFail("Missing signed routing status")
        }
        XCTAssertEqual(nonce, query.queryNonce)
        XCTAssertTrue(try RoutingStatusSignature.verify(signature: signature, publicKey: driver.routingPublicKey,
            wireVersion: 1, canonicalPayload: body, inputLimits: .init(maxBytes: 3200, maxDepth: 2, maxItems: 16)))
        let status = try RoutingStatusResponse.decode(body)
        XCTAssertEqual(status.state.mode, .present); XCTAssertEqual(status.state.revision, 3)
        XCTAssertTrue(driver.exchangeQueries.isEmpty); XCTAssertEqual(driver.discoveryCount, 0); XCTAssertEqual(driver.routingCount, 1)
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }
    func testRoutingUnsupportedRootReturnsOnlyIncompatibleWithoutApprovalWork() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false)
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
        let channel = try await connect(phone, peer, purpose: .routing), session = try await host.admit(peer, generation: factory.generation)
        let query = PhoneRoutingFrame.status(queryNonce: Data(repeating: 21, count: 32)); try await phone.submit(query.encode())
        try await service.runPhoneRouting(for: session, over: channel)
        let payloads = await phone.payloads
        guard case .failure(let nonce, .incompatible) = try PhoneRoutingFrame.decode(XCTUnwrap(payloads.first)) else {
            await service.close(); return XCTFail("Unsupported routing became status")
        }
        XCTAssertEqual(nonce, query.queryNonce); XCTAssertEqual(driver.routingCount, 0); XCTAssertEqual(driver.discoveryCount, 0)
        await service.close()
    }
    func testRoutingRejectsWrongPurposeScopeAndApprovalCapabilitiesBeforeRootWork() async throws {
        for mismatch in 0..<3 {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, routingVersion: 1)
            let scope = try mismatch == 1 ? Self.scope(phone: 5) : peer.scope
            let requests = mismatch == 2 ? peer.requests : []
            let phone = try Phone(scope: scope, requests: requests, persistent: true)
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: requests,
                auditVersions: [], maximumPayloadBytes: 4096, purpose: mismatch == 0 ? .approvals : .routing)
            let session = try await host.admit(peer, generation: factory.generation)
            do { try await service.runPhoneRouting(for: session, over: channel); XCTFail("Unbound routing accepted") } catch {}
            XCTAssertEqual(driver.routingCount, 0); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
    func testRoutingRejectsMalformedAndResponseRoleBeforeRootWork() async throws {
        let bad = [Data([1]), try PhoneRoutingFrame.failure(queryNonce: Data(repeating: 21, count: 32), reason: .unavailable).encode()]
        for bytes in bad {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], routingVersion: 1)
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .routing)
            try await phone.submit(bytes)
            do { try await factory.run(peer, channel); XCTFail("Invalid routing accepted") } catch {}
            XCTAssertEqual(driver.routingCount, 0); let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty)
            await service.close()
        }
    }
    func testRoutingTrustRetirementWithholdsLateRootStatusWithoutReplay() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], routingVersion: 1)
        driver.holdRouting()
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .routing)
        try await phone.submit(PhoneRoutingFrame.status(queryNonce: Data(repeating: 21, count: 32)).encode())
        let operation = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.routingRequested], timeout: 2)
        try await host.replaceTrust(driver.trust); driver.finishRouting()
        do { try await operation.value; XCTFail("Retired routing status published") } catch {}
        let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty); XCTAssertEqual(driver.routingCount, 1)
        await service.close()
    }
    func testRoutingBlockedOrFailedWriteDoesNotReplayRootOperation() async throws {
        for blocked in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, routingVersion: 1)
            let phone = try Phone(scope: peer.scope, requests: [], failWrite: !blocked, holdWrite: blocked, persistent: true)
            let channel = try await connect(phone, peer, purpose: .routing), session = try await host.admit(peer, generation: factory.generation)
            try await phone.submit(PhoneRoutingFrame.status(queryNonce: Data(repeating: 21, count: 32)).encode())
            do { try await service.runPhoneRouting(for: session, over: channel, timeoutMilliseconds: 100); XCTFail("Failed write accepted") } catch {}
            XCTAssertEqual(driver.routingCount, 1); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
}

extension DirectApprovalRequestDeliveryTests {
    func testUpdateSchedulingDefaultHandlerCarriesSignedStatusWithoutCommandCapabilities() async throws {
        let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], updateSchedulingVersion: 1, updateSchedulingOnly: true)
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
        let channel = try await connect(phone, peer, purpose: .updateScheduling)
        let query = PhoneUpdateSchedulingFrame.status(queryNonce: Data(repeating: 21, count: 32))
        try await phone.submit(query.encode())
        try await factory.run(peer, channel)
        let payloads = await phone.payloads; XCTAssertEqual(payloads.count, 1)
        guard case .stateResponse(let nonce, let body, let signature) = try PhoneUpdateSchedulingFrame.decode(XCTUnwrap(payloads.first)) else {
            await service.close(); return XCTFail("Missing signed updateScheduling status")
        }
        XCTAssertEqual(nonce, query.queryNonce)
        XCTAssertTrue(try UpdateSchedulingStatusSignature.verify(signature: signature, authorityPublicKey: driver.updateSchedulingPublicKey,
            wireVersion: 1, canonicalPayload: body, inputLimits: .init(maxBytes: 3200, maxDepth: 2, maxItems: 16)))
        let status = try UpdateSchedulingStatusResponse.decode(body)
        XCTAssertEqual(status.generation, 1); XCTAssertEqual(status.revision, 0); XCTAssertNil(status.requestedAction); XCTAssertNil(status.controlDigest)
        XCTAssertTrue(driver.exchangeQueries.isEmpty); XCTAssertEqual(driver.discoveryCount, 0); XCTAssertEqual(driver.updateSchedulingCount, 1)
        let closed = await phone.closed; XCTAssertTrue(closed)
        await service.close()
    }
    func testUpdateSchedulingUnsupportedRootReturnsOnlyIncompatibleWithoutApprovalWork() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false)
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true)
        let channel = try await connect(phone, peer, purpose: .updateScheduling), session = try await host.admit(peer, generation: factory.generation)
        let query = PhoneUpdateSchedulingFrame.status(queryNonce: Data(repeating: 21, count: 32)); try await phone.submit(query.encode())
        try await service.runPhoneUpdateScheduling(for: session, over: channel)
        let payloads = await phone.payloads
        guard case .failure(let nonce, .incompatible) = try PhoneUpdateSchedulingFrame.decode(XCTUnwrap(payloads.first)) else {
            await service.close(); return XCTFail("Unsupported updateScheduling became status")
        }
        XCTAssertEqual(nonce, query.queryNonce); XCTAssertEqual(driver.updateSchedulingCount, 0); XCTAssertEqual(driver.discoveryCount, 0)
        await service.close()
    }
    func testUpdateSchedulingRejectsWrongPurposeScopeAndApprovalCapabilitiesBeforeRootWork() async throws {
        for mismatch in 0..<4 {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, updateSchedulingVersion: 1)
            let scope = try mismatch == 1 ? Self.scope(phone: 5) : peer.scope
            let requests = mismatch == 2 ? peer.requests : []
            let phone = try Phone(scope: scope, requests: requests, persistent: true, auditVersions: mismatch == 3 ? [1] : [])
            let channel = try await NegotiatedNetworkChannel.accept(stream: phone, scope: scope, requests: requests,
                auditVersions: mismatch == 3 ? [1] : [], maximumPayloadBytes: 4096, purpose: mismatch == 0 ? .approvals : .updateScheduling)
            let session = try await host.admit(peer, generation: factory.generation)
            do { try await service.runPhoneUpdateScheduling(for: session, over: channel); XCTFail("Unbound updateScheduling accepted") } catch {}
            XCTAssertEqual(driver.updateSchedulingCount, 0); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
    func testUpdateSchedulingRejectsMalformedAndResponseRoleBeforeRootWork() async throws {
        let bad = [Data([1]), try PhoneUpdateSchedulingFrame.failure(queryNonce: Data(repeating: 21, count: 32), reason: .unavailable).encode()]
        for bytes in bad {
            let (service, _, driver, factory, peer) = try await setup(ids: [], frames: [:], updateSchedulingVersion: 1)
            let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .updateScheduling)
            try await phone.submit(bytes)
            do { try await factory.run(peer, channel); XCTFail("Invalid updateScheduling accepted") } catch {}
            XCTAssertEqual(driver.updateSchedulingCount, 0); let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty)
            await service.close()
        }
    }
    func testUpdateSchedulingTrustRetirementWithholdsLateRootStatusWithoutReplay() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], updateSchedulingVersion: 1)
        driver.holdUpdateScheduling()
        let phone = try Phone(scope: peer.scope, requests: [], persistent: true), channel = try await connect(phone, peer, purpose: .updateScheduling)
        try await phone.submit(PhoneUpdateSchedulingFrame.status(queryNonce: Data(repeating: 21, count: 32)).encode())
        let operation = Task { try await factory.run(peer, channel) }
        await fulfillment(of: [driver.updateSchedulingRequested], timeout: 2)
        try await host.replaceTrust(driver.trust); driver.finishUpdateScheduling()
        do { try await operation.value; XCTFail("Retired updateScheduling status published") } catch {}
        let payloads = await phone.payloads; XCTAssertTrue(payloads.isEmpty); XCTAssertEqual(driver.updateSchedulingCount, 1)
        await service.close()
    }
    func testUpdateSchedulingBlockedOrFailedWriteDoesNotReplayRootOperation() async throws {
        for blocked in [false, true] {
            let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, updateSchedulingVersion: 1)
            let phone = try Phone(scope: peer.scope, requests: [], failWrite: !blocked, holdWrite: blocked, persistent: true)
            let channel = try await connect(phone, peer, purpose: .updateScheduling), session = try await host.admit(peer, generation: factory.generation)
            try await phone.submit(PhoneUpdateSchedulingFrame.status(queryNonce: Data(repeating: 21, count: 32)).encode())
            do { try await service.runPhoneUpdateScheduling(for: session, over: channel, timeoutMilliseconds: 100); XCTFail("Failed write accepted") } catch {}
            XCTAssertEqual(driver.updateSchedulingCount, 1); let closed = await phone.closed; XCTAssertTrue(closed)
            await service.close()
        }
    }
}


extension DirectApprovalRequestDeliveryTests {
    func testUpdateSchedulingLostWriteDoesNotReplayAnAcceptedControl() async throws {
        let (service, host, driver, factory, peer) = try await setup(ids: [], frames: [:], automatic: false, updateSchedulingVersion: 1)
        let scope = peer.scope
        let control = try UpdateSchedulingControl(macID: scope.macID, accountID: scope.accountID,
            phoneID: scope.phoneID, enrollmentEpoch: scope.enrollmentEpoch, operationID: Self.id(40),
            challenge: Self.id(41, 32), keyID: Self.id(42), updateID: Self.id(31, 32), expectedGeneration: 1,
            expectedRevision: 0, issuedAtUnixMillis: 100, expiresAtUnixMillis: 200, action: .deferUpdate)
        let phone = try Phone(scope: scope, requests: [], failWrite: true, persistent: true)
        let channel = try await connect(phone, peer, purpose: .updateScheduling)
        let session = try await host.admit(peer, generation: factory.generation)
        // The fixture Root checks framing only. Real decision and Root signatures have separate component coverage.
        try await phone.submit(PhoneUpdateSchedulingFrame.apply(queryNonce: Self.id(43, 32),
            canonicalControl: control.encode(limits: .init(maxBytes: 1024, maxDepth: 2, maxItems: 32)), signature: Data(count: 64)).encode())
        do { try await service.runPhoneUpdateScheduling(for: session, over: channel); XCTFail("Lost acknowledgment accepted") } catch {}
        XCTAssertEqual(driver.updateSchedulingCount, 1)
        let payloads = await phone.payloads, closed = await phone.closed
        XCTAssertTrue(payloads.isEmpty); XCTAssertTrue(closed)
        await service.close()
    }
}
