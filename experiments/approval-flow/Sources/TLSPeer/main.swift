import CryptoKit
import Darwin
import Foundation
import Network
import Security
@testable import RemozioCore
import RemozioProtocol

// Synthetic loopback fixtures only. Never package this executable with the app.
enum ProbeError: Error { case invalidInput, identityImport(OSStatus) }
struct Setup: Decodable { let peerPublicKey: String; let negotiate: Bool?; let commandMessages: Bool?; let commandCapture: String?; let repairNotices: Bool?; let secondPeerPublicKey: String?; let maximumConnections: Int?; let pairing: Bool?; let rePair: Bool?; let pairingV2: Bool?; let decisionProof: Bool?; let legacyCommit: Bool?; let dropRePairReceipt: Bool?; let holdPairingStage: Bool?; let receiptRecovery: Bool?; let pushRegistration: Bool?; let pushRecovery: Bool?; let recoverySupported: Bool?; let maximumPayloadBytes: Int?; let routing: Bool?; let routingSupported: Bool?; let audit: Bool?; let auditSupported: Bool?; let decisionPublicKey: String?; let biometricPublicKey: String? }

private actor SyntheticPairingReceipt {
    private var committed: (setupID: Data, signature: Data)?

    func commit(setupID: Data, signature: Data) throws {
        guard committed == nil else { throw ProbeError.invalidInput }
        committed = (setupID, signature)
    }

    func recover(setupID: Data) -> Data? {
        guard let committed, committed.setupID == setupID else { return nil }
        return committed.signature
    }
}

func emit(_ fields: [String: Int]) {
    guard let data = try? JSONSerialization.data(withJSONObject: fields) else { exit(1) }
    FileHandle.standardOutput.write(data + Data([10]))
}

final class Probe: @unchecked Sendable {
    let queue = DispatchQueue(label: "dev.remozio.experiment.tls")
    let listener: NWListener
    var connections: [UUID: NetworkByteChannel] = [:]

    init(identity: SecIdentity, peerPublicKey: Data) throws {
        let peer = try PinnedTLSPeer(subjectPublicKeyInfo: peerPublicKey)
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        guard let local = sec_identity_create(identity) else { throw ProbeError.invalidInput }
        sec_protocol_options_set_local_identity(options, local)
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_max_tls_protocol_version(options, .TLSv13)
        sec_protocol_options_set_peer_authentication_required(options, true)
        sec_protocol_options_set_tls_resumption_enabled(options, false)
        sec_protocol_options_set_tls_tickets_enabled(options, false)
        sec_protocol_options_add_tls_application_protocol(options, "remozio-experiment/1")
        sec_protocol_options_set_verify_block(options, { metadata, _, complete in
            var leaf: SecCertificate?
            let accessible = sec_protocol_metadata_access_peer_certificate_chain(metadata) { certificate in
                if leaf == nil { leaf = sec_certificate_copy_ref(certificate).takeRetainedValue() }
            }
            guard accessible, let leaf else { complete(false); return }
            complete(peer.accepts(certificate: SecCertificateCopyData(leaf) as Data))
        }, queue)
        let parameters = NWParameters(tls: tls, tcp: NWProtocolTCP.Options())
        parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(.loopback), port: .any)
        listener = try NWListener(using: parameters)
    }

    func start() {
        listener.stateUpdateHandler = { [self] state in
            switch state {
            case .ready:
                guard let port = listener.port else { exit(1) }
                emit(["port": Int(port.rawValue)])
            case .failed: exit(1)
            default: break
            }
        }
        listener.newConnectionHandler = { [self] connection in
            guard connections.count < 8 else { connection.cancel(); return }
            let id = UUID()
            let channel = NetworkByteChannel(connection: connection) { connection in
                guard let tls = connection.metadata(definition: NWProtocolTLS.definition) as? NWProtocolTLS.Metadata,
                      let name = sec_protocol_metadata_copy_negotiated_protocol(tls.securityProtocolMetadata) else { return false }
                defer { free(UnsafeMutableRawPointer(mutating: name)) }
                return String(cString: name) == "remozio-experiment/1"
                    && sec_protocol_metadata_get_negotiated_tls_protocol_version(tls.securityProtocolMetadata) == .TLSv13
                    && !sec_protocol_metadata_get_early_data_accepted(tls.securityProtocolMetadata)
            }
            connections[id] = channel
            Task {
                do {
                    try await channel.start(timeoutMilliseconds: 10_000)
                    try await echoFrame(channel)
                } catch { }
                await channel.close()
                queue.async { self.connections.removeValue(forKey: id) }
            }
            queue.asyncAfter(deadline: .now() + 10) { Task { await channel.close() } }

        }
        listener.start(queue: queue)
    }

    func echoFrame(_ channel: NetworkByteChannel) async throws {
        var frame = Data()
        while frame.count < 4 {
            guard let chunk = try await channel.receive() else { throw ProbeError.invalidInput }
            frame.append(chunk)
        }
        let length = frame.prefix(4).reduce(0) { ($0 << 8) | Int($1) }
        guard length <= 65_536 else { throw ProbeError.invalidInput }
        while frame.count < length + 4 {
            guard let chunk = try await channel.receive() else { throw ProbeError.invalidInput }
            frame.append(chunk)
        }
        guard frame.count == length + 4 else { throw ProbeError.invalidInput }
        var offset = 0
        while offset < frame.count {
            let end = min(frame.count, offset + NetworkByteChannel.maximumChunkBytes)
            try await channel.send(Data(frame[offset..<end]))
            offset = end
        }
    }

}

#if !DEBUG
fatalError("The TLS experiment is available only in debug builds.")
#else
guard getuid() != 0, CommandLine.arguments.count == 2 else { fatalError("Run the synthetic TLS peer as an ordinary user.") }
var encodedSetup = Data()
while true {
    let byte = getchar()
    guard byte != EOF else { throw ProbeError.invalidInput }
    if byte == 10 { break }
    guard encodedSetup.count < 16_384 else { throw ProbeError.invalidInput }
    encodedSetup.append(UInt8(byte))
}
let setup = try JSONDecoder().decode(Setup.self, from: encodedSetup)
guard let peer = Data(base64Encoded: setup.peerPublicKey), !peer.isEmpty, peer.count <= 8_192 else { throw ProbeError.invalidInput }
let identityData = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
guard identityData.count <= 65_536 else { throw ProbeError.invalidInput }
var imported: CFArray?
let result = SecPKCS12Import(identityData as CFData, [kSecImportExportPassphrase: "synthetic-only", kSecImportToMemoryOnly: true] as CFDictionary, &imported)
guard result == errSecSuccess else { throw ProbeError.identityImport(result) }
guard let items = imported as? [[String: Any]], let value = items.first?[kSecImportItemIdentity as String] else { throw ProbeError.invalidInput }
let identity = value as! SecIdentity
@Sendable func pairingRandom(_ count: Int) throws -> Data {
    var result = Data(count: count)
    guard result.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, count, $0.baseAddress!) }) == errSecSuccess else {
        throw ProbeError.invalidInput
    }
    return result
}
if setup.pairingV2 == true || setup.decisionProof == true {
    try runDecisionPairingFixture(identity: identity, peer: peer,
        directory: URL(fileURLWithPath: CommandLine.arguments[1]).deletingLastPathComponent().path,
        rePair: setup.rePair == true, requiresDecisionProof: setup.decisionProof == true, legacyCommit: setup.legacyCommit == true)
}
if setup.pairing == true {
    // This fixture signs a synthetic receipt. It has no Root journal, enrollment, hardware key or administrator consent.
    var certificate: SecCertificate?
    guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
          let key = SecCertificateCopyKey(certificate), let transport = SecKeyCopyExternalRepresentation(key, nil) as Data? else {
        throw ProbeError.invalidInput
    }
    let authority = P256.Signing.PrivateKey()
    let invitation = try PairingInvitation(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16),
        label: "Synthetic pairing fixture", authorityPublicKey: authority.publicKey.x963Representation,
        transportPublicKey: transport, minimumEnvelopeVersion: 1)
    let rePair = try setup.rePair == true ? RePairInvitation(invitation: invitation,
        predecessor: PairingReplacement(phoneID: Data(repeating: 3, count: 16), epoch: Data(repeating: 10, count: 16))) : nil
    let invitationText = try rePair?.exportText() ?? invitation.exportText()
    let recovery = SyntheticPairingReceipt()
    let receiptListener: DirectApprovalListener?
    if setup.dropRePairReceipt == true {
        guard let rePair else { throw ProbeError.invalidInput }
        let scope = try ChannelScope(macID: invitation.macID, accountID: invitation.accountID,
            phoneID: rePair.predecessor.phoneID, enrollmentEpoch: Data(repeating: 4, count: 16))
        let enrolled = try DirectApprovalPeer(scope: scope, transportPublicKey: peer,
            requests: [], auditVersions: [], maximumPayloadBytes: PairingReceiptFrame.maximumBytes)
        receiptListener = try DirectApprovalListener(identity: identity, peers: [enrolled], binding: .loopback,
            maximumConnections: 2, timeoutMilliseconds: 4000, event: { event in
                switch event {
                case .ready(let port): emit(["receiptPort": Int(port)])
                case .failed: exit(1)
                case .stopped: break
                }
            }, handler: { _, channel in
                guard channel.purpose == .pairingReceipt,
                      let payload = try await channel.receive(maximumBytes: PairingReceiptFrame.maximumBytes),
                      case .query(let setupID) = try PairingReceiptFrame.decode(payload) else { throw ProbeError.invalidInput }
                let signature = await recovery.recover(setupID: setupID)
                try await channel.send(PairingReceiptFrame.response(setupID: setupID, signature: signature).encode())
            })
    } else {
        receiptListener = nil
    }
    let pairing = try PairingSetupListener(identity: identity, invitation: invitation, binding: .loopback,
        maximumConnections: setup.maximumConnections ?? 2, handshakeTimeoutMilliseconds: 4000,
        setupTimeoutMilliseconds: 10000, event: { event in
            switch event {
            case .ready(let port):
                guard let data = try? JSONSerialization.data(withJSONObject: ["port": Int(port), "invitation": invitationText]) else { exit(1) }
                FileHandle.standardOutput.write(data + Data([10]))
            case .failed: exit(1)
            case .stopped: break
            }
        }, handler: { channel in
            let proposal = try await channel.proposal()
            guard rePair?.matches(proposal) ?? (proposal.replacement == nil) else { throw ProbeError.invalidInput }
            if setup.holdPairingStage == true {
                while !(await channel.isClosed) { try await Task.sleep(for: .milliseconds(10)) }
                return
            }
            let offer = try ChannelOffer(role: .mac, scope: proposal.phone.scope, nonce: pairingRandom(32), envelopeVersions: [1],
                requests: [], auditVersions: [])
            let wall = UInt64(Date().timeIntervalSince1970 * 1000)
            let transcript = try PairingTranscript(setupID: pairingRandom(16), challenge: pairingRandom(32), phone: proposal.phone, mac: offer,
                minimumEnvelopeVersion: 1, selectedEnvelopeVersion: 1, macAuthorityKey: invitation.authorityPublicKey,
                macTransportKey: invitation.transportPublicKey, transportKey: proposal.transportKey,
                decisionKey: proposal.decisionKey, biometricKey: proposal.biometricKey, enrollmentTag: pairingRandom(32),
                replacement: proposal.replacement, expectedTrustRevision: pairingRandom(16), issuedAtUnixMillis: wall, expiresAtUnixMillis: wall + 10000,
                phoneName: proposal.phoneName)
            try await channel.stage(transcript)
            _ = try await channel.receiveProof()
            let receipt = try authority.signature(for: transcript.signingInput(purpose: .macCommit)).rawRepresentation
            if setup.dropRePairReceipt == true {
                try await recovery.commit(setupID: transcript.setupID, signature: receipt)
                return
            }
            try await channel.sendReceipt(receipt)
        })
    try receiptListener?.start()
    try pairing.start()
    DispatchQueue.global().async {
        _ = getchar()
        Task {
            await pairing.closeAndWait()
            await receiptListener?.closeAndWait()
            exit(0)
        }
    }
    dispatchMain()
}
if setup.routing == true || setup.audit == true || setup.commandCapture != nil {
    let commandCapture = try setup.commandCapture.map { encoded in
        guard let capture = Data(base64Encoded: encoded), !capture.isEmpty else { throw ProbeError.invalidInput }
        return capture
    }
    guard let decisionText = setup.decisionPublicKey, let decision = Data(base64Encoded: decisionText),
          let biometricText = setup.biometricPublicKey, let biometric = Data(base64Encoded: biometricText) else { throw ProbeError.invalidInput }
    let fixture = try RoutingFixture(directory: URL(fileURLWithPath: CommandLine.arguments[1]).deletingLastPathComponent().path,
        phoneTransport: peer, decision: decision, biometric: biometric,
        supported: setup.routing == true && setup.routingSupported != false,
        auditSupported: setup.audit == true && setup.auditSupported != false,
        maximumPayloadBytes: setup.audit == true ? (setup.maximumPayloadBytes ?? 65_536) : 16_384,
        commandCapture: commandCapture, repairNotices: setup.repairNotices == true)
    let feed = AuthorityTrustFeed(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16), factory: { onClose in
        AuthorityXPCChannel(driver: try fixture.driver(), onClose: onClose)
    })
    let host = try DirectApprovalTransportHost(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16),
        identity: identity, binding: .loopback, maximumConnections: 4, timeoutMilliseconds: 4000,
        validatePeer: { try await feed.validatePeer($0, revision: $1) }, handler: { _, _ in throw ProbeError.invalidInput })
    let service = DirectApprovalTransportService(feed: feed, host: host, useDefaultDelivery: true,
        requestRefreshMilliseconds: commandCapture == nil ? 5000 : 60_000)
    Task {
        do {
            try await service.start()
            let deadline = ContinuousClock.now.advanced(by: .seconds(7))
            while true {
                if case .ready(let port) = await service.state {
                    let data = try JSONSerialization.data(withJSONObject: ["port": Int(port), "authorityPublicKey": fixture.authorityPublicKey.base64EncodedString()])
                    FileHandle.standardOutput.write(data + Data([10])); break
                }
                guard ContinuousClock.now < deadline else { throw ProbeError.invalidInput }
                try await Task.sleep(for: .milliseconds(5))
            }
        } catch {
            FileHandle.standardError.write(Data("Routing fixture startup failed: \(error)\n".utf8)); exit(1)
        }
    }
    DispatchQueue.global().async {
        while true {
            var line = Data()
            while true {
                let byte = getchar()
                if byte == EOF {
                    Task {
                        await service.closeAndWait()
                        do { try fixture.close(); exit(0) }
                        catch {
                            FileHandle.standardError.write(Data("Routing fixture cleanup failed: \(error)\n".utf8)); exit(1)
                        }
                    }
                    return
                }
                if byte == 10 { break }
                guard line.count < 1024 else { exit(1) }
                line.append(UInt8(byte))
            }
            do {
                let command = try JSONDecoder().decode([String: String].self, from: line)
                let result = try fixture.control(command["command"] ?? "")
                FileHandle.standardOutput.write(try JSONSerialization.data(withJSONObject: result) + Data([10]))
            } catch { exit(1) }
        }
    }
    withExtendedLifetime((fixture, service)) { dispatchMain() }
}
if setup.negotiate == true {
    let scope = try ChannelScope(macID: Data(repeating: 1, count: 16), accountID: Data(repeating: 2, count: 16),
        phoneID: Data(repeating: 3, count: 16), enrollmentEpoch: Data(repeating: 4, count: 16))
    let enrolled = try DirectApprovalPeer(scope: scope, transportPublicKey: peer,
        requests: setup.commandMessages == true ? [try ChannelRequestCapability(kind: 0, wireVersion: 1, schemaVersion: 1, features: [])] : [],
        auditVersions: [], maximumPayloadBytes: setup.maximumPayloadBytes ?? 65_536)
    var enrolledPeers = [enrolled]
    if let second = setup.secondPeerPublicKey {
        guard let key = Data(base64Encoded: second) else { throw ProbeError.invalidInput }
        enrolledPeers.append(try DirectApprovalPeer(scope: ChannelScope(macID: Data(repeating: 1, count: 16),
            accountID: Data(repeating: 2, count: 16), phoneID: Data(repeating: 5, count: 16), enrollmentEpoch: Data(repeating: 4, count: 16)),
            transportPublicKey: key, requests: [], auditVersions: [], maximumPayloadBytes: setup.maximumPayloadBytes ?? 65_536))
    }
    let direct = try DirectApprovalListener(identity: identity, peers: enrolledPeers, binding: .loopback,
        maximumConnections: setup.maximumConnections ?? 8,
        timeoutMilliseconds: 4_000, event: { event in
            switch event {
            case .ready(let port): emit(["port": Int(port)])
            case .failed: exit(1)
            case .stopped: break
            }
        }, handler: { _, channel in
            if setup.pushRecovery == true {
                guard channel.purpose == .pushRecovery,
                      let probe = try await channel.receive(maximumBytes: PhonePushRecoveryFrame.maximumBytes),
                      case .probe(let probeID) = try PhonePushRecoveryFrame.decode(probe) else { throw ProbeError.invalidInput }
                // Synthetic wire only. This fixture has no configured Root, journal or gateway.
                if setup.recoverySupported == false {
                    try await channel.send(PhonePushRecoveryFrame.outcome(correlationID: probeID, failure: .incompatible).encode())
                    return
                }
                try await channel.send(PhonePushRecoveryFrame.ready(correlationID: probeID).encode())
                guard let bytes = try await channel.receive(maximumBytes: PhonePushRecoveryFrame.maximumBytes),
                      case .resume(let resumeID, let offer) = try PhonePushRecoveryFrame.decode(bytes), resumeID != probeID else {
                    throw ProbeError.invalidInput
                }
                let binding = try GatewayTokenBinding(ownerID: Data(repeating: 6, count: 16), macID: scope.macID, accountID: scope.accountID,
                    relaySenderID: Data(repeating: 7, count: 16), lifecycleEpoch: Data(repeating: 8, count: 16), phoneID: scope.phoneID,
                    enrollmentEpoch: scope.enrollmentEpoch, candidateID: Data(repeating: 9, count: 16),
                    tokenDigest: Data(SHA256.hash(data: Data(offer.token.utf8))), challenge: Data(repeating: 10, count: 32),
                    enrollmentTag: Data(repeating: 11, count: 32))
                let candidate = try GatewayTokenCandidate(binding: binding, revision: 1, operationID: Data(repeating: 12, count: 16),
                    issuedAtUnixMillis: 1000, expiresAtUnixMillis: 2000)
                let state = try PhonePushRecoveryState(metadata: PhonePushRegistrationMetadata(candidate), phase: .mappingObserved,
                    observationAgeMilliseconds: 4)
                try await channel.send(PhonePushRecoveryFrame.state(correlationID: resumeID, state: state).encode())
                return
            }
            if setup.pushRegistration == true {
                guard channel.purpose == .pushRegistration,
                      let payload = try await channel.receive(maximumBytes: PhonePushRegistrationFrame.maximumBytes) else { throw ProbeError.invalidInput }
                let request = try PhonePushRegistrationFrame.decode(payload)
                switch request { case .offer, .proof: break; default: throw ProbeError.invalidInput }
                // Synthetic wire only. No configured Root or gateway is present in this fixture.
                try await channel.send(PhonePushRegistrationFrame.outcome(correlationID: request.correlationID, outcome: .incompatible).encode())
                return
            }
            if setup.receiptRecovery == true {
                guard channel.purpose == .pairingReceipt,
                      let payload = try await channel.receive(maximumBytes: PairingReceiptFrame.maximumBytes),
                      case .query(let setupID) = try PairingReceiptFrame.decode(payload) else { throw ProbeError.invalidInput }
                // Synthetic wire bytes only. This fixture has no committed enrollment or Root signer.
                try await channel.send(PairingReceiptFrame.response(setupID: setupID, signature: Data(repeating: 8, count: 64)).encode())
                return
            }
            while let payload = try await channel.receive() { try await channel.send(payload) }
        })
    try direct.start()
    DispatchQueue.global().async {
        let command = getchar()
        if command == 115 {
            direct.close()
            exit(getchar() == EOF ? 0 : 1)
        }
        exit(command == EOF ? 0 : 1)
    }
    withExtendedLifetime(direct) { dispatchMain() }
}
let probe = try Probe(identity: identity, peerPublicKey: peer)
probe.start()
DispatchQueue.global().async {
    // The controller keeps this pipe open. EOF also handles controller crashes. No further commands are accepted.
    exit(getchar() == EOF ? 0 : 1)
}
dispatchMain()
#endif
