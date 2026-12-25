import Foundation
import XCTest
@testable import RemozioProtocol

final class PairingSetupTests: XCTestCase {
    private struct Row: Decodable { let name: String; let hex: String }
    private struct RePair: Decodable {
        let proposal: String
        let transcript: String
        let frame: String
        let digest: String
    }
    private struct Named: Decodable {
        let phoneName: String
        let proposal: String
        let transcript: String
        let rePairProposal: String
        let rePairTranscript: String
    }
    private struct Vectors: Decodable {
        let named: Named
        let proposal: String
        let transcript: String
        let rePair: RePair
        let frames: [Row]
        let invalidProposals: [Row]
        let invalidFrames: [Row]
    }
    private struct DecisionProofRow: Decodable {
        let name: String
        let decisionInput: String
        let frame: String
    }
    private struct DecisionProofVectors: Decodable {
        let valid: [DecisionProofRow]
        let invalidFrames: [Row]
    }
    private struct TranscriptRow: Decodable {
        let name: String
        let hex: String
    }
    private struct TranscriptVectors: Decodable { let valid: [TranscriptRow] }

    private func vectors<T: Decodable>(_ type: T.Type, file: String) throws -> T {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try JSONDecoder().decode(type, from: Data(contentsOf: root.appendingPathComponent("vectors/" + file)))
    }
    private func vectors() throws -> Vectors {
        try vectors(Vectors.self, file: "pairing-setup-v1.json")
    }
    private func hex(_ s: String) -> Data {
        Data(stride(from: 0, to: s.count, by: 2).map { offset in
            let start = s.index(s.startIndex, offsetBy: offset)
            return UInt8(s[start..<s.index(start, offsetBy: 2)], radix: 16)!
        })
    }
    func testSharedProposalAndEverySetupFrameAgree() throws {
        let v = try vectors(), proposal = try PairingPhoneProposal.decode(hex(v.proposal))
        XCTAssertEqual(try proposal.encode(), hex(v.proposal))
        try proposal.validate(PairingTranscript.decode(hex(v.transcript)))
        for row in v.frames {
            let value = try PairingSetupFrame.decode(hex(row.hex))
            XCTAssertEqual(try value.encode(), hex(row.hex)); XCTAssertEqual(value.description, "PairingSetupFrame(redacted)")
        }
        XCTAssertEqual(proposal.description, "PairingPhoneProposal(redacted)")
    }
    func testThePhoneNameIsPartOfTheClaims() throws {
        let vectors = try vectors(), named = vectors.named
        let cases = [(named.proposal, named.transcript, vectors.transcript),
                     (named.rePairProposal, named.rePairTranscript, vectors.rePair.transcript)]
        for (proposal, transcript, unnamed) in cases {
            let value = try PairingPhoneProposal.decode(hex(proposal))
            XCTAssertEqual(value.phoneName, named.phoneName)
            XCTAssertEqual(try value.encode(), hex(proposal))
            try value.validate(PairingTranscript.decode(hex(transcript)))
            XCTAssertThrowsError(try value.validate(PairingTranscript.decode(hex(unnamed))))
        }
        let first = try PairingPhoneProposal.decode(hex(vectors.proposal))
        XCTAssertThrowsError(try first.validate(PairingTranscript.decode(hex(named.transcript))))
    }
    func testPhoneNamesCompareTheExactText() {
        XCTAssertTrue(PairingPhoneName.same(nil, nil))
        XCTAssertTrue(PairingPhoneName.same("Pixel", "Pixel"))
        XCTAssertFalse(PairingPhoneName.same("Pixel", nil))
        XCTAssertFalse(PairingPhoneName.same("Andr\u{e9}", "Andre\u{301}"))
    }
    func testRePairProposalBindsTheExactPredecessor() throws {
        let vectors = try vectors()
        let v1 = try PairingPhoneProposal.decode(hex(vectors.proposal))
        let transcript = try PairingTranscript.decode(hex(vectors.rePair.transcript))
        let replacement = try XCTUnwrap(transcript.replacement)
        let proposal = try PairingPhoneProposal(phone: v1.phone, transportKey: v1.transportKey,
            decisionKey: v1.decisionKey, biometricKey: v1.biometricKey, replacement: replacement)
        XCTAssertEqual(try proposal.encode(), hex(vectors.rePair.proposal))
        try PairingPhoneProposal.decode(hex(vectors.rePair.proposal)).validate(transcript)
        XCTAssertEqual(try PairingSetupFrame.proposal(proposal).encode(), hex(vectors.rePair.frame))
        XCTAssertEqual(try PairingSetupFrame.decode(hex(vectors.rePair.frame)).encode(), hex(vectors.rePair.frame))
        XCTAssertEqual(try transcript.digest(), hex(vectors.rePair.digest))
        XCTAssertThrowsError(try v1.validate(transcript))
        XCTAssertThrowsError(try proposal.validate(PairingTranscript.decode(hex(vectors.transcript))))

        let wrongEpoch = try PairingReplacement(phoneID: replacement.phoneID, epoch: Data(repeating: 91, count: 16))
        let other = try PairingPhoneProposal(phone: v1.phone, transportKey: v1.transportKey,
            decisionKey: v1.decisionKey, biometricKey: v1.biometricKey, replacement: wrongEpoch)
        XCTAssertThrowsError(try other.validate(transcript))

        let invalidTargets = [
            try PairingReplacement(phoneID: Data(repeating: 92, count: 16), epoch: replacement.epoch),
            try PairingReplacement(phoneID: replacement.phoneID, epoch: v1.phone.scope.enrollmentEpoch),
        ]
        for target in invalidTargets {
            XCTAssertThrowsError(try PairingPhoneProposal(phone: v1.phone, transportKey: v1.transportKey,
                decisionKey: v1.decisionKey, biometricKey: v1.biometricKey, replacement: target))
        }
    }

    func testUnknownVersionsFieldsKindsAndAuthorityConfusionFail() throws {
        let v = try vectors()
        for row in v.invalidProposals { XCTAssertThrowsError(try PairingPhoneProposal.decode(hex(row.hex)), row.name) }
        for row in v.invalidFrames { XCTAssertThrowsError(try PairingSetupFrame.decode(hex(row.hex)), row.name) }
        XCTAssertThrowsError(try PairingSetupFrame.decode(Data(count: PairingSetupFrame.maximumBytes + 1)))
        XCTAssertThrowsError(try PairingPhoneProposal.decode(Data(count: 66001)))
    }
    func testSharedDecisionProofBindsTheKeyPurposeAndTranscript() throws {
        let vectors = try self.vectors(DecisionProofVectors.self, file: "pairing-decision-proof-v1.json")
        let transcripts = try self.vectors(TranscriptVectors.self, file: "pairing-v1.json").valid
        XCTAssertEqual(vectors.valid.map(\.name), ["add", "replace"])
        for row in vectors.valid {
            let source = try XCTUnwrap(transcripts.first { $0.name == row.name })
            let other = try XCTUnwrap(transcripts.first { $0.name != row.name })
            let transcript = try PairingTranscript.decode(hex(source.hex))
            let otherTranscript = try PairingTranscript.decode(hex(other.hex))
            let encoded = hex(row.frame)
            let frame = try PairingSetupFrame.decode(encoded)
            guard case .dualProof(let id, let digest, let biometric, let decision) = frame else {
                return XCTFail("Expected a dual proof for \(row.name)")
            }
            XCTAssertEqual(try frame.encode(), encoded)
            XCTAssertEqual(frame.description, "PairingSetupFrame(redacted)")
            XCTAssertEqual(id, transcript.setupID)
            XCTAssertEqual(digest, try transcript.digest())
            XCTAssertEqual(try transcript.signingInput(purpose: .phoneDecision), hex(row.decisionInput))
            XCTAssertTrue(try transcript.verify(signature: biometric, publicKey: transcript.biometricKey.publicKey, purpose: .phoneBiometric))
            XCTAssertTrue(try transcript.verify(signature: decision, publicKey: transcript.decisionKey.publicKey, purpose: .phoneDecision))
            XCTAssertFalse(try transcript.verify(signature: biometric, publicKey: transcript.decisionKey.publicKey, purpose: .phoneDecision))
            XCTAssertFalse(try transcript.verify(signature: decision, publicKey: transcript.biometricKey.publicKey, purpose: .phoneBiometric))
            XCTAssertFalse(try transcript.verify(signature: decision, publicKey: transcript.biometricKey.publicKey, purpose: .phoneDecision))
            XCTAssertFalse(try transcript.verify(signature: decision, publicKey: transcript.decisionKey.publicKey, purpose: .phoneBiometric))
            XCTAssertFalse(try otherTranscript.verify(signature: decision, publicKey: transcript.decisionKey.publicKey, purpose: .phoneDecision))
        }
    }

    func testMalformedDualProofFramesFail() throws {
        let vectors = try self.vectors(DecisionProofVectors.self, file: "pairing-decision-proof-v1.json")
        for row in vectors.invalidFrames {
            XCTAssertThrowsError(try PairingSetupFrame.decode(hex(row.hex)), row.name)
        }
        XCTAssertThrowsError(try PairingSetupFrame.dualProof(setupID: Data(count: 16), digest: Data(count: 32),
            biometricSignature: Data(count: 64), decisionSignature: Data(count: 63)).encode())
    }

    func testPhoneClaimsBindOfferNonceAndEachKeyRole() throws {
        let v = try vectors(), transcript = try PairingTranscript.decode(hex(v.transcript)), proposal = try PairingPhoneProposal.decode(hex(v.proposal))
        let limits = try CBORLimits(maxBytes: 66000, maxDepth: 3, maxItems: 24)
        guard case .map(let f) = try DeterministicCBOR.decode(proposal.encode(), limits: limits), case .array(let keys) = f[3] else { return XCTFail() }
        let offerLimits = try CBORLimits(maxBytes: 65536, maxDepth: 5, maxItems: 5000)
        guard case .map(var offer) = try DeterministicCBOR.decode(proposal.phone.encode(), limits: offerLimits) else { return XCTFail() }
        offer[3] = .bytes(Data(repeating: 8, count: 32))
        var changedOffer = f; changedOffer[2] = .bytes(try DeterministicCBOR.encode(.map(offer), limits: offerLimits))
        var changedKeys = f; changedKeys[3] = .array([keys[1], keys[0], keys[2]])
        for changed in [changedOffer, changedKeys] {
            let other = try PairingPhoneProposal.decode(DeterministicCBOR.encode(.map(changed), limits: limits))
            XCTAssertThrowsError(try other.validate(transcript))
        }
    }
}
