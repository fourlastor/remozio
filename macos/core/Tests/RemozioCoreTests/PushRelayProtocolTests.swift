import CryptoKit
import Foundation
@testable import RemozioCore
import XCTest

final class PushRelayProtocolTests: XCTestCase {
    private let id = Data(repeating: 0xab, count: 16)
    private let phone = Data(repeating: 1, count: 32)

    func testEndpointAcceptsOnlyAnHTTPSOrigin() throws {
        XCTAssertEqual(try PushRelayEndpoint("https://Remozio-Push-Relay.Owner.workers.dev").host, "remozio-push-relay.owner.workers.dev")
        XCTAssertEqual(try PushRelayEndpoint(" https://relay.example.com/ ").origin, "https://relay.example.com")
        XCTAssertEqual(try PushRelayEndpoint("https://relay.example.com:443").host, "relay.example.com")
        XCTAssertEqual(try PushRelayEndpoint("https://relay.example.com:8443").host, "relay.example.com:8443")
        for text in ["http://relay.example.com", "https://relay.example.com/v1", "https://relay.example.com?x=1",
                     "https://relay.example.com#a", "https://user@relay.example.com", "https://localhost", "relay.example.com",
                     "https://-bad.example.com", "https://bad_host.example.com", "https://", ""] {
            XCTAssertThrowsError(try PushRelayEndpoint(text), text)
        }
    }

    func testBodiesUseTheRelayFieldsInAFixedOrder() throws {
        let b64 = PushRelayBase64URL.encode
        XCTAssertEqual(String(decoding: try PushRelayRequest(.info, timestamp: 1_700_000_000, id: id).body, as: UTF8.self),
                       #"{"ts":1700000000,"id":"q6urq6urq6urq6urq6urqw"}"#)
        let register = try PushRelayRequest(.register(phone: phone, token: "abc:DEF-123_x"), timestamp: 5, id: id)
        XCTAssertEqual(String(decoding: register.body, as: UTF8.self),
                       #"{"ts":5,"id":"q6urq6urq6urq6urq6urqw","phone":""# + b64(phone) + #"","token":"abc:DEF-123_x"}"#)
        let wake = try PushRelayRequest(.wake(phone: phone, wake: Data(repeating: 2, count: 32),
            enrollment: Data(repeating: 3, count: 32), ttlSeconds: 30), timestamp: 5, id: id)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: wake.body) as? [String: Any])
        XCTAssertEqual(Set(object.keys), ["ts", "id", "phone", "wake", "enrollment", "ttl"])
        XCTAssertEqual(object["ttl"] as? Int, 30)
        XCTAssertEqual(wake.operation, .wake)
        let challenge = try PushRelayRequest(.challenge(phone: phone, candidate: Data(count: 16), challenge: Data(count: 32),
            enrollment: Data(count: 32)), timestamp: 5, id: id)
        XCTAssertEqual(Set(try XCTUnwrap(JSONSerialization.jsonObject(with: challenge.body) as? [String: Any]).keys),
                       ["ts", "id", "phone", "candidate", "challenge", "enrollment"])
    }

    func testRequestsRefuseFieldsTheRelayWouldReject() {
        let bad: [PushRelayFields] = [
            .register(phone: Data(count: 31), token: "t"), .register(phone: phone, token: ""),
            .register(phone: phone, token: "has space"), .register(phone: phone, token: "quote\""),
            .register(phone: phone, token: "back\\slash"), .register(phone: phone, token: String(repeating: "a", count: 1025)),
            .challenge(phone: phone, candidate: Data(count: 15), challenge: Data(count: 32), enrollment: Data(count: 32)),
            .wake(phone: phone, wake: Data(count: 32), enrollment: Data(count: 32), ttlSeconds: 0),
            .wake(phone: phone, wake: Data(count: 32), enrollment: Data(count: 32), ttlSeconds: 301),
            .revoke(phone: Data(count: 33)),
        ]
        for fields in bad { XCTAssertThrowsError(try PushRelayRequest(fields, timestamp: 1, id: id), "\(fields)") }
        XCTAssertThrowsError(try PushRelayRequest(.info, timestamp: 1, id: Data(count: 15)))
        XCTAssertThrowsError(try PushRelayRequest(.info, timestamp: -1, id: id))
    }

    func testAWakeAcceptsTheWholeRelayLimit() throws {
        let request = try PushRelayRequest(.wake(phone: phone, wake: Data(count: 32), enrollment: Data(count: 32), ttlSeconds: 300), timestamp: 1, id: id)
        XCTAssertEqual(try XCTUnwrap(JSONSerialization.jsonObject(with: request.body) as? [String: Any])["ttl"] as? Int, 300)
    }

    func testSignedBytesBindHostPathAndBody() throws {
        let request = try PushRelayRequest(.revoke(phone: phone), timestamp: 9, id: id)
        let endpoint = try PushRelayEndpoint("https://relay.example.com:8443")
        XCTAssertEqual(request.signedBytes(for: endpoint),
                       Data("remozio-push-relay-v1\nrelay.example.com:8443\n/v1/revoke\n".utf8) + request.body)
    }

    func testSignedRequestCarriesTheKeyAndSignatureHeaders() throws {
        let key = P256.Signing.PrivateKey(), endpoint = try PushRelayEndpoint("https://relay.example.com")
        let request = try PushRelayRequest(.info, timestamp: 9, id: id)
        let signature = try key.signature(for: request.signedBytes(for: endpoint)).rawRepresentation
        let signed = try PushRelaySignedRequest(endpoint: endpoint, operation: .info, body: request.body,
            publicKey: key.publicKey.x963Representation, signature: signature)
        let url = signed.urlRequest(timeoutSeconds: 10)
        XCTAssertEqual(url.url?.absoluteString, "https://relay.example.com/v1/info")
        XCTAssertEqual(url.httpMethod, "POST")
        XCTAssertEqual(url.httpBody, request.body)
        XCTAssertEqual(url.value(forHTTPHeaderField: "Remozio-Key"), PushRelayBase64URL.encode(key.publicKey.x963Representation))
        XCTAssertEqual(url.value(forHTTPHeaderField: "Remozio-Signature"), PushRelayBase64URL.encode(signature))
        XCTAssertThrowsError(try PushRelaySignedRequest(endpoint: endpoint, operation: .info, body: request.body,
            publicKey: Data(count: 65), signature: signature))
        XCTAssertThrowsError(try PushRelaySignedRequest(endpoint: endpoint, operation: .info, body: Data(),
            publicKey: key.publicKey.x963Representation, signature: signature))
    }

    func testRepliesMapToTheProtocolResults() {
        func parse(_ op: PushRelayOperation, _ status: Int, _ body: String, retryAfter: String? = nil) -> PushRelayReply {
            PushRelayReply.parse(operation: op, status: status, retryAfter: retryAfter, body: Data(body.utf8))
        }
        XCTAssertEqual(parse(.info, 200, #"{"result":"ok","project_id":"p-1","package":"dev.x"}"#), .info(projectID: "p-1", package: "dev.x"))
        XCTAssertEqual(parse(.info, 200, #"{"result":"ok"}"#), .unexpected(status: 200))
        XCTAssertEqual(parse(.register, 200, #"{"result":"ok"}"#), .ok)
        XCTAssertEqual(parse(.register, 409, #"{"result":"phone_limit"}"#), .phoneLimit)
        XCTAssertEqual(parse(.revoke, 200, #"{"result":"ok"}"#), .ok)
        XCTAssertEqual(parse(.wake, 200, #"{"result":"sent"}"#), .sent)
        XCTAssertEqual(parse(.challenge, 200, #"{"result":"unknown_phone"}"#), .unknownPhone)
        XCTAssertEqual(parse(.wake, 200, #"{"result":"unregistered"}"#), .unregistered)
        XCTAssertEqual(parse(.wake, 200, #"{"result":"wrong_project"}"#), .wrongProject)
        XCTAssertEqual(parse(.wake, 200, #"{"result":"maybe"}"#), .unexpected(status: 200))
        XCTAssertEqual(parse(.wake, 429, #"{"error":"rate_limited"}"#, retryAfter: "2"), .retry(afterSeconds: 2))
        XCTAssertEqual(parse(.wake, 502, #"{"error":"fcm_error"}"#), .retry(afterSeconds: nil))
        XCTAssertEqual(parse(.wake, 502, "", retryAfter: "-4"), .retry(afterSeconds: nil))
        XCTAssertEqual(parse(.wake, 504, "", retryAfter: "3"), .retry(afterSeconds: 3))
        XCTAssertEqual(parse(.register, 522, "<html>", retryAfter: nil), .retry(afterSeconds: nil))
        XCTAssertEqual(parse(.info, 500, #"{"error":"internal"}"#), .retry(afterSeconds: nil))
        XCTAssertEqual(parse(.info, 403, #"{"error":"mac_not_allowed"}"#), .macNotAllowed)
        for (status, body) in [(403, "<!DOCTYPE html><title>Forbidden</title>"), (401, ""), (302, "")] {
            XCTAssertEqual(parse(.wake, status, body), .accessRefused, "The relay names every refusal and never redirects")
        }
        XCTAssertEqual(parse(.info, 401, #"{"error":"bad_time"}"#), .badTime)
        XCTAssertEqual(parse(.info, 401, #"{"error":"bad_signature"}"#), .badSignature)
        XCTAssertEqual(parse(.info, 400, "{}"), .badRequest)
        XCTAssertEqual(parse(.info, 500, #"{"error":"relay_misconfigured"}"#), .relayMisconfigured)
        XCTAssertEqual(parse(.info, 404, "not json"), .unexpected(status: 404))
    }

    func testAllowanceNamesOneSecretPerMacKey() throws {
        let key = P256.Signing.PrivateKey().publicKey.x963Representation
        let allowance = try PushRelayMacAllowance(publicKey: key)
        let digest = SHA256.hash(data: key).map { String(format: "%02x", $0) }.joined()
        XCTAssertEqual(allowance.secretName, "MAC_KEY_" + digest.prefix(16))
        XCTAssertEqual(allowance.secretValue, PushRelayBase64URL.encode(key))
        XCTAssertEqual(allowance.command, "cf workers secrets update \(allowance.secretName) --worker remozio-push-relay "
            + "--type secret_text --text \(allowance.secretValue)")
        XCTAssertNotEqual(try PushRelayMacAllowance(publicKey: P256.Signing.PrivateKey().publicKey.x963Representation).secretName,
                          allowance.secretName)
        XCTAssertThrowsError(try PushRelayMacAllowance(publicKey: Data(count: 65)))
    }
}
