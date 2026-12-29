import Foundation
import XCTest
@testable import RemozioProtocol

final class PhoneRelayFrameTests: XCTestCase {
    private struct Row: Decodable { let name: String; let hex: String }
    private struct Vectors: Decodable { let applicationProtocol: String; let valid: [Row]; let invalid: [Row] }
    private func vectors() throws -> Vectors {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf: root.appendingPathComponent("vectors/phone-relay-v1.json")))
    }
    private func hex(_ value: String) -> Data {
        Data(stride(from: 0, to: value.count, by: 2).map { offset in
            let start = value.index(value.startIndex, offsetBy: offset)
            return UInt8(value[start..<value.index(start, offsetBy: 2)], radix: 16)!
        })
    }
    private func route(_ state: PhoneRelayRoute.State, address: String = "https://relay.example.workers.dev",
                       headers: [(String, String)] = []) throws -> PhoneRelayFrame {
        .route(correlationID: Data(0..<16), route: try .init(address: address, mac: Data(repeating: 0xb2, count: 32),
            phone: Data(repeating: 0xc3, count: 32), headers: headers.map { try .init(name: $0.0, value: $0.1) }, state: state))
    }
    func testSharedVectorsMeanTheSameAndKeepTheirBytes() throws {
        let id = Data(0..<16), values = try vectors()
        XCTAssertEqual(values.applicationProtocol, PhoneRelayFrame.applicationProtocol)
        let expected: [String: PhoneRelayFrame] = [
            "allow": .allow(correlationID: id, secretHash: Data(repeating: 0xa1, count: 32)),
            "route-waiting": try route(.waiting),
            "route-ready-access": try route(.ready, headers:
                [("CF-Access-Client-Id", "synthetic.access"), ("CF-Access-Client-Secret", "synthetic-secret")]),
            "route-full": try route(.full),
            "route-port": try route(.ready, address: "https://relay.example.org:8443"),
            "route-authorization": try route(.ready, headers: [("Authorization", "Bearer synthetic token")]),
            "route-longest-headers": try route(.ready, headers:
                (0..<4).map { ("X-\($0)-" + String(repeating: "n", count: 60), String(repeating: "v", count: 1024)) }),
            "off": .off(correlationID: id),
            "failure-unavailable": .failure(correlationID: id, failure: .unavailable),
            "failure-incompatible": .failure(correlationID: id, failure: .incompatible),
        ]
        XCTAssertEqual(Set(values.valid.map(\.name)), Set(expected.keys))
        for row in values.valid {
            let frame = try PhoneRelayFrame.decode(hex(row.hex))
            XCTAssertEqual(frame, expected[row.name], row.name)
            XCTAssertEqual(try frame.encode(), hex(row.hex), row.name)
        }
    }
    func testInvalidFramesAddressesAndHeadersFail() throws {
        for row in try vectors().invalid { XCTAssertThrowsError(try PhoneRelayFrame.decode(hex(row.hex)), row.name) }
    }
    func testNoTextShowsAHeader() throws {
        let frame = try route(.ready, headers: [("X-Secret", "synthetic-secret")])
        guard case .route(_, let route) = frame else { return XCTFail() }
        var dumped = ""; dump(frame, to: &dumped); dump(route, to: &dumped); dump(route.headers, to: &dumped)
        for text in [String(describing: frame), String(reflecting: route), "\(route.headers)", dumped] {
            XCTAssertFalse(text.contains("synthetic-secret"), text)
        }
    }
}
