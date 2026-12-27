import XCTest
@testable import RemozioCore

final class MacPairingNameTests: XCTestCase {
    func testKeepsAnOrdinaryComputerName() {
        XCTAssertEqual(MacPairingName.from("Ada’s MacBook Pro"), "Ada’s MacBook Pro")
        XCTAssertEqual(MacPairingName.from("  Studio \n"), "Studio")
    }

    func testShortensALongNameBetweenCharacters() {
        XCTAssertEqual(MacPairingName.from(String(repeating: "a", count: 63) + "é"), String(repeating: "a", count: 63))
        XCTAssertEqual(MacPairingName.from(String(repeating: "a", count: 64)).utf8.count, 64)
    }

    func testReplacesANameThatThePhoneCannotShow() {
        for name in [nil, "", "   ", "\u{200b}", "Mac\u{202e}Book", "Mac\u{7}"] {
            XCTAssertEqual(MacPairingName.from(name), "Mac")
        }
    }
}
