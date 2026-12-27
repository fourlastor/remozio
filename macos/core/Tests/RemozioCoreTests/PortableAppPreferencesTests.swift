import Foundation
import RemozioProtocol
import XCTest
@testable import RemozioCore

final class PortableAppPreferencesTests: XCTestCase {
    func testNoStoredPreferencesRemainAbsentRatherThanClaimingSourceDefaults() throws {
        let value = try PortableAppPreferences(preferences: [:])
        XCTAssertNil(value.menuBarVisible); XCTAssertTrue(value.valuesToApply.isEmpty)
        XCTAssertEqual(try PortableAppPreferences.decode(value.bytes), value)
    }
    func testCaptureDropsLocalAuthorityAndRegistrationFields() throws {
        let value = try PortableAppPreferences(preferences: [PortableAppPreferences.menuBarKey: false,
            "commandDefaultIOMode": "pipes", "authorityPublicKey": "local-only", "macID": "local-only",
            "presenceMode": "away", "launchAtLogin": true, "pairings": ["phone"]])
        XCTAssertEqual(value.menuBarVisible, false); XCTAssertEqual(Set(value.valuesToApply.keys), [PortableAppPreferences.menuBarKey])
        XCTAssertNil(try value.bytes.range(of: Data("local-only".utf8)))
        XCTAssertEqual(try PortableAppPreferences.decode(value.bytes), value)
    }
    func testCaptureReadsOnlyAllowlistedKeysWithoutInspectingOtherStoredState() throws {
        var readKeys: [String] = []
        let value = try PortableAppPreferences.capture { readKeys.append($0); return true }
        XCTAssertEqual(readKeys, [PortableAppPreferences.menuBarKey]); XCTAssertEqual(value.menuBarVisible, true)
        XCTAssertNil(try PortableAppPreferences.capture { _ in nil }.menuBarVisible)
    }
    func testMenuBarSettingRequiresABooleanAndDoesNotCoerceNumbersOrText() throws {
        for raw: Any in [NSNumber(value: 1), NSNumber(value: 0), "true", "false"] {
            XCTAssertThrowsError(try PortableAppPreferences(preferences: [PortableAppPreferences.menuBarKey: raw]))
        }
        for value in [false, true] {
            XCTAssertEqual(try PortableAppPreferences(preferences: [PortableAppPreferences.menuBarKey: value]).menuBarVisible, value)
        }
    }
    func testUnknownVersionsFieldsAndTypesAreRejected() throws {
        let limits = try CBORLimits(maxBytes: 2048, maxDepth: 2, maxItems: 32)
        let base: [UInt64: CBORValue] = [0: .unsigned(1), 1: .text("remozio-shared-app-preferences"), 2: .map([:])]
        var version = base; version[0] = .unsigned(2)
        var extra = base; extra[3] = .null
        var key = base; key[2] = .map([9: .text("injected")])
        var boolean = base; boolean[2] = .map([0: .unsigned(1)])
        var command = base; command[2] = .map([1: .text("pipes")])
        var purpose = base; purpose[1] = .text("another-purpose")
        for fields in [version,extra,key,boolean,command,purpose] {
            XCTAssertThrowsError(try PortableAppPreferences.decode(DeterministicCBOR.encode(.map(fields), limits: limits)))
        }
        XCTAssertThrowsError(try PortableAppPreferences.decode(Data(repeating: 0, count: 2049)))
    }
}
