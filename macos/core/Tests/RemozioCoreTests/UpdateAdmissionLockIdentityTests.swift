import Darwin
import Foundation
import XCTest
@testable import RemozioCore

final class UpdateAdmissionLockIdentityTests: XCTestCase {
    func testLocalFileCheckAllowsTheSamePersistentIdentityAfterDeviceRenumbering() throws {
        let identity = UpdateAdmissionLockIdentity(volumeUUID: UUID(), fileID: 91)
        var before = stat(), after = stat()
        before.st_dev = 16_777_232; before.st_ino = 91
        after.st_dev = 16_777_233; after.st_ino = 91

        try UpdateAdmissionLockIdentity.requireSameFile(before, before)
        try UpdateAdmissionLockIdentity.requireSameFile(after, after)
        XCTAssertThrowsError(try UpdateAdmissionLockIdentity.requireSameFile(before, after)) {
            XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
        }
        let retained = try JSONDecoder().decode(UpdateAdmissionLockIdentity.self, from: JSONEncoder().encode(identity))
        XCTAssertEqual(retained, UpdateAdmissionLockIdentity(volumeUUID: try XCTUnwrap(identity.volumeUUID), fileID: after.st_ino))
    }

    func testDifferentVolumeOrFileRefusesTheRetainedIdentity() throws {
        let retained = UpdateAdmissionLockIdentity(volumeUUID: UUID(), fileID: 91)
        XCTAssertNotEqual(retained, UpdateAdmissionLockIdentity(volumeUUID: UUID(), fileID: retained.fileID))
        XCTAssertNotEqual(retained, UpdateAdmissionLockIdentity(volumeUUID: try XCTUnwrap(retained.volumeUUID), fileID: 92))
    }

    func testMissingOrHistoricalIdentityCannotOpenAnAdmissionBarrier() throws {
        XCTAssertThrowsError(try UpdateAdmissionLockIdentity(volumeBytes: Data(repeating: 0, count: 16), fileID: 91))
        XCTAssertThrowsError(try UpdateAdmissionLockIdentity(volumeBytes: Data(repeating: 1, count: 15), fileID: 91))
        XCTAssertThrowsError(try UpdateAdmissionLockIdentity(volumeBytes: Data(repeating: 1, count: 16), fileID: 0))
        let historical = try JSONDecoder().decode(UpdateAdmissionLockIdentity.self,
            from: Data(#"{"device":16777232,"inode":91}"#.utf8))
        XCTAssertTrue(historical.isHistorical)
        XCTAssertFalse(historical.isValid)
        let fixture = try UpdateAdmissionTestFixture()
        for refused in [UpdateAdmissionLockIdentity(historicalDevice: 16_777_232, fileID: fixture.identity.fileID),
                        .init(volumeUUID: UUID(), fileID: fixture.identity.fileID)] {
            XCTAssertThrowsError(try fixture.open(expected: refused)) {
                XCTAssertEqual($0 as? JournalLeaseError, .identityChanged)
            }
        }
    }

    func testDescriptorIdentitySurvivesRenameButChangesForAReplacement() throws {
        let fixture = try UpdateAdmissionTestFixture()
        let path = fixture.path
        let original = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard original >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = Darwin.close(original) }
        let identity = try UpdateAdmissionLockIdentity.read(from: original)
        XCTAssertTrue(identity.isValid)

        guard rename(path, path + ".previous") == 0 else { throw JournalLeaseError.system(errno) }
        let replacement = Darwin.open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard replacement >= 0 else { throw JournalLeaseError.system(errno) }
        defer { _ = Darwin.close(replacement) }
        XCTAssertEqual(try UpdateAdmissionLockIdentity.read(from: original), identity)
        let newIdentity = try UpdateAdmissionLockIdentity.read(from: replacement)
        XCTAssertEqual(newIdentity.volumeUUID, identity.volumeUUID)
        XCTAssertNotEqual(newIdentity.fileID, identity.fileID)
    }

    /// Reads a real lock file on the test volume. No value comes from a mock or from the device number.
    func testDescriptorReadReturnsTheRealVolumeUUIDAndFileID() throws {
        let fixture = try UpdateAdmissionTestFixture()
        let file = try Self.open(fixture.path, O_RDONLY | O_NOFOLLOW)
        defer { _ = Darwin.close(file) }
        let identity = try UpdateAdmissionLockIdentity.read(from: file)
        XCTAssertTrue(identity.isValid)
        XCTAssertNil(identity.historicalDevice)
        XCTAssertEqual(identity, fixture.identity)

        // APFS reports the persistent file ID as the inode number of the same descriptor.
        var info = stat()
        XCTAssertEqual(fstat(file, &info), 0)
        XCTAssertEqual(identity.fileID, UInt64(info.st_ino))

        // Two independent sources name the same volume: the mount root, read by path, and Foundation.
        var volume = statfs()
        XCTAssertEqual(fstatfs(file, &volume), 0)
        let mountRoot = withUnsafeBytes(of: volume.f_mntonname) { String(cString: $0.bindMemory(to: CChar.self).baseAddress!) }
        XCTAssertEqual(identity.volumeUUID, try Self.volumeUUID(atMountRoot: mountRoot))
        let foundation = try URL(fileURLWithPath: fixture.path).resourceValues(forKeys: [.volumeUUIDStringKey]).volumeUUIDString
        XCTAssertEqual(identity.volumeUUID?.uuidString, try XCTUnwrap(foundation))

        // The custody directory's descriptor reports the same volume as the regular file inside it.
        let directory = try Self.open(fixture.activity.directory.path, O_RDONLY | O_DIRECTORY)
        defer { _ = Darwin.close(directory) }
        XCTAssertEqual(try UpdateAdmissionLockIdentity.read(from: directory).volumeUUID, identity.volumeUUID)
    }

    /// The kernel returns volume attributes in bit order. `read(from:)` relies on that layout and on the exact length.
    func testVolumeAttributeBufferHasCapabilitiesBeforeTheUUIDAndAnExactLength() throws {
        let fixture = try UpdateAdmissionTestFixture()
        let file = try Self.open(fixture.path, O_RDONLY | O_NOFOLLOW)
        defer { _ = Darwin.close(file) }
        let header = MemoryLayout<UInt32>.size, capabilitiesSize = MemoryLayout<vol_capabilities_attr_t>.size
        XCTAssertEqual(capabilitiesSize, 32)
        XCTAssertEqual(MemoryLayout<uuid_t>.size, 16)
        XCTAssertLessThan(UInt32(ATTR_VOL_CAPABILITIES), UInt32(ATTR_VOL_UUID))

        // A larger buffer than needed still reports the exact length that `read(from:)` requires.
        let both = try Self.volumeAttributes(file, UInt32(ATTR_VOL_CAPABILITIES) | UInt32(ATTR_VOL_UUID))
        XCTAssertEqual(both.count, header + capabilitiesSize + 16)
        let capabilitiesOnly = try Self.volumeAttributes(file, UInt32(ATTR_VOL_CAPABILITIES))
        XCTAssertEqual(capabilitiesOnly.count, header + capabilitiesSize)
        let uuidOnly = try Self.volumeAttributes(file, UInt32(ATTR_VOL_UUID))
        XCTAssertEqual(uuidOnly.count, header + 16)
        XCTAssertEqual(both[header..<(header + capabilitiesSize)], capabilitiesOnly[header...])
        XCTAssertEqual(both[(header + capabilitiesSize)...], uuidOnly[header...])

        let capabilities = Data(capabilitiesOnly).withUnsafeBytes {
            $0.loadUnaligned(fromByteOffset: header, as: vol_capabilities_attr_t.self)
        }
        let persistent = UInt32(VOL_CAP_FMT_PERSISTENTOBJECTIDS)
        XCTAssertNotEqual(capabilities.valid.0 & persistent, 0)
        XCTAssertNotEqual(capabilities.capabilities.0 & persistent, 0)
        XCTAssertEqual(try UpdateAdmissionLockIdentity.read(from: file).volumeBytes, Data(uuidOnly[header...]))
    }

    private static func open(_ path: String, _ flags: Int32) throws -> Int32 {
        let fd = Darwin.open(path, flags | O_CLOEXEC)
        guard fd >= 0 else { throw JournalLeaseError.system(errno) }
        return fd
    }

    /// Returns the bytes that the kernel reports as written, from a buffer larger than any request here.
    private static func volumeAttributes(_ fd: Int32, _ attributes: UInt32) throws -> [UInt8] {
        var list = attrlist()
        list.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        list.volattr = UInt32(ATTR_VOL_INFO) | attributes
        var buffer = [UInt8](repeating: 0xA5, count: 256)
        let status = buffer.withUnsafeMutableBytes { fgetattrlist(fd, &list, $0.baseAddress, $0.count, 0) }
        guard status == 0 else { throw JournalLeaseError.system(errno) }
        let length = Int(buffer.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) })
        XCTAssertLessThan(length, buffer.count)
        return Array(buffer[..<length])
    }

    /// Reads the volume UUID by path from the mount root, which is the form getattrlist(2) documents.
    private static func volumeUUID(atMountRoot path: String) throws -> UUID {
        var list = attrlist()
        list.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        list.volattr = UInt32(ATTR_VOL_INFO) | UInt32(ATTR_VOL_UUID)
        var buffer = [UInt8](repeating: 0, count: MemoryLayout<UInt32>.size + MemoryLayout<uuid_t>.size)
        let status = buffer.withUnsafeMutableBytes { getattrlist(path, &list, $0.baseAddress, $0.count, 0) }
        guard status == 0 else { throw JournalLeaseError.system(errno) }
        return buffer.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(fromByteOffset: MemoryLayout<UInt32>.size, as: uuid_t.self)) }
    }
}

extension UpdateAdmissionLockIdentity {
    init(testVolume: UInt8, fileID: UInt64) {
        self.init(volumeUUID: UUID(uuid: (testVolume, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1)), fileID: fileID)
    }
}
