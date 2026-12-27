import Darwin
import Foundation

/// Durable reference to an admission lock on a filesystem that supports persistent object IDs.
struct UpdateAdmissionLockIdentity: Codable, Equatable, Hashable, Sendable {
    let volumeUUID: UUID?
    let fileID: UInt64
    let historicalDevice: UInt32?

    var isValid: Bool { fileID > 0 && volumeBytes.contains { $0 != 0 } }
    var isHistorical: Bool { fileID > 0 && historicalDevice != nil }
    var volumeBytes: Data { volumeUUID.map(ServiceAccountPlan.bytes) ?? Data() }

    init(volumeUUID: UUID, fileID: UInt64) {
        self.volumeUUID = volumeUUID
        self.fileID = fileID
        historicalDevice = nil
    }

    init(volumeBytes: Data, fileID: UInt64) throws {
        guard volumeBytes.count == 16 else { throw JournalLeaseError.identityChanged }
        self.init(volumeUUID: volumeBytes.withUnsafeBytes { UUID(uuid: $0.loadUnaligned(as: uuid_t.self)) }, fileID: fileID)
        guard isValid else { throw JournalLeaseError.identityChanged }
    }

    /// Preserves a legacy reference for readback. A descriptor can only produce a persistent reference.
    init(historicalDevice: UInt32, fileID: UInt64) {
        volumeUUID = nil
        self.fileID = fileID
        self.historicalDevice = historicalDevice
    }

    private enum CodingKeys: String, CodingKey { case volumeUUID, fileID, device, inode }

    init(from decoder: Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        if fields.contains(.volumeUUID) {
            self.init(volumeUUID: try fields.decode(UUID.self, forKey: .volumeUUID),
                fileID: try fields.decode(UInt64.self, forKey: .fileID))
            guard isValid else { throw JournalLeaseError.identityChanged }
        } else {
            self.init(historicalDevice: try fields.decode(UInt32.self, forKey: .device),
                fileID: try fields.decode(UInt64.self, forKey: .inode))
            guard isHistorical else { throw JournalLeaseError.identityChanged }
        }
    }

    func encode(to encoder: Encoder) throws {
        var fields = encoder.container(keyedBy: CodingKeys.self)
        if let volumeUUID, isValid {
            try fields.encode(volumeUUID, forKey: .volumeUUID)
            try fields.encode(fileID, forKey: .fileID)
        } else if let historicalDevice, isHistorical {
            try fields.encode(historicalDevice, forKey: .device)
            try fields.encode(fileID, forKey: .inode)
        } else { throw JournalLeaseError.identityChanged }
    }

    static func requireSameFile(_ held: stat, _ named: stat) throws {
        guard held.st_dev == named.st_dev, held.st_ino == named.st_ino else { throw JournalLeaseError.identityChanged }
    }

    static func read(from fd: Int32) throws -> Self {
        var volumeAttributes = attrlist()
        volumeAttributes.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        volumeAttributes.volattr = UInt32(ATTR_VOL_INFO) | UInt32(ATTR_VOL_CAPABILITIES) | UInt32(ATTR_VOL_UUID)
        let headerSize = MemoryLayout<UInt32>.size
        let capabilitiesSize = MemoryLayout<vol_capabilities_attr_t>.size
        let uuidOffset = headerSize + capabilitiesSize
        var volume = [UInt8](repeating: 0, count: uuidOffset + MemoryLayout<uuid_t>.size)
        try readAttributes(fd: fd, list: &volumeAttributes, into: &volume)
        let volumeBytes = try volume.withUnsafeBytes { bytes in
            let info = bytes.loadUnaligned(fromByteOffset: headerSize, as: vol_capabilities_attr_t.self)
            let flag = UInt32(VOL_CAP_FMT_PERSISTENTOBJECTIDS)
            guard info.valid.0 & flag != 0, info.capabilities.0 & flag != 0 else { throw JournalLeaseError.identityChanged }
            return Data(bytes[uuidOffset...])
        }

        var fileAttributes = attrlist()
        fileAttributes.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        fileAttributes.commonattr = UInt32(ATTR_CMN_FILEID)
        var file = [UInt8](repeating: 0, count: headerSize + MemoryLayout<UInt64>.size)
        try readAttributes(fd: fd, list: &fileAttributes, into: &file)
        let fileID = file.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: headerSize, as: UInt64.self) }
        return try Self(volumeBytes: volumeBytes, fileID: fileID)
    }

    private static func readAttributes(fd: Int32, list: inout attrlist, into storage: inout [UInt8]) throws {
        let status = storage.withUnsafeMutableBytes { fgetattrlist(fd, &list, $0.baseAddress, $0.count, 0) }
        guard status == 0 else { throw JournalLeaseError.system(errno) }
        let length = storage.withUnsafeBytes { $0.loadUnaligned(as: UInt32.self) }
        guard length == storage.count else { throw JournalLeaseError.identityChanged }
    }
}
