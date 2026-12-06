import XCTest
import Foundation
@testable import Shared
@testable import BitLockerCore
@testable import NTFSCore

final class BitLockerAndNTFSTests: XCTestCase {

    // MARK: - Helpers to Synthesize Valid BitLocker & NTFS Volumes

    private func writeUInt16LE(_ value: UInt16, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
    }

    private func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
        data[offset] = UInt8(value & 0xFF)
        data[offset + 1] = UInt8((value >> 8) & 0xFF)
        data[offset + 2] = UInt8((value >> 16) & 0xFF)
        data[offset + 3] = UInt8((value >> 24) & 0xFF)
    }

    private func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
        writeUInt32LE(UInt32(value & 0xFFFF_FFFF), into: &data, at: offset)
        writeUInt32LE(UInt32((value >> 32) & 0xFFFF_FFFF), into: &data, at: offset + 4)
    }

    private func writeWindowsGUID(_ uuid: UUID, into data: inout Data, at offset: Int) {
        let u = uuid.uuid
        let bytes: [UInt8] = [
            u.3, u.2, u.1, u.0,
            u.5, u.4,
            u.7, u.6,
            u.8, u.9,
            u.10, u.11, u.12, u.13, u.14, u.15
        ]
        data.replaceSubrange(offset..<(offset + 16), with: bytes)
    }

    private func makeDatum(entryType: UInt16, valueType: UInt16, payload: Data) -> Data {
        let total = UInt16(8 + payload.count)
        var d = Data(count: 8)
        writeUInt16LE(total, into: &d, at: 0)
        writeUInt16LE(entryType, into: &d, at: 2)
        writeUInt16LE(valueType, into: &d, at: 4)
        writeUInt16LE(0, into: &d, at: 6)
        d.append(payload)
        return d
    }

    private func makeCCMBlobData(_ blob: FVEAESCCMBlob) -> Data {
        var d = Data()
        d.append(blob.nonce)
        d.append(blob.mac)
        d.append(blob.ciphertext)
        return d
    }

    /// Synthesizes a valid BitLocker-encrypted `MemoryBlockDevice` wrapping `plaintextVolume` (if provided).
    private func synthesizeBitLockerDevice(
        cipher: BitLockerCipher,
        password: String? = nil,
        recoveryPassword: String? = nil,
        clearKey: Bool = false,
        description: String = "TestBitLocker",
        plaintextVolume: Data? = nil,
        stretchIterations: Int = 16
    ) throws -> (MemoryBlockDevice, UUID) {
        let volumeSize = max(plaintextVolume?.count ?? 0, 256 * 512) // at least 128 KB
        var raw = Data(count: volumeSize)

        let sectorSize = 512
        let volumeGUID = UUID()
        let metadataOffset: UInt64 = 16 * 512 // 8 KB
        let backupBootOffset: UInt64 = 24 * 512 // 12 KB

        // FVEK & VMK
        let fvek = Data((0..<cipher.keyByteLength).map { UInt8(($0 * 7 + 13) & 0xFF) })
        let vmk = Data((0..<32).map { UInt8(($0 * 11 + 5) & 0xFF) })

        // Encrypt plaintext sectors (starting after metadata/backup area or whole volume)
        if let plain = plaintextVolume {
            // Encrypt backup of original boot sector at backupBootOffset
            let origBoot = plain.subdata(in: 0..<512)
            let encBoot = try BitLockerCrypto.encryptSector(
                origBoot,
                sectorOffsetBytes: backupBootOffset,
                cipher: cipher,
                fvek: fvek
            )
            raw.replaceSubrange(Int(backupBootOffset)..<Int(backupBootOffset) + 512, with: encBoot)

            // Encrypt data sectors (skipping sector 0, metadataOffset, backupBootOffset)
            var off = 512
            while off + 512 <= plain.count {
                if UInt64(off) != metadataOffset && UInt64(off) != backupBootOffset {
                    let sec = plain.subdata(in: off..<(off + 512))
                    let enc = try BitLockerCrypto.encryptSector(
                        sec,
                        sectorOffsetBytes: UInt64(off),
                        cipher: cipher,
                        fvek: fvek
                    )
                    raw.replaceSubrange(off..<(off + 512), with: enc)
                }
                off += 512
            }
        }

        // Write BitLocker Boot Sector at offset 0
        raw.replaceSubrange(3..<11, with: bitLockerSignature)
        writeUInt16LE(UInt16(sectorSize), into: &raw, at: 0x0B)
        raw[0x0D] = 8
        writeUInt64LE(UInt64(volumeSize / sectorSize), into: &raw, at: 0x28)
        writeWindowsGUID(volumeGUID, into: &raw, at: 0xA0)
        writeUInt64LE(metadataOffset, into: &raw, at: 0xB0)
        writeUInt64LE(metadataOffset, into: &raw, at: 0xB8)
        writeUInt64LE(metadataOffset, into: &raw, at: 0xC0)

        // Build FVE Metadata Entries
        var entriesData = Data()

        // Description datum
        let descUTF16 = description.data(using: .utf16LittleEndian)!
        entriesData.append(makeDatum(
            entryType: FVEDatumType.unicodeString.rawValue,
            valueType: FVEDatumValueType.unicodeString.rawValue,
            payload: descUTF16
        ))

        // VMK Protector helper
        func appendProtector(type: BitLockerProtectorType, initialHash: Data?, isClear: Bool) throws {
            var vmkPayload = Data(count: 28)
            writeWindowsGUID(UUID(), into: &vmkPayload, at: 0)
            writeUInt16LE(type.rawValue, into: &vmkPayload, at: 26)

            if isClear {
                var keyPayload = Data(count: 4)
                writeUInt32LE(0x2000, into: &keyPayload, at: 0)
                keyPayload.append(vmk)
                vmkPayload.append(makeDatum(
                    entryType: FVEDatumType.key.rawValue,
                    valueType: FVEDatumValueType.key.rawValue,
                    payload: keyPayload
                ))
            } else if let initHash = initialHash {
                let salt = Data(repeating: 0x42, count: 16)
                var stretchPayload = Data(count: 4)
                writeUInt32LE(0x1000, into: &stretchPayload, at: 0)
                stretchPayload.append(salt)
                vmkPayload.append(makeDatum(
                    entryType: FVEDatumType.stretchKey.rawValue,
                    valueType: FVEDatumValueType.stretchKey.rawValue,
                    payload: stretchPayload
                ))

                let stretched = try BitLockerCrypto.stretchKey(
                    initialHash: initHash,
                    salt: salt,
                    iterations: stretchIterations
                )
                var innerVMK = Data(count: 12) // 12-byte datum header before 32-byte VMK
                innerVMK.append(vmk)
                let nonce = Data(repeating: 0x11, count: 12)
                let blob = try BitLockerCrypto.aesCCMEncrypt(key: stretched, nonce: nonce, plaintext: innerVMK)
                vmkPayload.append(makeDatum(
                    entryType: FVEDatumType.aesCcmEncrypted.rawValue,
                    valueType: FVEDatumValueType.aesCcmEncrypted.rawValue,
                    payload: makeCCMBlobData(blob)
                ))
            }

            entriesData.append(makeDatum(
                entryType: FVEDatumType.vmk.rawValue,
                valueType: FVEDatumValueType.vmk.rawValue,
                payload: vmkPayload
            ))
        }

        if let password {
            try appendProtector(
                type: .userPassword,
                initialHash: BitLockerCrypto.initialHashFromPassword(password),
                isClear: false
            )
        }
        if let recoveryPassword {
            try appendProtector(
                type: .recoveryPassword,
                initialHash: try BitLockerCrypto.initialHashFromRecoveryPassword(recoveryPassword),
                isClear: false
            )
        }
        if clearKey {
            try appendProtector(type: .clearKey, initialHash: nil, isClear: true)
        }

        // Encrypted FVEK datum
        var innerFVEK = Data(count: 12)
        innerFVEK.append(fvek)
        let fvekBlob = try BitLockerCrypto.aesCCMEncrypt(
            key: vmk,
            nonce: Data(repeating: 0x22, count: 12),
            plaintext: innerFVEK
        )
        entriesData.append(makeDatum(
            entryType: 0x000B,
            valueType: FVEDatumValueType.aesCcmEncrypted.rawValue,
            payload: makeCCMBlobData(fvekBlob)
        ))

        // FVE Block Header (64 bytes) + FVE Info Header (48 bytes)
        let infoHeaderSize = 48
        let totalMetadataSize = infoHeaderSize + entriesData.count
        var fveBlock = Data(count: 64 + infoHeaderSize)
        fveBlock.replaceSubrange(0..<8, with: bitLockerSignature)
        writeUInt64LE(UInt64(volumeSize), into: &fveBlock, at: 0x10)
        writeUInt64LE(plaintextVolume != nil ? backupBootOffset : 0, into: &fveBlock, at: 0x38)

        let infoBase = 0x40
        writeUInt32LE(UInt32(totalMetadataSize), into: &fveBlock, at: infoBase + 0x00)
        writeUInt32LE(1, into: &fveBlock, at: infoBase + 0x04)
        writeUInt32LE(UInt32(infoHeaderSize), into: &fveBlock, at: infoBase + 0x08)
        writeUInt32LE(UInt32(totalMetadataSize), into: &fveBlock, at: infoBase + 0x0C)
        writeWindowsGUID(volumeGUID, into: &fveBlock, at: infoBase + 0x10)
        writeUInt32LE(cipher.rawValue, into: &fveBlock, at: infoBase + 0x24)
        fveBlock.append(entriesData)

        raw.replaceSubrange(Int(metadataOffset)..<(Int(metadataOffset) + fveBlock.count), with: fveBlock)
        return (MemoryBlockDevice(data: raw, sectorSize: 512), volumeGUID)
    }

    /// Synthesizes a valid NTFS volume with `$Volume`, Root Dir (`$INDEX_ROOT`), a resident file,
    /// an optional Dirty Bit, and an optional `hiberfil.sys` file.
    private func synthesizeNTFSImage(
        volumeLabel: String = "WinData",
        dirtyBit: Bool = false,
        withHibernation: Bool = false
    ) -> Data {
        let sectorSize = 512
        let spc = 8 // 4096-byte clusters
        let clusterSize = sectorSize * spc
        let totalClusters = 64
        var img = Data(count: totalClusters * clusterSize) // 256 KB

        // Boot Sector
        img.replaceSubrange(3..<11, with: ntfsOEMSignature)
        writeUInt16LE(UInt16(sectorSize), into: &img, at: 0x0B)
        img[0x0D] = UInt8(spc)
        writeUInt64LE(UInt64(totalClusters * spc), into: &img, at: 0x28)
        let mftCluster: UInt64 = 40 // offset 40 * 4096 = 163,840 (well past BitLocker metadata/backup offsets)
        writeUInt64LE(mftCluster, into: &img, at: 0x30)
        writeUInt64LE(mftCluster + 4, into: &img, at: 0x38)
        img[0x40] = UInt8(bitPattern: Int8(-10)) // 1024-byte MFT record
        img[0x44] = UInt8(bitPattern: Int8(-12)) // 4096-byte index block

        func writeMFTRecord(_ index: UInt64, isDir: Bool, attributes: [Data]) {
            let mftOffset = Int(mftCluster) * clusterSize + Int(index) * 1024
            var rec = Data(count: 1024)
            rec.replaceSubrange(0..<4, with: Data("FILE".utf8))
            writeUInt16LE(48, into: &rec, at: 0x04) // USA offset
            writeUInt16LE(3, into: &rec, at: 0x06)  // USA count (header + 2 sectors)
            writeUInt16LE(56, into: &rec, at: 0x14) // first attribute offset
            writeUInt16LE(isDir ? 0x03 : 0x01, into: &rec, at: 0x16)

            var cursor = 56
            for attr in attributes {
                rec.replaceSubrange(cursor..<(cursor + attr.count), with: attr)
                cursor += attr.count
            }
            writeUInt32LE(0xFFFF_FFFF, into: &rec, at: cursor)

            // Populate valid USA fixups
            let usn: UInt16 = 0x0001
            writeUInt16LE(usn, into: &rec, at: 48)
            writeUInt16LE(0x0000, into: &rec, at: 50)
            writeUInt16LE(0x0000, into: &rec, at: 52)
            writeUInt16LE(usn, into: &rec, at: 510)
            writeUInt16LE(usn, into: &rec, at: 1022)

            img.replaceSubrange(mftOffset..<(mftOffset + 1024), with: rec)
        }

        func makeResidentAttr(type: UInt32, payload: Data) -> Data {
            let totalLen = ((24 + payload.count) + 7) & ~7
            var attr = Data(count: totalLen)
            writeUInt32LE(type, into: &attr, at: 0)
            writeUInt32LE(UInt32(totalLen), into: &attr, at: 4)
            attr[8] = 0 // resident
            writeUInt32LE(UInt32(payload.count), into: &attr, at: 16)
            writeUInt16LE(24, into: &attr, at: 20)
            attr.replaceSubrange(24..<(24 + payload.count), with: payload)
            return attr
        }

        // MFT #3: $Volume
        let labelData = volumeLabel.data(using: .utf16LittleEndian)!
        var volInfoData = Data(count: 12)
        volInfoData[8] = 3 // NTFS major version
        volInfoData[9] = 1 // NTFS minor version
        writeUInt16LE(dirtyBit ? 0x0001 : 0x0000, into: &volInfoData, at: 10)
        writeMFTRecord(3, isDir: false, attributes: [
            makeResidentAttr(type: NTFSAttributeType.volumeName.rawValue, payload: labelData),
            makeResidentAttr(type: NTFSAttributeType.volumeInformation.rawValue, payload: volInfoData)
        ])

        // MFT #12: Sample file "hello.txt"
        let helloData = Data("Hello BitLocker NTFS!".utf8)
        writeMFTRecord(12, isDir: false, attributes: [
            makeResidentAttr(type: NTFSAttributeType.data.rawValue, payload: helloData)
        ])

        // MFT #13: Optional hiberfil.sys
        if withHibernation {
            let hibrData = Data("HIBR_FAST_STARTUP_STATE".utf8)
            writeMFTRecord(13, isDir: false, attributes: [
                makeResidentAttr(type: NTFSAttributeType.data.rawValue, payload: hibrData)
            ])
        }

        // Build $INDEX_ROOT entries for Root Dir (MFT #5)
        func makeIndexEntry(mftRef: UInt64, name: String, fileSize: UInt64) -> Data {
            let nameUTF16 = name.data(using: .utf16LittleEndian)!
            let streamLen = 66 + nameUTF16.count
            let entryLen = ((16 + streamLen) + 7) & ~7
            var entry = Data(count: entryLen)
            writeUInt64LE(mftRef, into: &entry, at: 0)
            writeUInt16LE(UInt16(entryLen), into: &entry, at: 8)
            writeUInt16LE(UInt16(streamLen), into: &entry, at: 10)
            writeUInt32LE(0, into: &entry, at: 12)
            writeUInt64LE(fileSize, into: &entry, at: 16 + 48)
            entry[16 + 64] = UInt8(name.utf16.count)
            entry[16 + 65] = 1 // Win32 namespace
            entry.replaceSubrange((16 + 66)..<(16 + 66 + nameUTF16.count), with: nameUTF16)
            return entry
        }

        var entriesBlob = Data()
        entriesBlob.append(makeIndexEntry(mftRef: 12, name: "hello.txt", fileSize: UInt64(helloData.count)))
        if withHibernation {
            entriesBlob.append(makeIndexEntry(mftRef: 13, name: "hiberfil.sys", fileSize: 23))
        }
        // End-of-index marker entry
        var endEntry = Data(count: 16)
        writeUInt16LE(16, into: &endEntry, at: 8)
        writeUInt32LE(0x0002, into: &endEntry, at: 12) // isLast flag
        entriesBlob.append(endEntry)

        // $INDEX_ROOT = 16B header + 16B Index Node Header + entries
        var idxRootPayload = Data(count: 32)
        writeUInt32LE(0x30, into: &idxRootPayload, at: 0) // indexed attr = $FILE_NAME
        writeUInt32LE(4096, into: &idxRootPayload, at: 8)
        writeUInt32LE(16, into: &idxRootPayload, at: 16) // entries offset from node header
        writeUInt32LE(UInt32(16 + entriesBlob.count), into: &idxRootPayload, at: 20)
        idxRootPayload.append(entriesBlob)

        writeMFTRecord(5, isDir: true, attributes: [
            makeResidentAttr(type: NTFSAttributeType.indexRoot.rawValue, payload: idxRootPayload)
        ])

        return img
    }

    // MARK: - BitLockerCore Tests

    func testRecoveryPasswordValidationAndDerivation() throws {
        // 8 groups of 6 digits each divisible by 11 (e.g., 000011 * 11 -> 000121)
        let validKey = "000121-000242-000363-000484-000605-000726-000847-000968"
        let hash = try BitLockerCrypto.initialHashFromRecoveryPassword(validKey)
        XCTAssertEqual(hash.count, 32)

        // Invalid checksum (not divisible by 11)
        XCTAssertThrowsError(
            try BitLockerCrypto.initialHashFromRecoveryPassword("000122-000242-000363-000484-000605-000726-000847-000968")
        )
        // Wrong digit count
        XCTAssertThrowsError(
            try BitLockerCrypto.initialHashFromRecoveryPassword("123456")
        )
    }

    func testBitLockerAESXTS256PasswordUnlockAndSectorRoundTrip() throws {
        let (rawDevice, guid) = try synthesizeBitLockerDevice(
            cipher: .aesXts256,
            password: "MySecurePassword!2026",
            description: "WorkSSD"
        )

        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        XCTAssertEqual(blDevice.metadata.volumeGUID, guid)
        XCTAssertEqual(blDevice.metadata.description, "WorkSSD")
        XCTAssertEqual(blDevice.metadata.cipher, .aesXts256)
        XCTAssertFalse(blDevice.isUnlocked)

        // Wrong password must fail
        XCTAssertThrowsError(try blDevice.unlock(password: "WrongPassword"))

        // Correct password unlocks
        try blDevice.unlock(password: "MySecurePassword!2026")
        XCTAssertTrue(blDevice.isUnlocked)

        // Sector write + read round-trip at offset 32 KB (away from metadata)
        let testOffset: UInt64 = 64 * 512
        let payload = Data("BitLocker AES-XTS-256 Transparent I/O Payload!".utf8)
        try blDevice.write(payload, at: testOffset)
        let readBack = try blDevice.read(at: testOffset, length: payload.count)
        XCTAssertEqual(readBack, payload)

        // Underlying raw device must NOT contain plaintext
        let rawSector = try rawDevice.read(at: testOffset, length: 512)
        XCTAssertNil(rawSector.range(of: payload))

        // Wipe keys on unmount/sleep
        blDevice.wipeKeys()
        XCTAssertFalse(blDevice.isUnlocked)
        XCTAssertThrowsError(try blDevice.read(at: testOffset, length: 16))
    }

    func testBitLockerAESCBC128RecoveryKeyUnlock() throws {
        let recoveryKey = "000121-000242-000363-000484-000605-000726-000847-000968"
        let (rawDevice, _) = try synthesizeBitLockerDevice(
            cipher: .aesCbc128,
            recoveryPassword: recoveryKey
        )

        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        try blDevice.unlock(recoveryPassword: recoveryKey)
        XCTAssertTrue(blDevice.isUnlocked)

        let testOffset: UInt64 = 80 * 512
        let payload = Data(repeating: 0xA5, count: 1024)
        try blDevice.write(payload, at: testOffset)
        XCTAssertEqual(try blDevice.read(at: testOffset, length: 1024), payload)
    }

    func testBitLockerClearKeyAutoUnlock() throws {
        let (rawDevice, _) = try synthesizeBitLockerDevice(
            cipher: .aesXts128,
            clearKey: true
        )
        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        XCTAssertTrue(try blDevice.unlockWithClearKeyIfPresent())
        XCTAssertTrue(blDevice.isUnlocked)
    }

    // MARK: - NTFSCore Tests

    func testNTFSVolumeParsingAndReadWrite() throws {
        let ntfsData = synthesizeNTFSImage(volumeLabel: "MyNTFS", dirtyBit: false, withHibernation: false)
        let dev = MemoryBlockDevice(data: ntfsData, sectorSize: 512)
        let ntfs = try NTFSVolume(device: dev)

        XCTAssertEqual(ntfs.volumeName, "MyNTFS")
        XCTAssertFalse(ntfs.isReadOnly)

        let entries = try ntfs.listDirectory()
        XCTAssertEqual(entries.map(\.name), ["hello.txt"])

        let content = try ntfs.readFile(recordNumber: 12, offset: 0, length: 21)
        XCTAssertEqual(String(data: content, encoding: .utf8), "Hello BitLocker NTFS!")

        // In-place resident file write
        let updated = Data("Updated NTFS Content!".utf8)
        try ntfs.writeFile(recordNumber: 12, data: updated, offset: 0)
        let readAfterWrite = try ntfs.readFile(recordNumber: 12, offset: 0, length: updated.count)
        XCTAssertEqual(readAfterWrite, updated)
    }

    func testNTFSDirtyBitAndHibernationReadOnlyProtection() throws {
        let dirtyData = synthesizeNTFSImage(dirtyBit: true, withHibernation: false)
        let dirtyVol = try NTFSVolume(device: MemoryBlockDevice(data: dirtyData, sectorSize: 512))
        XCTAssertTrue(dirtyVol.isReadOnly)
        XCTAssertTrue(dirtyVol.volumeFlags.contains(.isDirty))
        XCTAssertThrowsError(try dirtyVol.writeFile(recordNumber: 12, data: Data("X".utf8), offset: 0))

        let hiberData = synthesizeNTFSImage(dirtyBit: false, withHibernation: true)
        let hiberVol = try NTFSVolume(device: MemoryBlockDevice(data: hiberData, sectorSize: 512))
        XCTAssertTrue(hiberVol.isReadOnly)
        XCTAssertTrue(hiberVol.hasHibernationState)
        XCTAssertThrowsError(try hiberVol.writeFile(recordNumber: 12, data: Data("X".utf8), offset: 0))
    }

    // MARK: - End-to-End BitLocker + NTFS Nested Volume Integration Test

    func testEndToEndBitLockerWrappedNTFSVolume() throws {
        let ntfsPlain = synthesizeNTFSImage(volumeLabel: "EncryptedNTFS", dirtyBit: false, withHibernation: false)
        let (encryptedDisk, guid) = try synthesizeBitLockerDevice(
            cipher: .aesXts256,
            password: "EndToEndPassword",
            description: "Win11_Data",
            plaintextVolume: ntfsPlain
        )

        // 1. Probe physical sector 0: must detect BitLocker, not plain NTFS
        let sector0 = try encryptedDisk.read(at: 0, length: 512)
        XCTAssertTrue(BitLockerParser.isBitLockerBootSector(sector0))
        XCTAssertFalse(NTFSVolume.isNTFSBootSector(sector0))

        // 2. Unlock BitLocker layer
        let blDevice = try BitLockerBlockDevice(underlying: encryptedDisk, stretchIterations: 16)
        XCTAssertEqual(blDevice.metadata.volumeGUID, guid)
        try blDevice.unlock(password: "EndToEndPassword")

        // 3. Mount NTFS layer transparently on top of BitLockerBlockDevice
        let ntfs = try NTFSVolume(device: blDevice)
        XCTAssertEqual(ntfs.volumeName, "EncryptedNTFS")
        XCTAssertFalse(ntfs.isReadOnly)

        let entries = try ntfs.listDirectory()
        XCTAssertEqual(entries.first?.name, "hello.txt")

        let fileContent = try ntfs.readFile(recordNumber: 12, offset: 0, length: 21)
        XCTAssertEqual(String(data: fileContent, encoding: .utf8), "Hello BitLocker NTFS!")

        // 4. Write through NTFS -> BitLocker -> Encrypted Disk
        let newContent = Data("Written via BitLocker".utf8)
        try ntfs.writeFile(recordNumber: 12, data: newContent, offset: 0)
        XCTAssertEqual(try ntfs.readFile(recordNumber: 12, offset: 0, length: newContent.count), newContent)

        // 5. Ensure -FVE-FS- header at sector 0 was preserved intact for Windows interoperability
        let postWriteSector0 = try encryptedDisk.read(at: 0, length: 512)
        XCTAssertTrue(BitLockerParser.isBitLockerBootSector(postWriteSector0))
    }
}
