import Foundation
import Darwin
import Shared
import BitLockerCore
import NTFSCore

struct TestFailure: Error, CustomStringConvertible {
    let description: String
}

func check(_ condition: Bool, _ message: String) throws {
    if !condition {
        throw TestFailure(description: message)
    }
}

func checkEqual<T: Equatable>(_ a: T, _ b: T, _ message: String) throws {
    if a != b {
        throw TestFailure(description: "\(message): expected \(b), got \(a)")
    }
}

func checkThrows(_ message: String, _ block: () throws -> Void) throws {
    do {
        try block()
        throw TestFailure(description: "Expected error to be thrown: \(message)")
    } catch is TestFailure {
        throw TestFailure(description: "Expected error to be thrown: \(message)")
    } catch {
        // Expected
    }
}

// MARK: - Synthetic Volume Builders

func writeUInt16LE(_ value: UInt16, into data: inout Data, at offset: Int) {
    data[offset] = UInt8(value & 0xFF)
    data[offset + 1] = UInt8((value >> 8) & 0xFF)
}

func writeUInt32LE(_ value: UInt32, into data: inout Data, at offset: Int) {
    data[offset] = UInt8(value & 0xFF)
    data[offset + 1] = UInt8((value >> 8) & 0xFF)
    data[offset + 2] = UInt8((value >> 16) & 0xFF)
    data[offset + 3] = UInt8((value >> 24) & 0xFF)
}

func writeUInt64LE(_ value: UInt64, into data: inout Data, at offset: Int) {
    writeUInt32LE(UInt32(value & 0xFFFF_FFFF), into: &data, at: offset)
    writeUInt32LE(UInt32((value >> 32) & 0xFFFF_FFFF), into: &data, at: offset + 4)
}

func writeWindowsGUID(_ uuid: UUID, into data: inout Data, at offset: Int) {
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

func makeDatum(entryType: UInt16, valueType: UInt16, payload: Data) -> Data {
    let total = UInt16(8 + payload.count)
    var d = Data(count: 8)
    writeUInt16LE(total, into: &d, at: 0)
    writeUInt16LE(entryType, into: &d, at: 2)
    writeUInt16LE(valueType, into: &d, at: 4)
    writeUInt16LE(0, into: &d, at: 6)
    d.append(payload)
    return d
}

func makeCCMBlobData(_ blob: FVEAESCCMBlob) -> Data {
    var d = Data()
    d.append(blob.nonce)
    d.append(blob.mac)
    d.append(blob.ciphertext)
    return d
}

func synthesizeBitLockerDevice(
    cipher: BitLockerCipher,
    password: String? = nil,
    recoveryPassword: String? = nil,
    clearKey: Bool = false,
    description: String = "TestBitLocker",
    plaintextVolume: Data? = nil,
    stretchIterations: Int = 16
) throws -> (MemoryBlockDevice, UUID) {
    let volumeSize = max(plaintextVolume?.count ?? 0, 256 * 512)
    var raw = Data(count: volumeSize)

    let sectorSize = 512
    let volumeGUID = UUID()
    let metadataOffset: UInt64 = 16 * 512
    let backupBootOffset: UInt64 = 24 * 512

    let fvek = Data((0..<cipher.keyByteLength).map { UInt8(($0 * 7 + 13) & 0xFF) })
    let vmk = Data((0..<32).map { UInt8(($0 * 11 + 5) & 0xFF) })

    if let plain = plaintextVolume {
        let origBoot = plain.subdata(in: 0..<512)
        let encBoot = try BitLockerCrypto.encryptSector(
            origBoot,
            sectorOffsetBytes: backupBootOffset,
            cipher: cipher,
            fvek: fvek
        )
        raw.replaceSubrange(Int(backupBootOffset)..<(Int(backupBootOffset) + 512), with: encBoot)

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

    raw.replaceSubrange(3..<11, with: bitLockerSignature)
    writeUInt16LE(UInt16(sectorSize), into: &raw, at: 0x0B)
    raw[0x0D] = 8
    writeUInt64LE(UInt64(volumeSize / sectorSize), into: &raw, at: 0x28)
    writeWindowsGUID(volumeGUID, into: &raw, at: 0xA0)
    writeUInt64LE(metadataOffset, into: &raw, at: 0xB0)
    writeUInt64LE(metadataOffset, into: &raw, at: 0xB8)
    writeUInt64LE(metadataOffset, into: &raw, at: 0xC0)

    var entriesData = Data()
    let descUTF16 = description.data(using: .utf16LittleEndian)!
    entriesData.append(makeDatum(
        entryType: FVEDatumType.unicodeString.rawValue,
        valueType: FVEDatumValueType.unicodeString.rawValue,
        payload: descUTF16
    ))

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
            var innerVMK = Data(count: 12)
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

func synthesizeNTFSImage(
    volumeLabel: String = "WinData",
    dirtyBit: Bool = false,
    withHibernation: Bool = false
) -> Data {
    let sectorSize = 512
    let spc = 8
    let clusterSize = sectorSize * spc
    let totalClusters = 64
    var img = Data(count: totalClusters * clusterSize)

    img.replaceSubrange(3..<11, with: ntfsOEMSignature)
    writeUInt16LE(UInt16(sectorSize), into: &img, at: 0x0B)
    img[0x0D] = UInt8(spc)
    writeUInt64LE(UInt64(totalClusters * spc), into: &img, at: 0x28)
    let mftCluster: UInt64 = 40
    writeUInt64LE(mftCluster, into: &img, at: 0x30)
    writeUInt64LE(mftCluster + 4, into: &img, at: 0x38)
    img[0x40] = UInt8(bitPattern: Int8(-10))
    img[0x44] = UInt8(bitPattern: Int8(-12))

    func writeMFTRecord(_ index: UInt64, isDir: Bool, attributes: [Data]) {
        let mftOffset = Int(mftCluster) * clusterSize + Int(index) * 1024
        var rec = Data(count: 1024)
        rec.replaceSubrange(0..<4, with: Data("FILE".utf8))
        writeUInt16LE(48, into: &rec, at: 0x04)
        writeUInt16LE(3, into: &rec, at: 0x06)
        writeUInt16LE(56, into: &rec, at: 0x14)
        writeUInt16LE(isDir ? 0x03 : 0x01, into: &rec, at: 0x16)

        var cursor = 56
        for attr in attributes {
            rec.replaceSubrange(cursor..<(cursor + attr.count), with: attr)
            cursor += attr.count
        }
        writeUInt32LE(0xFFFF_FFFF, into: &rec, at: cursor)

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
        attr[8] = 0
        writeUInt32LE(UInt32(payload.count), into: &attr, at: 16)
        writeUInt16LE(24, into: &attr, at: 20)
        attr.replaceSubrange(24..<(24 + payload.count), with: payload)
        return attr
    }

    let labelData = volumeLabel.data(using: .utf16LittleEndian)!
    var volInfoData = Data(count: 12)
    volInfoData[8] = 3
    volInfoData[9] = 1
    writeUInt16LE(dirtyBit ? 0x0001 : 0x0000, into: &volInfoData, at: 10)
    writeMFTRecord(3, isDir: false, attributes: [
        makeResidentAttr(type: NTFSAttributeType.volumeName.rawValue, payload: labelData),
        makeResidentAttr(type: NTFSAttributeType.volumeInformation.rawValue, payload: volInfoData)
    ])

    let helloData = Data("Hello BitLocker NTFS!".utf8)
    writeMFTRecord(12, isDir: false, attributes: [
        makeResidentAttr(type: NTFSAttributeType.data.rawValue, payload: helloData)
    ])

    if withHibernation {
        let hibrData = Data("HIBR_FAST_STARTUP_STATE".utf8)
        writeMFTRecord(13, isDir: false, attributes: [
            makeResidentAttr(type: NTFSAttributeType.data.rawValue, payload: hibrData)
        ])
    }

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
        entry[16 + 65] = 1
        entry.replaceSubrange((16 + 66)..<(16 + 66 + nameUTF16.count), with: nameUTF16)
        return entry
    }

    var entriesBlob = Data()
    entriesBlob.append(makeIndexEntry(mftRef: 12, name: "hello.txt", fileSize: UInt64(helloData.count)))
    if withHibernation {
        entriesBlob.append(makeIndexEntry(mftRef: 13, name: "hiberfil.sys", fileSize: 23))
    }
    var endEntry = Data(count: 16)
    writeUInt16LE(16, into: &endEntry, at: 8)
    writeUInt32LE(0x0002, into: &endEntry, at: 12)
    entriesBlob.append(endEntry)

    var idxRootPayload = Data(count: 32)
    writeUInt32LE(0x30, into: &idxRootPayload, at: 0)
    writeUInt32LE(4096, into: &idxRootPayload, at: 8)
    writeUInt32LE(16, into: &idxRootPayload, at: 16)
    writeUInt32LE(UInt32(16 + entriesBlob.count), into: &idxRootPayload, at: 20)
    idxRootPayload.append(entriesBlob)

    writeMFTRecord(5, isDir: true, attributes: [
        makeResidentAttr(type: NTFSAttributeType.indexRoot.rawValue, payload: idxRootPayload)
    ])

    return img
}

// MARK: - Test Cases

let tests: [(String, () throws -> Void)] = [
    ("testRecoveryPasswordValidationAndDerivation", {
        let validKey = "000121-000242-000363-000484-000605-000726-000847-000968"
        let hash = try BitLockerCrypto.initialHashFromRecoveryPassword(validKey)
        try checkEqual(hash.count, 32, "SHA-256 hash length")
        try checkThrows("Invalid checksum") {
            _ = try BitLockerCrypto.initialHashFromRecoveryPassword("000122-000242-000363-000484-000605-000726-000847-000968")
        }
        try checkThrows("Short key") {
            _ = try BitLockerCrypto.initialHashFromRecoveryPassword("123456")
        }
    }),
    ("testBitLockerAESXTS256PasswordUnlockAndSectorRoundTrip", {
        let (rawDevice, guid) = try synthesizeBitLockerDevice(
            cipher: .aesXts256,
            password: "MySecurePassword!2026",
            description: "WorkSSD"
        )
        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        try checkEqual(blDevice.metadata.volumeGUID, guid, "Volume GUID match")
        try checkEqual(blDevice.metadata.description, "WorkSSD", "Description match")
        try checkEqual(blDevice.metadata.cipher, .aesXts256, "Cipher match")
        try check(!blDevice.isUnlocked, "Should start locked")

        try checkThrows("Wrong password") {
            try blDevice.unlock(password: "WrongPassword")
        }

        try blDevice.unlock(password: "MySecurePassword!2026")
        try check(blDevice.isUnlocked, "Should be unlocked")

        let testOffset: UInt64 = 64 * 512
        let payload = Data("BitLocker AES-XTS-256 Transparent I/O Payload!".utf8)
        try blDevice.write(payload, at: testOffset)
        let readBack = try blDevice.read(at: testOffset, length: payload.count)
        try checkEqual(readBack, payload, "Encrypted sector write/read round-trip")

        let rawSector = try rawDevice.read(at: testOffset, length: 512)
        try check(rawSector.range(of: payload) == nil, "Raw disk must not contain plaintext")

        blDevice.wipeKeys()
        try check(!blDevice.isUnlocked, "Should be locked after wipeKeys")
        try checkThrows("Read after wipeKeys") {
            _ = try blDevice.read(at: testOffset, length: 16)
        }
    }),
    ("testBitLockerAESCBC128RecoveryKeyUnlock", {
        let recoveryKey = "000121-000242-000363-000484-000605-000726-000847-000968"
        let (rawDevice, _) = try synthesizeBitLockerDevice(
            cipher: .aesCbc128,
            recoveryPassword: recoveryKey
        )
        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        try blDevice.unlock(recoveryPassword: recoveryKey)
        try check(blDevice.isUnlocked, "Unlocked via recovery key")

        let testOffset: UInt64 = 80 * 512
        let payload = Data(repeating: 0xA5, count: 1024)
        try blDevice.write(payload, at: testOffset)
        try checkEqual(try blDevice.read(at: testOffset, length: 1024), payload, "AES-CBC-128 round-trip")
    }),
    ("testBitLockerClearKeyAutoUnlock", {
        let (rawDevice, _) = try synthesizeBitLockerDevice(cipher: .aesXts128, clearKey: true)
        let blDevice = try BitLockerBlockDevice(underlying: rawDevice, stretchIterations: 16)
        try check(try blDevice.unlockWithClearKeyIfPresent(), "Clear key auto-unlock")
        try check(blDevice.isUnlocked, "Unlocked via clear key")
    }),
    ("testNTFSVolumeParsingAndReadWrite", {
        let ntfsData = synthesizeNTFSImage(volumeLabel: "MyNTFS", dirtyBit: false, withHibernation: false)
        let ntfs = try NTFSVolume(device: MemoryBlockDevice(data: ntfsData, sectorSize: 512))
        try checkEqual(ntfs.volumeName, "MyNTFS", "NTFS Volume Name")
        try check(!ntfs.isReadOnly, "Clean NTFS should be writable")

        let entries = try ntfs.listDirectory()
        try checkEqual(entries.map(\.name), ["hello.txt"], "Root directory listing")

        let content = try ntfs.readFile(recordNumber: 12, offset: 0, length: 21)
        try checkEqual(String(data: content, encoding: .utf8), "Hello BitLocker NTFS!", "Resident file read")

        let updated = Data("Updated NTFS Content!".utf8)
        try ntfs.writeFile(recordNumber: 12, data: updated, offset: 0)
        let readAfter = try ntfs.readFile(recordNumber: 12, offset: 0, length: updated.count)
        try checkEqual(readAfter, updated, "Resident file write")
    }),
    ("testNTFSDirtyBitAndHibernationReadOnlyProtection", {
        let dirtyData = synthesizeNTFSImage(dirtyBit: true, withHibernation: false)
        let dirtyVol = try NTFSVolume(device: MemoryBlockDevice(data: dirtyData, sectorSize: 512))
        try check(dirtyVol.isReadOnly, "Dirty bit must force read-only")
        try check(dirtyVol.volumeFlags.contains(.isDirty), "Dirty flag must be detected")
        try checkThrows("Write on dirty volume") {
            try dirtyVol.writeFile(recordNumber: 12, data: Data("X".utf8), offset: 0)
        }

        let hiberData = synthesizeNTFSImage(dirtyBit: false, withHibernation: true)
        let hiberVol = try NTFSVolume(device: MemoryBlockDevice(data: hiberData, sectorSize: 512))
        try check(hiberVol.isReadOnly, "Hibernation state must force read-only")
        try check(hiberVol.hasHibernationState, "Hibernation state must be detected")
        try checkThrows("Write on hibernated volume") {
            try hiberVol.writeFile(recordNumber: 12, data: Data("X".utf8), offset: 0)
        }
    }),
    ("testEndToEndBitLockerWrappedNTFSVolume", {
        let ntfsPlain = synthesizeNTFSImage(volumeLabel: "EncryptedNTFS", dirtyBit: false, withHibernation: false)
        let (encryptedDisk, guid) = try synthesizeBitLockerDevice(
            cipher: .aesXts256,
            password: "EndToEndPassword",
            description: "Win11_Data",
            plaintextVolume: ntfsPlain
        )

        let sector0 = try encryptedDisk.read(at: 0, length: 512)
        try check(BitLockerParser.isBitLockerBootSector(sector0), "Sector 0 must be -FVE-FS-")
        try check(!NTFSVolume.isNTFSBootSector(sector0), "Sector 0 must not expose plain NTFS")

        let blDevice = try BitLockerBlockDevice(underlying: encryptedDisk, stretchIterations: 16)
        try checkEqual(blDevice.metadata.volumeGUID, guid, "GUID match")
        try blDevice.unlock(password: "EndToEndPassword")

        let ntfs = try NTFSVolume(device: blDevice)
        try checkEqual(ntfs.volumeName, "EncryptedNTFS", "Inner NTFS volume name")
        try check(!ntfs.isReadOnly, "Unlocked clean BitLocker+NTFS should be writable")

        let entries = try ntfs.listDirectory()
        try checkEqual(entries.first?.name, "hello.txt", "Inner NTFS directory listing")

        let newContent = Data("Written via BitLocker".utf8)
        try ntfs.writeFile(recordNumber: 12, data: newContent, offset: 0)
        try checkEqual(
            try ntfs.readFile(recordNumber: 12, offset: 0, length: newContent.count),
            newContent,
            "End-to-end encrypted NTFS write/read"
        )

        let postWriteSector0 = try encryptedDisk.read(at: 0, length: 512)
        try check(BitLockerParser.isBitLockerBootSector(postWriteSector0), "-FVE-FS- header preserved after write")
    }),
    ("testLocalEncryptedVaultAnd48HourExpiration", {
        final class Clock: @unchecked Sendable {
            var now: Date = Date(timeIntervalSince1970: 1_700_000_000)
        }
        let clock = Clock()
        let tempVault = FileManager.default.temporaryDirectory
            .appendingPathComponent("test_vault_\(UUID().uuidString).enc")
        defer { try? FileManager.default.removeItem(at: tempVault) }

        let store = KeychainStore(vaultURL: tempVault, nowProvider: { clock.now })
        let guid = UUID().uuidString
        let secret = "SuperSecretBitLockerPwd!"
        try store.saveCredential(StoredUnlockCredential(kind: .userPassword, secret: secret), forVolumeGUID: guid)

        let rawEncrypted = try Data(contentsOf: tempVault)
        try check(rawEncrypted.range(of: Data(secret.utf8)) == nil, "Vault on disk must be encrypted")

        // Still valid at 47h 59m
        clock.now = clock.now.addingTimeInterval(47 * 3600 + 59 * 60)
        let loaded = store.loadCredential(forVolumeGUID: guid)
        try checkEqual(loaded?.secret, secret, "Credential valid before 48h")

        // Expired and wiped at 48h 1s
        clock.now = Date(timeIntervalSince1970: 1_700_000_000 + 48 * 3600 + 1)
        let expired = store.loadCredential(forVolumeGUID: guid)
        try check(expired == nil, "Credential must expire after 48 hours")
        try check(!FileManager.default.fileExists(atPath: tempVault.path), "Vault file must be deleted when empty/expired")
    }),
    ("testServeReadOnlySocketExitsOnDisconnectAndRejectsBadPaths", {
        // 1. Verify FileHandleBlockDevice.close() rejects subsequent reads
        let imgURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("test_ro_\(UUID().uuidString).img")
        let pattern = Data("BITLOCKER_SOCKET_TEST_PAYLOAD_512".utf8)
        var imgData = Data(count: 8192)
        imgData.replaceSubrange(512..<(512 + pattern.count), with: pattern)
        try imgData.write(to: imgURL)
        defer { try? FileManager.default.removeItem(at: imgURL) }

        let fileDev = try FileHandleBlockDevice(url: imgURL, readOnly: true)
        try checkEqual(try fileDev.read(at: 512, length: pattern.count), pattern, "Read before close")
        fileDev.close()
        try checkThrows("Read after FileHandleBlockDevice.close()") {
            _ = try fileDev.read(at: 512, length: 16)
        }

        // 2. If sibling blntfs binary exists, test serve-ro socket path validation & exit-on-disconnect
        if let runnerExec = Bundle.main.executableURL {
            let blntfsURL = runnerExec.deletingLastPathComponent().appendingPathComponent("blntfs")
            if FileManager.default.isExecutableFile(atPath: blntfsURL.path) {
                let badProc = Process()
                badProc.executableURL = blntfsURL
                badProc.arguments = ["serve-ro", imgURL.path, "--socket", "/etc/passwd"]
                badProc.standardOutput = Pipe()
                badProc.standardError = Pipe()
                try badProc.run()
                badProc.waitUntilExit()
                try check(badProc.terminationStatus != 0, "serve-ro must reject unsafe socket paths like /etc/passwd")

                let token = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8))
                let tmpDir = ProcessInfo.processInfo.environment["TMPDIR"] ?? NSTemporaryDirectory()
                let sockPath = URL(fileURLWithPath: tmpDir)
                    .appendingPathComponent("blntfs_\(ProcessInfo.processInfo.processIdentifier)_\(token).sock")
                    .path
                defer { unlink(sockPath) }

                let srvProc = Process()
                srvProc.executableURL = blntfsURL
                srvProc.arguments = ["serve-ro", imgURL.path, "--socket", sockPath]
                srvProc.standardOutput = Pipe()
                srvProc.standardError = Pipe()
                try srvProc.run()
                defer {
                    if srvProc.isRunning { srvProc.terminate() }
                }

                let deadline = Date().addingTimeInterval(3.0)
                while Date() < deadline && access(sockPath, F_OK) != 0 {
                    Thread.sleep(forTimeInterval: 0.02)
                }
                try check(access(sockPath, F_OK) == 0, "serve-ro must create valid temp socket")

                // Connect raw client, verify handshake + one read, then abruptly close fd without QUIT
                let cfd = socket(AF_UNIX, SOCK_STREAM, 0)
                try check(cfd >= 0, "Client socket creation")
                var addr = sockaddr_un()
                addr.sun_family = sa_family_t(AF_UNIX)
                let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
                _ = withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
                    sockPath.withCString { cstr in
                        strncpy(UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self), cstr, maxLen - 1)
                    }
                }
                let connRes = withUnsafePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                        Darwin.connect(cfd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
                    }
                }
                let connErrno = errno
                try checkEqual(connRes, 0, "Connect to serve-ro socket (sock=\(sockPath), errno=\(connErrno) \(String(cString: strerror(connErrno))))")

                var hs = [UInt8](repeating: 0, count: 16)
                let hsRead = Darwin.read(cfd, &hs, 16)
                try checkEqual(hsRead, 16, "Handshake read")

                // Request read at offset 512, length pattern.count
                var req = Data(capacity: 16)
                var offLE = UInt64(512).littleEndian
                var lenLE = UInt64(pattern.count).littleEndian
                withUnsafeBytes(of: &offLE) { req.append(contentsOf: $0) }
                withUnsafeBytes(of: &lenLE) { req.append(contentsOf: $0) }
                _ = req.withUnsafeBytes { Darwin.write(cfd, $0.baseAddress!, 16) }

                var respLenLE: Int64 = 0
                let hdrRead = withUnsafeMutableBytes(of: &respLenLE) { Darwin.read(cfd, $0.baseAddress!, 8) }
                try checkEqual(hdrRead, 8, "Response header read")
                let respLen = Int(respLenLE.littleEndian)
                try checkEqual(respLen, pattern.count, "Response payload length")

                var payloadBuf = Data(count: respLen)
                let payRead = payloadBuf.withUnsafeMutableBytes { Darwin.read(cfd, $0.baseAddress!, respLen) }
                try checkEqual(payRead, respLen, "Response payload read")
                try checkEqual(payloadBuf, pattern, "Socket read payload matches disk image")

                // Abruptly close client without QUIT -> serve-ro must exit within 2s and remove socket
                Darwin.close(cfd)
                let exitDeadline = Date().addingTimeInterval(2.0)
                while srvProc.isRunning && Date() < exitDeadline {
                    Thread.sleep(forTimeInterval: 0.05)
                }
                try check(!srvProc.isRunning, "serve-ro must exit promptly on client disconnect")
                try check(access(sockPath, F_OK) != 0, "serve-ro must unlink socket on exit")
            }
        }
    })
]

var passed = 0
var failed = 0
for (name, body) in tests {
    do {
        try body()
        print("PASS: \(name)")
        passed += 1
    } catch {
        print("FAIL: \(name) -> \(error)")
        failed += 1
    }
}
print("Summary: \(passed) passed, \(failed) failed out of \(tests.count) tests.")
if failed > 0 {
    exit(1)
}
