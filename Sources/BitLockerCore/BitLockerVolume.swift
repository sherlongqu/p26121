import Foundation
import Shared

/// Parses BitLocker boot sectors & FVE metadata, unlocks VMK/FVEK, and exposes a
/// transparent, zero-staging-file sector-level encrypted/decrypted `BlockDeviceProtocol`.
public enum BitLockerParser {

    /// Fast probe of the first sector to detect `-FVE-FS-`.
    public static func isBitLockerBootSector(_ sector0: Data) -> Bool {
        guard sector0.count >= 512 else { return false }
        return sector0.subdata(in: 3..<11) == bitLockerSignature
    }

    /// Parses the BitLocker boot sector.
    public static func parseBootSector(from device: BlockDeviceProtocol) throws -> BitLockerBootSector {
        let sector0 = try device.read(at: 0, length: 512)
        guard isBitLockerBootSector(sector0) else {
            throw BitLockerError.notABitLockerVolume
        }

        let bps = Int(sector0.readUInt16LE(at: 0x0B))
        let sectorSize = (bps >= 512 && bps <= 4096) ? bps : 512
        let spc = max(1, Int(sector0[0x0D]))
        let totalSectors16 = UInt64(sector0.readUInt16LE(at: 0x13))
        let totalSectors32 = UInt64(sector0.readUInt32LE(at: 0x20))
        let totalSectors64 = sector0.readUInt64LE(at: 0x28)
        let totalSectors = totalSectors64 != 0 ? totalSectors64 : (totalSectors32 != 0 ? totalSectors32 : totalSectors16)

        let guid = sector0.readWindowsGUID(at: 0xA0)
        let offsets: [UInt64] = [
            sector0.readUInt64LE(at: 0xB0),
            sector0.readUInt64LE(at: 0xB8),
            sector0.readUInt64LE(at: 0xC0)
        ].filter { $0 > 0 && $0 < device.totalSize }

        return BitLockerBootSector(
            bytesPerSector: sectorSize,
            sectorsPerCluster: spc,
            totalSectors: totalSectors,
            volumeGUID: guid,
            fveMetadataOffsets: offsets
        )
    }

    /// Reads and parses the first valid FVE metadata block from the boot sector's 3 redundant copies.
    public static func parseMetadata(from device: BlockDeviceProtocol, boot: BitLockerBootSector) throws -> FVEMetadata {
        guard !boot.fveMetadataOffsets.isEmpty else {
            throw BitLockerError.corruptedMetadata("Boot sector contains no valid FVE metadata offsets.")
        }
        var errors: [String] = []
        for offset in boot.fveMetadataOffsets {
            do {
                return try parseSingleMetadataBlock(from: device, at: offset)
            } catch {
                errors.append(String(format: "0x%llX: %@", offset, error.localizedDescription))
            }
        }
        throw BitLockerError.corruptedMetadata("Failed all FVE metadata blocks (\(errors.joined(separator: "; ")))")
    }

    private static func parseSingleMetadataBlock(from device: BlockDeviceProtocol, at offset: UInt64) throws -> FVEMetadata {
        let headerBlock = try device.read(at: offset, length: 112)
        guard headerBlock.subdata(in: 0..<8) == bitLockerSignature else {
            let sigHex = headerBlock.prefix(8).map { String(format: "%02X", $0) }.joined()
            throw BitLockerError.corruptedMetadata("Missing -FVE-FS- signature at metadata block (got \(sigHex))")
        }

        // FVE Block Header (64 bytes)
        let encryptedVolumeSize = headerBlock.readUInt64LE(at: 0x10)
        let bootSectorsBackupOffset = headerBlock.readUInt64LE(at: 0x38)

        // FVE Information Header (48 bytes starting at 0x40)
        let infoBase = 0x40
        let totalMetadataSize = Int(headerBlock.readUInt32LE(at: infoBase + 0x00))
        let rawHeaderSize = Int(headerBlock.readUInt32LE(at: infoBase + 0x08))
        let infoHeaderSize = rawHeaderSize >= 48 ? rawHeaderSize : 48
        guard totalMetadataSize >= infoHeaderSize, totalMetadataSize <= 4 * 1024 * 1024 else {
            throw BitLockerError.corruptedMetadata("Unexpected metadata sizes (total=\(totalMetadataSize), header=\(rawHeaderSize))")
        }

        let volumeGUID = headerBlock.readWindowsGUID(at: infoBase + 0x10)
        // +0x24 stores the 16-bit encryption algorithm (lower 16 bits); +0x26 stores auxiliary/dataset flags.
        let rawCipher = UInt32(headerBlock.readUInt16LE(at: infoBase + 0x24))
        guard let cipher = BitLockerCipher(rawValue: rawCipher) else {
            throw BitLockerError.unsupportedCipher(rawCipher)
        }
        guard cipher.isSupported else {
            throw BitLockerError.unsupportedCipher(rawCipher)
        }

        let fullBlock = try device.read(at: offset, length: 0x40 + totalMetadataSize)
        var cursor = 0x40 + infoHeaderSize

        var description = ""
        var vmkEntries: [FVEVMKEntry] = []
        var encryptedFVEK: FVEAESCCMBlob?
        var datumSummary: [String] = []

        while cursor + 8 <= fullBlock.count {
            let entrySize = Int(fullBlock.readUInt16LE(at: cursor))
            let entryType = fullBlock.readUInt16LE(at: cursor + 2)
            let valueType = fullBlock.readUInt16LE(at: cursor + 4)

            guard entrySize >= 8, cursor + entrySize <= fullBlock.count else {
                datumSummary.append("stop@\(cursor): size=\(entrySize) rem=\(fullBlock.count - cursor)")
                break
            }

            datumSummary.append(String(format: "entry=0x%04X val=0x%04X size=%d", entryType, valueType, entrySize))
            let payload = fullBlock.subdata(in: (cursor + 8)..<(cursor + entrySize))

            if valueType == FVEDatumValueType.unicodeString.rawValue {
                if let str = String(data: payload, encoding: .utf16LittleEndian) {
                    description = str.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
                }
            } else if valueType == FVEDatumValueType.vmk.rawValue {
                if let vmk = parseVMKEntry(payload) {
                    vmkEntries.append(vmk)
                }
            } else if valueType == FVEDatumValueType.aesCcmEncrypted.rawValue {
                // Top-level AES-CCM datum is the encrypted FVEK (entryType 0x0003 / 0x000B)
                if let blob = parseAESCCMBlob(payload) {
                    encryptedFVEK = blob
                }
            }

            cursor += entrySize
        }

        return FVEMetadata(
            volumeGUID: volumeGUID,
            cipher: cipher,
            description: description,
            encryptedVolumeSize: encryptedVolumeSize,
            vmkEntries: vmkEntries,
            encryptedFVEK: encryptedFVEK,
            bootSectorsBackupOffset: bootSectorsBackupOffset,
            debugDatumSummary: datumSummary
        )
    }

    private static func parseAESCCMBlob(_ payload: Data) -> FVEAESCCMBlob? {
        // Nonce (12 bytes) + MAC (16 bytes) + Ciphertext
        guard payload.count > 28 else { return nil }
        let nonce = payload.subdata(in: 0..<12)
        let mac = payload.subdata(in: 12..<28)
        let ciphertext = payload.subdata(in: 28..<payload.count)
        return FVEAESCCMBlob(nonce: nonce, mac: mac, ciphertext: ciphertext)
    }

    private static func parseVMKEntry(_ payload: Data) -> FVEVMKEntry? {
        // VMK payload header: GUID (16B) + NonceCounter/Time (8B) + Reserved (2B) + ProtectionType (2B) = 28 bytes
        guard payload.count >= 28 else { return nil }
        let guid = payload.readWindowsGUID(at: 0)
        let rawProt = payload.readUInt16LE(at: 26)
        let protType = BitLockerProtectorType(rawProtectionType: rawProt)

        var salt: Data?
        var stretchAlgo: UInt32?
        var encryptedVMK: FVEAESCCMBlob?
        var clearVMK: Data?

        var cursor = 28
        while cursor + 8 <= payload.count {
            let subSize = Int(payload.readUInt16LE(at: cursor))
            let subValueType = payload.readUInt16LE(at: cursor + 4)
            guard subSize >= 8, cursor + subSize <= payload.count else { break }
            let subPayload = payload.subdata(in: (cursor + 8)..<(cursor + subSize))

            if subValueType == FVEDatumValueType.stretchKey.rawValue, subPayload.count >= 20 {
                stretchAlgo = subPayload.readUInt32LE(at: 0)
                salt = subPayload.subdata(in: 4..<20)
            } else if subValueType == FVEDatumValueType.aesCcmEncrypted.rawValue {
                encryptedVMK = parseAESCCMBlob(subPayload)
            } else if subValueType == FVEDatumValueType.key.rawValue, subPayload.count >= 4 {
                // Clear key: 4-byte algo header + raw 32-byte key
                clearVMK = subPayload.subdata(in: 4..<subPayload.count)
            }

            cursor += subSize
        }

        return FVEVMKEntry(
            guid: guid,
            protectionType: protType,
            rawProtectionType: rawProt,
            salt: salt,
            stretchAlgo: stretchAlgo,
            encryptedVMK: encryptedVMK,
            clearVMK: clearVMK
        )
    }
}

/// Transparent sector-level decrypting/encrypting block device layered over an encrypted BitLocker device.
public final class BitLockerBlockDevice: BlockDeviceProtocol, @unchecked Sendable {
    private let underlying: BlockDeviceProtocol
    public let bootSector: BitLockerBootSector
    public let metadata: FVEMetadata
    public let sectorSize: Int
    public let totalSize: UInt64
    public let isReadOnly: Bool

    private let keyLock = NSLock()
    private var fvek: Data?
    private let stretchIterations: Int

    public init(
        underlying: BlockDeviceProtocol,
        stretchIterations: Int = BitLockerCrypto.stretchIterations,
        readOnly: Bool = false
    ) throws {
        self.underlying = underlying
        self.stretchIterations = stretchIterations
        self.bootSector = try BitLockerParser.parseBootSector(from: underlying)
        self.metadata = try BitLockerParser.parseMetadata(from: underlying, boot: bootSector)
        self.sectorSize = bootSector.bytesPerSector
        self.totalSize = min(underlying.totalSize, metadata.encryptedVolumeSize)
        self.isReadOnly = readOnly || underlying.isReadOnly
    }

    deinit {
        wipeKeys()
    }

    public var isUnlocked: Bool {
        keyLock.lock()
        defer { keyLock.unlock() }
        return fvek != nil
    }

    /// Attempts automatic unlock using a Clear Key (suspended BitLocker protection).
    @discardableResult
    public func unlockWithClearKeyIfPresent() throws -> Bool {
        guard let clearEntry = metadata.vmkEntries.first(where: { $0.protectionType == .clearKey }),
              let clearVMK = clearEntry.clearVMK else {
            return false
        }
        try unwrapFVEK(usingVMK: clearVMK)
        return true
    }

    /// Unlocks the volume with a user password.
    public func unlock(password: String) throws {
        let initialHash = BitLockerCrypto.initialHashFromPassword(password)
        try unlockWithInitialHash(initialHash, protectorTypes: [.userPassword])
    }

    /// Unlocks the volume with a 48-digit recovery password.
    public func unlock(recoveryPassword: String) throws {
        let initialHash = try BitLockerCrypto.initialHashFromRecoveryPassword(recoveryPassword)
        try unlockWithInitialHash(initialHash, protectorTypes: [.recoveryPassword])
    }

    /// Unlocks the volume using a stored Keychain credential.
    public func unlock(credential: StoredUnlockCredential) throws {
        switch credential.kind {
        case .userPassword:
            try unlock(password: credential.secret)
        case .recoveryPassword:
            try unlock(recoveryPassword: credential.secret)
        }
    }

    /// Immediately wipes plaintext VMK/FVEK from memory (called on unmount or sleep).
    public func wipeKeys() {
        keyLock.lock()
        defer { keyLock.unlock() }
        if var key = fvek {
            BitLockerCrypto.secureZero(&key)
        }
        fvek = nil
    }

    private func unlockWithInitialHash(_ initialHash: Data, protectorTypes: [BitLockerProtectorType]) throws {
        let candidates = metadata.vmkEntries.filter { protectorTypes.contains($0.protectionType) }
        guard !candidates.isEmpty else {
            throw BitLockerError.authenticationRequired
        }

        for entry in candidates {
            guard let salt = entry.salt, let encryptedVMK = entry.encryptedVMK else {
                continue
            }
            var stretched = try BitLockerCrypto.stretchKey(
                initialHash: initialHash,
                salt: salt,
                iterations: stretchIterations
            )
            defer { BitLockerCrypto.secureZero(&stretched) }

            do {
                var vmkPayload = try BitLockerCrypto.aesCCMDecrypt(
                    key: stretched,
                    nonce: encryptedVMK.nonce,
                    mac: encryptedVMK.mac,
                    ciphertext: encryptedVMK.ciphertext
                )
                defer { BitLockerCrypto.secureZero(&vmkPayload) }

                // VMK payload has a 12-byte datum header (size/type/algo) before the 32-byte VMK
                let vmk = vmkPayload.count >= 44 ? vmkPayload.subdata(in: 12..<44) : vmkPayload
                try unwrapFVEK(usingVMK: vmk)
                return
            } catch BitLockerError.incorrectPassphraseOrKey {
                continue
            }
        }
        throw BitLockerError.incorrectPassphraseOrKey
    }

    private func unwrapFVEK(usingVMK vmk: Data) throws {
        guard let encryptedFVEK = metadata.encryptedFVEK else {
            throw BitLockerError.corruptedMetadata("Missing encrypted FVEK datum.")
        }
        var fvekPayload = try BitLockerCrypto.aesCCMDecrypt(
            key: vmk,
            nonce: encryptedFVEK.nonce,
            mac: encryptedFVEK.mac,
            ciphertext: encryptedFVEK.ciphertext
        )
        defer { BitLockerCrypto.secureZero(&fvekPayload) }

        let needed = metadata.cipher.keyByteLength
        // FVEK datum payload: 12-byte header (algo + flags) + raw FVEK key bytes
        let extracted: Data
        if fvekPayload.count >= 12 + needed {
            extracted = fvekPayload.subdata(in: 12..<(12 + needed))
        } else if fvekPayload.count >= needed {
            extracted = fvekPayload.subdata(in: 0..<needed)
        } else {
            throw BitLockerError.corruptedMetadata("Decrypted FVEK length mismatch.")
        }

        keyLock.lock()
        self.fvek = extracted
        keyLock.unlock()
    }

    // MARK: - BlockDeviceProtocol (Transparent Sector Read / Write)

    public func read(at offset: UInt64, length: Int) throws -> Data {
        guard length > 0 else { return Data() }
        guard offset + UInt64(length) <= totalSize else {
            throw BlockDeviceError.readOutOfBounds(offset: offset, length: length, capacity: totalSize)
        }

        let activeKey = try requireKey()
        let secSize = UInt64(sectorSize)
        let firstSector = offset / secSize
        let lastSector = (offset + UInt64(length) - 1) / secSize
        let alignedStart = firstSector * secSize
        let alignedLength = Int((lastSector - firstSector + 1) * secSize)

        // Batch-read the full encrypted range in one call when sector 0 redirection isn't needed
        let needsBootRedirect = (alignedStart == 0 && metadata.bootSectorsBackupOffset > 0)
        let batchEncrypted: Data? = needsBootRedirect
            ? nil
            : try underlying.read(at: alignedStart, length: alignedLength)

        var decrypted = Data(capacity: alignedLength)
        var pos = 0
        var curOffset = alignedStart
        while pos < alignedLength {
            let physicalOffset: UInt64
            let encSector: Data
            if let batch = batchEncrypted {
                physicalOffset = curOffset
                encSector = batch.subdata(in: pos..<(pos + sectorSize))
            } else if curOffset == 0 && metadata.bootSectorsBackupOffset > 0 {
                physicalOffset = metadata.bootSectorsBackupOffset
                encSector = try underlying.read(at: physicalOffset, length: sectorSize)
            } else {
                physicalOffset = curOffset
                encSector = try underlying.read(at: physicalOffset, length: sectorSize)
            }
            let plainSector = try BitLockerCrypto.decryptSector(
                encSector,
                sectorOffsetBytes: physicalOffset,
                cipher: metadata.cipher,
                fvek: activeKey
            )
            decrypted.append(plainSector)
            pos += sectorSize
            curOffset += secSize
        }

        let sliceStart = Int(offset - alignedStart)
        return decrypted.subdata(in: sliceStart..<(sliceStart + length))
    }

    public func write(_ data: Data, at offset: UInt64) throws {
        guard !isReadOnly else {
            throw BlockDeviceError.readOnlyDevice
        }
        guard !data.isEmpty else { return }
        guard offset + UInt64(data.count) <= totalSize else {
            throw BlockDeviceError.writeOutOfBounds(offset: offset, length: data.count, capacity: totalSize)
        }

        let activeKey = try requireKey()
        let secSize = UInt64(sectorSize)
        let firstSector = offset / secSize
        let lastSector = (offset + UInt64(data.count) - 1) / secSize
        let alignedStart = firstSector * secSize
        let alignedLength = Int((lastSector - firstSector + 1) * secSize)

        // Read-modify-write for partial sector boundaries
        var plainBuffer: Data
        if offset == alignedStart && data.count == alignedLength {
            plainBuffer = data
        } else {
            plainBuffer = try read(at: alignedStart, length: alignedLength)
            let sliceStart = Int(offset - alignedStart)
            plainBuffer.replaceSubrange(sliceStart..<(sliceStart + data.count), with: data)
        }

        var pos = 0
        var curOffset = alignedStart
        while pos < alignedLength {
            let plainSector = plainBuffer.subdata(in: pos..<(pos + sectorSize))
            // Never overwrite physical sector 0 (-FVE-FS- boot header) from filesystem layer
            if curOffset == 0 && metadata.bootSectorsBackupOffset > 0 {
                pos += sectorSize
                curOffset += secSize
                continue
            }
            let encSector = try BitLockerCrypto.encryptSector(
                plainSector,
                sectorOffsetBytes: curOffset,
                cipher: metadata.cipher,
                fvek: activeKey
            )
            try underlying.write(encSector, at: curOffset)
            pos += sectorSize
            curOffset += secSize
        }
    }

    public func sync() throws {
        try underlying.sync()
    }

    private func requireKey() throws -> Data {
        keyLock.lock()
        defer { keyLock.unlock() }
        guard let key = fvek else {
            throw BitLockerError.authenticationRequired
        }
        return key
    }
}
