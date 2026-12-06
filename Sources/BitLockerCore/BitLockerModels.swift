import Foundation

/// BitLocker signature in boot sector and FVE metadata blocks.
public let bitLockerSignature = Data("-FVE-FS-".utf8)

/// BitLocker encryption algorithms stored in FVE metadata & FVEK datum.
public enum BitLockerCipher: UInt32, Codable, Sendable, Equatable {
    case aesCbc128WithDiffuser = 0x8000
    case aesCbc256WithDiffuser = 0x8001
    case aesCbc128 = 0x8002
    case aesCbc256 = 0x8003
    case aesXts128 = 0x8004
    case aesXts256 = 0x8005

    public var keyByteLength: Int {
        switch self {
        case .aesCbc128WithDiffuser, .aesCbc128: return 16
        case .aesCbc256WithDiffuser, .aesCbc256: return 32
        case .aesXts128: return 32 // 128-bit XTS uses two 128-bit keys
        case .aesXts256: return 64 // 256-bit XTS uses two 256-bit keys
        }
    }

    public var displayName: String {
        switch self {
        case .aesCbc128WithDiffuser: return "AES-CBC-128 + Diffuser"
        case .aesCbc256WithDiffuser: return "AES-CBC-256 + Diffuser"
        case .aesCbc128: return "AES-CBC-128"
        case .aesCbc256: return "AES-CBC-256"
        case .aesXts128: return "AES-XTS-128"
        case .aesXts256: return "AES-XTS-256"
        }
    }

    public var isSupported: Bool {
        switch self {
        case .aesCbc128, .aesCbc256, .aesXts128, .aesXts256:
            return true
        case .aesCbc128WithDiffuser, .aesCbc256WithDiffuser:
            return false
        }
    }
}

/// FVE Metadata Datum Entry Types.
public enum FVEDatumType: UInt16, Sendable {
    case erased = 0x0000
    case key = 0x0001
    case unicodeString = 0x0002
    case stretchKey = 0x0003
    case useKey = 0x0004
    case aesCcmEncrypted = 0x0005
    case tpmEncoded = 0x0006
    case validation = 0x0007
    case vmk = 0x0008
    case externalKey = 0x000B
    case virtualizationInfo = 0x000F
}

/// FVE Metadata Datum Value Types.
public enum FVEDatumValueType: UInt16, Sendable {
    case erased = 0x0000
    case key = 0x0001
    case unicodeString = 0x0002
    case stretchKey = 0x0003
    case useKey = 0x0004
    case aesCcmEncrypted = 0x0005
    case tpmEncoded = 0x0006
    case validation = 0x0007
    case vmk = 0x0008
    case externalKey = 0x0009
    case update = 0x000A
    case error = 0x000B
    case offsetAndSize = 0x000F
}

/// Key protector types inside a VMK entry.
public enum BitLockerProtectorType: UInt16, Sendable, Equatable {
    case clearKey = 0x0000
    case tpm = 0x0100
    case startupKey = 0x0200
    case tpmAndPin = 0x0400
    case tpmAndStartupKey = 0x0500
    case tpmAndPinAndStartupKey = 0x0600
    case recoveryPassword = 0x0800
    case userPassword = 0x2000

    public init(rawProtectionType: UInt16) {
        self = BitLockerProtectorType(rawValue: rawProtectionType) ?? .userPassword
    }
}

/// Parsed BitLocker boot sector header (`-FVE-FS-`).
public struct BitLockerBootSector: Sendable {
    public let bytesPerSector: Int
    public let sectorsPerCluster: Int
    public let totalSectors: UInt64
    public let volumeGUID: UUID
    public let fveMetadataOffsets: [UInt64]

    public var totalBytes: UInt64 {
        totalSectors * UInt64(bytesPerSector)
    }
}

/// Parsed FVE encrypted AES-CCM blob (nonce + MAC + ciphertext).
public struct FVEAESCCMBlob: Sendable {
    public let nonce: Data       // 12 bytes
    public let mac: Data         // 16 bytes
    public let ciphertext: Data
}

/// Parsed VMK entry with nested protector datums.
public struct FVEVMKEntry: Sendable {
    public let guid: UUID
    public let protectionType: BitLockerProtectorType
    public let rawProtectionType: UInt16
    public let salt: Data?                  // 16 bytes for StretchKey
    public let stretchAlgo: UInt32?
    public let encryptedVMK: FVEAESCCMBlob?
    public let clearVMK: Data?
}

/// Complete parsed FVE metadata block.
public struct FVEMetadata: Sendable {
    public let volumeGUID: UUID
    public let cipher: BitLockerCipher
    public let description: String
    public let encryptedVolumeSize: UInt64
    public let vmkEntries: [FVEVMKEntry]
    public let encryptedFVEK: FVEAESCCMBlob?
    public let bootSectorsBackupOffset: UInt64
    public let debugDatumSummary: [String]

    public var hasClearKey: Bool {
        vmkEntries.contains { $0.protectionType == .clearKey && $0.clearVMK != nil }
    }

    public var supportsUserPassword: Bool {
        vmkEntries.contains { $0.protectionType == .userPassword }
    }

    public var supportsRecoveryPassword: Bool {
        vmkEntries.contains { $0.protectionType == .recoveryPassword }
    }
}

/// Errors specific to BitLocker parsing, key derivation, and decryption.
public enum BitLockerError: Error, LocalizedError, Sendable {
    case notABitLockerVolume
    case invalidMetadataHeader
    case unsupportedCipher(UInt32)
    case invalidRecoveryPasswordFormat
    case authenticationRequired
    case incorrectPassphraseOrKey
    case hardwareEncryptionNotSupported
    case cryptoFailure(String)
    case corruptedMetadata(String)

    public var errorDescription: String? {
        switch self {
        case .notABitLockerVolume:
            return "The device does not contain a BitLocker (-FVE-FS-) signature."
        case .invalidMetadataHeader:
            return "Invalid or corrupted BitLocker FVE metadata header."
        case .unsupportedCipher(let raw):
            return String(format: "Unsupported BitLocker cipher algorithm (0x%04X).", raw)
        case .invalidRecoveryPasswordFormat:
            return "Invalid 48-digit BitLocker recovery password."
        case .authenticationRequired:
            return "BitLocker volume is locked and requires a password or recovery key."
        case .incorrectPassphraseOrKey:
            return "The provided password or recovery key could not unlock this BitLocker volume."
        case .hardwareEncryptionNotSupported:
            return "Hardware-encrypted (TCG Opal / eDrive) BitLocker volumes are not supported."
        case .cryptoFailure(let msg):
            return "Cryptographic failure: \(msg)"
        case .corruptedMetadata(let msg):
            return "Corrupted BitLocker metadata: \(msg)"
        }
    }
}

// MARK: - Binary Helpers

extension Data {
    func readUInt16LE(at offset: Int) -> UInt16 {
        precondition(offset + 2 <= count)
        return UInt16(self[startIndex + offset])
            | (UInt16(self[startIndex + offset + 1]) << 8)
    }

    func readUInt32LE(at offset: Int) -> UInt32 {
        precondition(offset + 4 <= count)
        return UInt32(self[startIndex + offset])
            | (UInt32(self[startIndex + offset + 1]) << 8)
            | (UInt32(self[startIndex + offset + 2]) << 16)
            | (UInt32(self[startIndex + offset + 3]) << 24)
    }

    func readUInt64LE(at offset: Int) -> UInt64 {
        precondition(offset + 8 <= count)
        let lo = UInt64(readUInt32LE(at: offset))
        let hi = UInt64(readUInt32LE(at: offset + 4))
        return lo | (hi << 32)
    }

    /// Reads a 16-byte Windows mixed-endian GUID.
    func readWindowsGUID(at offset: Int) -> UUID {
        precondition(offset + 16 <= count)
        let s = startIndex + offset
        let uuidBytes: uuid_t = (
            self[s + 3], self[s + 2], self[s + 1], self[s + 0],
            self[s + 5], self[s + 4],
            self[s + 7], self[s + 6],
            self[s + 8], self[s + 9],
            self[s + 10], self[s + 11], self[s + 12], self[s + 13], self[s + 14], self[s + 15]
        )
        return UUID(uuid: uuidBytes)
    }
}
