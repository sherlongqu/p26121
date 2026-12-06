import Foundation

/// NTFS OEM signature in the boot sector ("NTFS    ").
public let ntfsOEMSignature = Data("NTFS    ".utf8)

/// Standard NTFS MFT record numbers.
public enum NTFSMFTIndex: UInt64, Sendable {
    case mft = 0
    case mftMirr = 1
    case logFile = 2
    case volume = 3
    case attrDef = 4
    case rootDir = 5
    case bitmap = 6
    case boot = 7
    case badClus = 8
    case secure = 9
    case upCase = 10
    case extend = 11
}

/// Standard NTFS Attribute Type Codes.
public enum NTFSAttributeType: UInt32, Sendable {
    case standardInformation = 0x10
    case attributeList = 0x20
    case fileName = 0x30
    case objectID = 0x40
    case securityDescriptor = 0x50
    case volumeName = 0x60
    case volumeInformation = 0x70
    case data = 0x80
    case indexRoot = 0x90
    case indexAllocation = 0xA0
    case bitmap = 0xB0
    case reparsePoint = 0xC0
    case endMarker = 0xFFFFFFFF
}

/// NTFS Volume Flags in `$VOLUME_INFORMATION` (offset 0x0A).
public struct NTFSVolumeFlags: OptionSet, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let isDirty = NTFSVolumeFlags(rawValue: 0x0001)
    public static let resizeLogFile = NTFSVolumeFlags(rawValue: 0x0002)
    public static let upgradeOnMount = NTFSVolumeFlags(rawValue: 0x0004)
    public static let mountedOnNT4 = NTFSVolumeFlags(rawValue: 0x0008)
    public static let deleteUSNUnderway = NTFSVolumeFlags(rawValue: 0x0010)
    public static let repairObjectIDs = NTFSVolumeFlags(rawValue: 0x0020)
    public static let modifiedByChkdsk = NTFSVolumeFlags(rawValue: 0x8000)
}

/// Parsed NTFS Boot Sector (BPB).
public struct NTFSBootSector: Sendable {
    public let bytesPerSector: Int
    public let sectorsPerCluster: Int
    public let clusterSize: Int
    public let totalSectors: UInt64
    public let mftCluster: UInt64
    public let mftMirrCluster: UInt64
    public let mftRecordSize: Int
    public let indexBlockSize: Int
    public let volumeSerialNumber: UInt64

    public var totalBytes: UInt64 {
        totalSectors * UInt64(bytesPerSector)
    }

    public var mftByteOffset: UInt64 {
        mftCluster * UInt64(clusterSize)
    }
}

/// Single contiguous cluster run decoded from a non-resident attribute's Data Runs.
public struct NTFSDataRun: Sendable, Equatable {
    public let lcn: Int64?       // nil means sparse run
    public let clusterCount: UInt64
}

/// Decoded NTFS Attribute.
public struct NTFSAttribute: Sendable {
    public let type: UInt32
    public let name: String
    public let isNonResident: Bool
    public let residentData: Data?
    public let dataRuns: [NTFSDataRun]
    public let realSize: UInt64
    public let initializedSize: UInt64
    /// Byte offset of resident payload within the MFT record (for in-place resident updates).
    public let residentPayloadOffsetInRecord: Int?
}

/// Directory entry inside an NTFS `$INDEX_ROOT` or `$INDEX_ALLOCATION` node.
public struct NTFSDirectoryEntry: Sendable, Equatable {
    public let mftRecordNumber: UInt64
    public let name: String
    public let isDirectory: Bool
    public let fileSize: UInt64
    public let creationTime: Date
    public let modificationTime: Date
    public let namespace: UInt8

    public var isSystemHiddenMetadata: Bool {
        name.hasPrefix("$") || name == "."
    }
}

/// Errors thrown by the NTFS core engine.
public enum NTFSError: Error, LocalizedError, Sendable {
    case notAnNTFSVolume
    case corruptedMFTRecord(UInt64)
    case fixupMismatch(UInt64)
    case recordNotFound(UInt64)
    case fileNotFound(String)
    case readOnlyVolume(String)
    case writeBeyondAllocatedSize
    case invalidDataRun

    public var errorDescription: String? {
        switch self {
        case .notAnNTFSVolume:
            return "The volume does not contain a valid NTFS boot sector."
        case .corruptedMFTRecord(let num):
            return "Corrupted MFT record #\(num)."
        case .fixupMismatch(let num):
            return "NTFS Update Sequence Array (Fixup) mismatch in record #\(num)."
        case .recordNotFound(let num):
            return "MFT record #\(num) not found."
        case .fileNotFound(let name):
            return "File or directory not found: \(name)"
        case .readOnlyVolume(let reason):
            return "Volume is mounted read-only: \(reason)"
        case .writeBeyondAllocatedSize:
            return "Write extends beyond pre-allocated cluster runs."
        case .invalidDataRun:
            return "Invalid NTFS non-resident Data Run encoding."
        }
    }
}

// MARK: - NTFS Binary & Time Utilities

enum NTFSBinary {
    static func readUInt16LE(_ data: Data, at offset: Int) -> UInt16 {
        UInt16(data[data.startIndex + offset])
            | (UInt16(data[data.startIndex + offset + 1]) << 8)
    }

    static func readUInt32LE(_ data: Data, at offset: Int) -> UInt32 {
        UInt32(data[data.startIndex + offset])
            | (UInt32(data[data.startIndex + offset + 1]) << 8)
            | (UInt32(data[data.startIndex + offset + 2]) << 16)
            | (UInt32(data[data.startIndex + offset + 3]) << 24)
    }

    static func readUInt64LE(_ data: Data, at offset: Int) -> UInt64 {
        let lo = UInt64(readUInt32LE(data, at: offset))
        let hi = UInt64(readUInt32LE(data, at: offset + 4))
        return lo | (hi << 32)
    }

    /// Decodes a Windows FILETIME (100-ns intervals since 1601-01-01 UTC) into Foundation `Date`.
    static func dateFromFileTime(_ fileTime: UInt64) -> Date {
        guard fileTime > 116_444_736_000_000_000 else {
            return Date(timeIntervalSince1970: 0)
        }
        let unix100ns = fileTime - 116_444_736_000_000_000
        return Date(timeIntervalSince1970: TimeInterval(unix100ns) / 10_000_000.0)
    }

    /// Applies NTFS Update Sequence Array (USA) fixup verification & restoration in-place.
    static func applyFixup(_ buffer: inout Data, sectorSize: Int, recordNumber: UInt64) throws {
        guard buffer.count >= 8 else { throw NTFSError.corruptedMFTRecord(recordNumber) }
        let usaOffset = Int(readUInt16LE(buffer, at: 0x04))
        let usaCount = Int(readUInt16LE(buffer, at: 0x06))

        guard usaCount >= 1, usaOffset + usaCount * 2 <= buffer.count else {
            return
        }
        let usn0 = buffer[usaOffset]
        let usn1 = buffer[usaOffset + 1]

        for i in 1..<usaCount {
            let sectorEnd = i * sectorSize - 2
            guard sectorEnd + 1 < buffer.count else { break }
            guard buffer[sectorEnd] == usn0 && buffer[sectorEnd + 1] == usn1 else {
                throw NTFSError.fixupMismatch(recordNumber)
            }
            buffer[sectorEnd] = buffer[usaOffset + i * 2]
            buffer[sectorEnd + 1] = buffer[usaOffset + i * 2 + 1]
        }
    }

    /// Decodes NTFS variable-length Data Runs (Runlist).
    static func decodeDataRuns(_ data: Data) throws -> [NTFSDataRun] {
        var runs: [NTFSDataRun] = []
        var cursor = 0
        var prevLCN: Int64 = 0

        while cursor < data.count {
            let header = data[data.startIndex + cursor]
            cursor += 1
            if header == 0 { break }

            let lengthBytes = Int(header & 0x0F)
            let offsetBytes = Int((header >> 4) & 0x0F)
            guard lengthBytes > 0, lengthBytes <= 8, offsetBytes <= 8,
                  cursor + lengthBytes + offsetBytes <= data.count else {
                throw NTFSError.invalidDataRun
            }

            var clusterCount: UInt64 = 0
            for i in 0..<lengthBytes {
                clusterCount |= UInt64(data[data.startIndex + cursor + i]) << (i * 8)
            }
            cursor += lengthBytes

            if offsetBytes == 0 {
                runs.append(NTFSDataRun(lcn: nil, clusterCount: clusterCount))
            } else {
                var rawOffset: Int64 = 0
                for i in 0..<offsetBytes {
                    rawOffset |= Int64(data[data.startIndex + cursor + i]) << (i * 8)
                }
                // Sign-extend if MSB is set (guard shift width < 64)
                if offsetBytes < 8 {
                    let signBit = Int64(1) << (offsetBytes * 8 - 1)
                    if (rawOffset & signBit) != 0 {
                        rawOffset |= ~((Int64(1) << (offsetBytes * 8)) - 1)
                    }
                }
                cursor += offsetBytes
                prevLCN += rawOffset
                runs.append(NTFSDataRun(lcn: prevLCN, clusterCount: clusterCount))
            }
        }
        return runs
    }
}
