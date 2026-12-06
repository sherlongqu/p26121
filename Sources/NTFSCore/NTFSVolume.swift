import Foundation
import Shared

/// Thread-safe NTFS volume engine with Dirty Bit / Fast Startup safety protection.
public final class NTFSVolume: @unchecked Sendable {
    public let device: BlockDeviceProtocol
    public let bootSector: NTFSBootSector
    public let volumeName: String
    public let volumeFlags: NTFSVolumeFlags
    public let hasHibernationState: Bool
    public let isReadOnly: Bool
    public let readOnlyReason: String?

    private let lock = NSLock()
    private var mftRecordCache: [UInt64: ParsedMFTRecord] = [:]
    private let mftDataRuns: [NTFSDataRun]

    public struct ParsedMFTRecord: Sendable {
        public let recordNumber: UInt64
        public let isInUse: Bool
        public let isDirectory: Bool
        public let attributes: [NTFSAttribute]
        public let rawData: Data
    }

    /// Fast probe for NTFS boot sector signature ("NTFS    ").
    public static func isNTFSBootSector(_ sector0: Data) -> Bool {
        guard sector0.count >= 512 else { return false }
        return sector0.subdata(in: 3..<11) == ntfsOEMSignature
    }

    /// Opens an NTFS volume on top of `device` (plain or decrypted `BitLockerBlockDevice`).
    /// Automatically checks `$VOLUME_INFORMATION` Dirty Bit and `hiberfil.sys` for Fast Startup.
    public init(device: BlockDeviceProtocol, forceReadOnly: Bool = false) throws {
        self.device = device
        let sector0 = try device.read(at: 0, length: 512)
        guard Self.isNTFSBootSector(sector0) else {
            throw NTFSError.notAnNTFSVolume
        }

        let bps = Int(NTFSBinary.readUInt16LE(sector0, at: 0x0B))
        let spc = Int(sector0[0x0D])
        let sectorSize = (bps >= 512 && bps <= 4096) ? bps : 512
        let clusterSize = sectorSize * max(1, spc)
        let totalSectors = NTFSBinary.readUInt64LE(sector0, at: 0x28)
        let mftCluster = NTFSBinary.readUInt64LE(sector0, at: 0x30)
        let mftMirrCluster = NTFSBinary.readUInt64LE(sector0, at: 0x38)

        let rawMFTSize = Int8(bitPattern: sector0[0x40])
        let mftRecordSize = rawMFTSize > 0
            ? Int(rawMFTSize) * clusterSize
            : (1 << Int(-rawMFTSize))

        let rawIdxSize = Int8(bitPattern: sector0[0x44])
        let indexBlockSize = rawIdxSize > 0
            ? Int(rawIdxSize) * clusterSize
            : (1 << Int(-rawIdxSize))

        let serial = NTFSBinary.readUInt64LE(sector0, at: 0x48)

        self.bootSector = NTFSBootSector(
            bytesPerSector: sectorSize,
            sectorsPerCluster: max(1, spc),
            clusterSize: clusterSize,
            totalSectors: totalSectors,
            mftCluster: mftCluster,
            mftMirrCluster: mftMirrCluster,
            mftRecordSize: mftRecordSize,
            indexBlockSize: indexBlockSize,
            volumeSerialNumber: serial
        )

        // Parse $MFT (MFT #0) data runs so fragmented MFT records can be located accurately.
        var parsedMFTRuns: [NTFSDataRun] = []
        if let mft0 = try? Self.readRawMFTRecord(
            device: device,
            boot: self.bootSector,
            mftRuns: [],
            recordNumber: NTFSMFTIndex.mft.rawValue
        ),
           let mftDataAttr = mft0.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue && $0.name.isEmpty }) {
            parsedMFTRuns = mftDataAttr.dataRuns
        }
        self.mftDataRuns = parsedMFTRuns

        // Parse $Volume (MFT #3) for volume label and Dirty Bit
        var parsedLabel = "NTFS Volume"
        var parsedFlags = NTFSVolumeFlags()

        if let volRecord = try? Self.readRawMFTRecord(
            device: device,
            boot: self.bootSector,
            mftRuns: parsedMFTRuns,
            recordNumber: NTFSMFTIndex.volume.rawValue
        ) {
            if let nameAttr = volRecord.attributes.first(where: { $0.type == NTFSAttributeType.volumeName.rawValue }),
               let nameData = nameAttr.residentData,
               let label = String(data: nameData, encoding: .utf16LittleEndian),
               !label.isEmpty {
                parsedLabel = label
            }
            if let infoAttr = volRecord.attributes.first(where: { $0.type == NTFSAttributeType.volumeInformation.rawValue }),
               let infoData = infoAttr.residentData,
               infoData.count >= 12 {
                let flagsRaw = NTFSBinary.readUInt16LE(infoData, at: 10)
                parsedFlags = NTFSVolumeFlags(rawValue: flagsRaw)
            }
        }

        self.volumeName = parsedLabel
        self.volumeFlags = parsedFlags

        // Check for Windows Fast Startup / Hibernation (hiberfil.sys in root directory)
        var detectedHiber = false
        if let rootEntries = try? Self.listDirectoryStatic(
            device: device,
            boot: self.bootSector,
            mftRuns: parsedMFTRuns,
            mftRecordNumber: NTFSMFTIndex.rootDir.rawValue
        ) {
            if let hiberEntry = rootEntries.first(where: { $0.name.lowercased() == "hiberfil.sys" }) {
                if let hiberRecord = try? Self.readRawMFTRecord(
                    device: device,
                    boot: self.bootSector,
                    mftRuns: parsedMFTRuns,
                    recordNumber: hiberEntry.mftRecordNumber
                ),
                   let dataAttr = hiberRecord.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue }) {
                    let header = (try? Self.readAttributeStatic(
                        device: device,
                        boot: self.bootSector,
                        attribute: dataAttr,
                        offset: 0,
                        length: 4
                    )) ?? Data()
                    let sig = String(data: header, encoding: .ascii)?.lowercased() ?? ""
                    if sig == "hibr" || sig == "hibe" {
                        detectedHiber = true
                    }
                }
            }
        }
        self.hasHibernationState = detectedHiber

        // Determine final read-only protection state
        if device.isReadOnly {
            self.isReadOnly = true
            self.readOnlyReason = "Underlying device is read-only."
        } else if forceReadOnly {
            self.isReadOnly = true
            self.readOnlyReason = "Read-only mode enforced by user."
        } else if parsedFlags.contains(.isDirty) {
            self.isReadOnly = true
            self.readOnlyReason = "NTFS Dirty Bit is set (volume was not cleanly ejected on Windows). Run 'chkdsk /f' on Windows before writing."
        } else if detectedHiber {
            self.isReadOnly = true
            self.readOnlyReason = "Windows Fast Startup / Hibernation state detected (hiberfil.sys active). Mounted read-only to prevent data loss."
        } else {
            self.isReadOnly = false
            self.readOnlyReason = nil
        }
    }

    // MARK: - Public Thread-Safe Operations

    public func readMFTRecord(_ recordNumber: UInt64) throws -> ParsedMFTRecord {
        lock.lock()
        defer { lock.unlock() }
        if let cached = mftRecordCache[recordNumber] {
            return cached
        }
        let rec = try Self.readRawMFTRecord(device: device, boot: bootSector, mftRuns: mftDataRuns, recordNumber: recordNumber)
        mftRecordCache[recordNumber] = rec
        return rec
    }

    public func listDirectory(_ recordNumber: UInt64 = NTFSMFTIndex.rootDir.rawValue) throws -> [NTFSDirectoryEntry] {
        lock.lock()
        defer { lock.unlock() }
        return try Self.listDirectoryStatic(device: device, boot: bootSector, mftRuns: mftDataRuns, mftRecordNumber: recordNumber)
    }

    public func readFile(recordNumber: UInt64, offset: UInt64, length: Int) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        let record = try Self.readRawMFTRecord(device: device, boot: bootSector, mftRuns: mftDataRuns, recordNumber: recordNumber)
        guard let dataAttr = try Self.resolveMergedDataAttribute(
            device: device,
            boot: bootSector,
            mftRuns: mftDataRuns,
            baseRecord: record
        ) else {
            return Data()
        }
        return try Self.readAttributeStatic(
            device: device,
            boot: bootSector,
            attribute: dataAttr,
            offset: offset,
            length: length
        )
    }

    public func fileSize(recordNumber: UInt64) throws -> UInt64 {
        lock.lock()
        defer { lock.unlock() }
        let record = try Self.readRawMFTRecord(device: device, boot: bootSector, mftRuns: mftDataRuns, recordNumber: recordNumber)
        let dataAttr = try Self.resolveMergedDataAttribute(
            device: device,
            boot: bootSector,
            mftRuns: mftDataRuns,
            baseRecord: record
        )
        return dataAttr?.realSize ?? 0
    }

    /// Writes `data` into an existing file's `$DATA` attribute (resident or pre-allocated non-resident runs).
    public func writeFile(recordNumber: UInt64, data: Data, offset: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }

        guard !isReadOnly else {
            throw NTFSError.readOnlyVolume(readOnlyReason ?? "Read-only volume")
        }

        let record = try Self.readRawMFTRecord(device: device, boot: bootSector, mftRuns: mftDataRuns, recordNumber: recordNumber)
        guard let dataAttr = record.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue && $0.name.isEmpty }) else {
            throw NTFSError.recordNotFound(recordNumber)
        }

        if !dataAttr.isNonResident {
            guard let payloadOffset = dataAttr.residentPayloadOffsetInRecord,
                  let existing = dataAttr.residentData else {
                throw NTFSError.corruptedMFTRecord(recordNumber)
            }
            guard offset + UInt64(data.count) <= UInt64(existing.count) else {
                throw NTFSError.writeBeyondAllocatedSize
            }
            let mftByteOffset = try Self.mftRecordByteOffset(boot: bootSector, mftRuns: mftDataRuns, recordNumber: recordNumber)
            try device.write(data, at: mftByteOffset + UInt64(payloadOffset) + offset)
            mftRecordCache.removeValue(forKey: recordNumber)
            return
        }

        // Non-resident write across decoded Data Runs
        let totalAllocatedClusters = dataAttr.dataRuns.reduce(UInt64(0)) { $0 + $1.clusterCount }
        let totalAllocatedBytes = totalAllocatedClusters * UInt64(bootSector.clusterSize)
        guard offset + UInt64(data.count) <= totalAllocatedBytes else {
            throw NTFSError.writeBeyondAllocatedSize
        }

        var remaining = data.count
        var srcOffset = 0
        var fileCursor = offset
        var runStartByte: UInt64 = 0

        for run in dataAttr.dataRuns {
            let runBytes = run.clusterCount * UInt64(bootSector.clusterSize)
            let runEndByte = runStartByte + runBytes
            if fileCursor >= runStartByte && fileCursor < runEndByte && remaining > 0 {
                guard let lcn = run.lcn else {
                    throw NTFSError.writeBeyondAllocatedSize
                }
                let intoRun = fileCursor - runStartByte
                let availInRun = Int(runEndByte - fileCursor)
                let toWrite = min(remaining, availInRun)
                let physOffset = UInt64(lcn) * UInt64(bootSector.clusterSize) + intoRun

                let chunk = data.subdata(in: srcOffset..<(srcOffset + toWrite))
                try device.write(chunk, at: physOffset)

                srcOffset += toWrite
                fileCursor += UInt64(toWrite)
                remaining -= toWrite
            }
            runStartByte = runEndByte
            if remaining == 0 { break }
        }
    }

    public func sync() throws {
        lock.lock()
        defer { lock.unlock() }
        try device.sync()
    }

    // MARK: - Internal Static Helpers

    /// Resolves the unnamed `$DATA` attribute, merging multi-record extents if `$ATTRIBUTE_LIST` (`0x20`) is present.
    private static func resolveMergedDataAttribute(
        device: BlockDeviceProtocol,
        boot: NTFSBootSector,
        mftRuns: [NTFSDataRun],
        baseRecord: ParsedMFTRecord
    ) throws -> NTFSAttribute? {
        if let direct = baseRecord.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue && $0.name.isEmpty }),
           !baseRecord.attributes.contains(where: { $0.type == NTFSAttributeType.attributeList.rawValue }) {
            return direct
        }

        guard let attrListAttr = baseRecord.attributes.first(where: { $0.type == NTFSAttributeType.attributeList.rawValue }) else {
            return baseRecord.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue && $0.name.isEmpty })
        }

        let listData: Data
        if !attrListAttr.isNonResident {
            listData = attrListAttr.residentData ?? Data()
        } else {
            listData = try readAttributeStatic(
                device: device,
                boot: boot,
                attribute: attrListAttr,
                offset: 0,
                length: Int(attrListAttr.realSize)
            )
        }

        // Parse ATTRIBUTE_LIST_ENTRY items for unnamed $DATA (0x80)
        struct DataExtentRef {
            let startingVCN: UInt64
            let mftRef: UInt64
        }
        var refs: [DataExtentRef] = []
        var cursor = 0
        while cursor + 26 <= listData.count {
            let entryType = NTFSBinary.readUInt32LE(listData, at: cursor)
            let recLen = Int(NTFSBinary.readUInt16LE(listData, at: cursor + 4))
            let nameLen = listData[cursor + 6]
            guard recLen >= 26, cursor + recLen <= listData.count else { break }

            if entryType == NTFSAttributeType.data.rawValue && nameLen == 0 {
                let startVCN = NTFSBinary.readUInt64LE(listData, at: cursor + 8)
                let mftRef = NTFSBinary.readUInt64LE(listData, at: cursor + 16) & 0x0000_FFFF_FFFF_FFFF
                refs.append(DataExtentRef(startingVCN: startVCN, mftRef: mftRef))
            }
            cursor += recLen
        }

        if refs.isEmpty {
            return baseRecord.attributes.first(where: { $0.type == NTFSAttributeType.data.rawValue && $0.name.isEmpty })
        }

        refs.sort { $0.startingVCN < $1.startingVCN }

        var mergedRuns: [NTFSDataRun] = []
        var realSize: UInt64 = 0
        var initSize: UInt64 = 0
        var seenMFTs = Set<UInt64>()

        for ref in refs {
            if seenMFTs.contains(ref.mftRef) { continue }
            seenMFTs.insert(ref.mftRef)

            let childRecord = (ref.mftRef == baseRecord.recordNumber)
                ? baseRecord
                : (try readRawMFTRecord(device: device, boot: boot, mftRuns: mftRuns, recordNumber: ref.mftRef))

            for attr in childRecord.attributes where attr.type == NTFSAttributeType.data.rawValue && attr.name.isEmpty {
                if !attr.isNonResident {
                    return attr
                }
                if attr.realSize > realSize { realSize = attr.realSize }
                if attr.initializedSize > initSize { initSize = attr.initializedSize }
                mergedRuns.append(contentsOf: attr.dataRuns)
            }
        }

        return NTFSAttribute(
            type: NTFSAttributeType.data.rawValue,
            name: "",
            isNonResident: true,
            residentData: nil,
            dataRuns: mergedRuns,
            realSize: realSize,
            initializedSize: initSize,
            residentPayloadOffsetInRecord: nil
        )
    }

    private static func mftRecordByteOffset(
        boot: NTFSBootSector,
        mftRuns: [NTFSDataRun],
        recordNumber: UInt64
    ) throws -> UInt64 {
        let virtualOffset = recordNumber * UInt64(boot.mftRecordSize)
        if recordNumber == 0 || mftRuns.isEmpty {
            return boot.mftByteOffset + virtualOffset
        }

        var runStart: UInt64 = 0
        for run in mftRuns {
            let runBytes = run.clusterCount * UInt64(boot.clusterSize)
            let runEnd = runStart + runBytes
            if virtualOffset >= runStart && virtualOffset < runEnd {
                guard let lcn = run.lcn else {
                    throw NTFSError.recordNotFound(recordNumber)
                }
                return UInt64(lcn) * UInt64(boot.clusterSize) + (virtualOffset - runStart)
            }
            runStart = runEnd
        }
        throw NTFSError.recordNotFound(recordNumber)
    }

    private static func readRawMFTRecord(
        device: BlockDeviceProtocol,
        boot: NTFSBootSector,
        mftRuns: [NTFSDataRun],
        recordNumber: UInt64
    ) throws -> ParsedMFTRecord {
        let byteOffset = try mftRecordByteOffset(boot: boot, mftRuns: mftRuns, recordNumber: recordNumber)
        var raw = try device.read(at: byteOffset, length: boot.mftRecordSize)
        guard raw.count >= 48, String(data: raw.subdata(in: 0..<4), encoding: .ascii) == "FILE" else {
            throw NTFSError.corruptedMFTRecord(recordNumber)
        }

        try NTFSBinary.applyFixup(&raw, sectorSize: boot.bytesPerSector, recordNumber: recordNumber)

        let flags = NTFSBinary.readUInt16LE(raw, at: 0x16)
        let isInUse = (flags & 0x0001) != 0
        let isDirectory = (flags & 0x0002) != 0
        let firstAttrOffset = Int(NTFSBinary.readUInt16LE(raw, at: 0x14))

        var attributes: [NTFSAttribute] = []
        var cursor = firstAttrOffset

        while cursor + 4 <= raw.count {
            let attrType = NTFSBinary.readUInt32LE(raw, at: cursor)
            if attrType == NTFSAttributeType.endMarker.rawValue { break }
            guard cursor + 16 <= raw.count else { break }

            let attrLen = Int(NTFSBinary.readUInt32LE(raw, at: cursor + 4))
            guard attrLen >= 16, cursor + attrLen <= raw.count else { break }

            let nonResident = raw[cursor + 8] != 0
            let nameLen = Int(raw[cursor + 9])
            let nameOffset = Int(NTFSBinary.readUInt16LE(raw, at: cursor + 10))

            var attrName = ""
            if nameLen > 0, cursor + nameOffset + nameLen * 2 <= cursor + attrLen {
                let nameData = raw.subdata(in: (cursor + nameOffset)..<(cursor + nameOffset + nameLen * 2))
                attrName = String(data: nameData, encoding: .utf16LittleEndian) ?? ""
            }

            if !nonResident {
                let valueLen = Int(NTFSBinary.readUInt32LE(raw, at: cursor + 16))
                let valueOff = Int(NTFSBinary.readUInt16LE(raw, at: cursor + 20))
                let absStart = cursor + valueOff
                let payload = (absStart + valueLen <= cursor + attrLen)
                    ? raw.subdata(in: absStart..<(absStart + valueLen))
                    : Data()
                attributes.append(NTFSAttribute(
                    type: attrType,
                    name: attrName,
                    isNonResident: false,
                    residentData: payload,
                    dataRuns: [],
                    realSize: UInt64(valueLen),
                    initializedSize: UInt64(valueLen),
                    residentPayloadOffsetInRecord: absStart
                ))
            } else {
                guard cursor + 64 <= cursor + attrLen else { break }
                let runOffset = Int(NTFSBinary.readUInt16LE(raw, at: cursor + 32))
                let realSize = NTFSBinary.readUInt64LE(raw, at: cursor + 48)
                let initSize = NTFSBinary.readUInt64LE(raw, at: cursor + 56)
                let runData = raw.subdata(in: (cursor + runOffset)..<(cursor + attrLen))
                let runs = (try? NTFSBinary.decodeDataRuns(runData)) ?? []
                attributes.append(NTFSAttribute(
                    type: attrType,
                    name: attrName,
                    isNonResident: true,
                    residentData: nil,
                    dataRuns: runs,
                    realSize: realSize,
                    initializedSize: initSize,
                    residentPayloadOffsetInRecord: nil
                ))
            }

            cursor += attrLen
        }

        return ParsedMFTRecord(
            recordNumber: recordNumber,
            isInUse: isInUse,
            isDirectory: isDirectory,
            attributes: attributes,
            rawData: raw
        )
    }

    private static func readAttributeStatic(
        device: BlockDeviceProtocol,
        boot: NTFSBootSector,
        attribute: NTFSAttribute,
        offset: UInt64,
        length: Int
    ) throws -> Data {
        guard length > 0, offset < attribute.realSize else { return Data() }
        let remainingAvail = attribute.realSize - offset
        let clampedLen = Int(min(UInt64(length), remainingAvail))

        if !attribute.isNonResident {
            let data = attribute.residentData ?? Data()
            let start = Int(offset)
            let end = min(start + clampedLen, data.count)
            guard start < end else { return Data() }
            return data.subdata(in: start..<end)
        }

        var result = Data(capacity: clampedLen)
        var remaining = clampedLen
        var fileCursor = offset
        var runStartByte: UInt64 = 0

        for run in attribute.dataRuns {
            let runBytes = run.clusterCount * UInt64(boot.clusterSize)
            let runEndByte = runStartByte + runBytes
            if fileCursor >= runStartByte && fileCursor < runEndByte && remaining > 0 {
                let intoRun = fileCursor - runStartByte
                let avail = Int(runEndByte - fileCursor)
                let toRead = min(remaining, avail)

                if let lcn = run.lcn {
                    let physOffset = UInt64(lcn) * UInt64(boot.clusterSize) + intoRun
                    let chunk = try device.read(at: physOffset, length: toRead)
                    result.append(chunk)
                } else {
                    result.append(Data(count: toRead))
                }

                fileCursor += UInt64(toRead)
                remaining -= toRead
            }
            runStartByte = runEndByte
            if remaining == 0 { break }
        }

        return result
    }

    private static func listDirectoryStatic(
        device: BlockDeviceProtocol,
        boot: NTFSBootSector,
        mftRuns: [NTFSDataRun],
        mftRecordNumber: UInt64
    ) throws -> [NTFSDirectoryEntry] {
        let dirRecord = try readRawMFTRecord(device: device, boot: boot, mftRuns: mftRuns, recordNumber: mftRecordNumber)
        var entriesByName: [String: NTFSDirectoryEntry] = [:]

        // 1. Parse $INDEX_ROOT (0x90)
        if let idxRoot = dirRecord.attributes.first(where: { $0.type == NTFSAttributeType.indexRoot.rawValue }),
           let data = idxRoot.residentData,
           data.count >= 32 {
            // Index Root header is 16 bytes, followed by Index Node Header (16 bytes)
            let entriesOffset = 16 + Int(NTFSBinary.readUInt32LE(data, at: 16))
            parseIndexEntries(data, startOffset: entriesOffset, into: &entriesByName)
        }

        // 2. Parse $INDEX_ALLOCATION (0xA0) if present
        if let idxAlloc = dirRecord.attributes.first(where: { $0.type == NTFSAttributeType.indexAllocation.rawValue }) {
            let allocBytes = try readAttributeStatic(
                device: device,
                boot: boot,
                attribute: idxAlloc,
                offset: 0,
                length: Int(idxAlloc.realSize)
            )
            var blockOff = 0
            while blockOff + boot.indexBlockSize <= allocBytes.count {
                var block = allocBytes.subdata(in: blockOff..<(blockOff + boot.indexBlockSize))
                if String(data: block.subdata(in: 0..<4), encoding: .ascii) == "INDX" {
                    try? NTFSBinary.applyFixup(&block, sectorSize: boot.bytesPerSector, recordNumber: mftRecordNumber)
                    if block.count >= 40 {
                        let entriesOffset = 24 + Int(NTFSBinary.readUInt32LE(block, at: 24))
                        parseIndexEntries(block, startOffset: entriesOffset, into: &entriesByName)
                    }
                }
                blockOff += boot.indexBlockSize
            }
        }

        return entriesByName.values.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    private static func parseIndexEntries(
        _ buffer: Data,
        startOffset: Int,
        into map: inout [String: NTFSDirectoryEntry]
    ) {
        var cursor = startOffset
        while cursor + 16 <= buffer.count {
            let mftRef = NTFSBinary.readUInt64LE(buffer, at: cursor) & 0x0000_FFFF_FFFF_FFFF
            let entryLen = Int(NTFSBinary.readUInt16LE(buffer, at: cursor + 8))
            let streamLen = Int(NTFSBinary.readUInt16LE(buffer, at: cursor + 10))
            let flags = NTFSBinary.readUInt32LE(buffer, at: cursor + 12)

            guard entryLen >= 16, cursor + entryLen <= buffer.count else { break }
            let isLast = (flags & 0x0002) != 0

            if !isLast && streamLen >= 66 && cursor + 16 + streamLen <= buffer.count {
                let fnBase = cursor + 16
                let creation = NTFSBinary.dateFromFileTime(NTFSBinary.readUInt64LE(buffer, at: fnBase + 8))
                let modified = NTFSBinary.dateFromFileTime(NTFSBinary.readUInt64LE(buffer, at: fnBase + 16))
                let realSize = NTFSBinary.readUInt64LE(buffer, at: fnBase + 48)
                let fileAttrs = NTFSBinary.readUInt32LE(buffer, at: fnBase + 56)
                let isDir = (fileAttrs & 0x1000_0000) != 0 || (fileAttrs & 0x0010) != 0
                let nameLen = Int(buffer[fnBase + 64])
                let namespace = buffer[fnBase + 65]

                if fnBase + 66 + nameLen * 2 <= cursor + entryLen {
                    let nameData = buffer.subdata(in: (fnBase + 66)..<(fnBase + 66 + nameLen * 2))
                    if let rawName = String(data: nameData, encoding: .utf16LittleEndian) {
                        let name = rawName.trimmingCharacters(in: CharacterSet(charactersIn: "\0"))
                        if !name.isEmpty {
                        // Prefer Win32/Long name (namespace != 2 DOS 8.3) if duplicate
                        if let existing = map[name] {
                            if existing.namespace == 2 && namespace != 2 {
                                map[name] = NTFSDirectoryEntry(
                                    mftRecordNumber: mftRef,
                                    name: name,
                                    isDirectory: isDir,
                                    fileSize: realSize,
                                    creationTime: creation,
                                    modificationTime: modified,
                                    namespace: namespace
                                )
                            }
                        } else if namespace != 2 || !map.values.contains(where: { $0.mftRecordNumber == mftRef }) {
                            map[name] = NTFSDirectoryEntry(
                                mftRecordNumber: mftRef,
                                name: name,
                                isDirectory: isDir,
                                fileSize: realSize,
                                creationTime: creation,
                                modificationTime: modified,
                                namespace: namespace
                            )
                        }
                        }
                    }
                }
            }

            if isLast { break }
            cursor += entryLen
        }
    }
}
