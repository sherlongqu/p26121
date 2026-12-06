import Foundation
import FSKit
import Shared
import BitLockerCore
import NTFSCore

/// Represents an NTFS file or directory in FSKit.
@available(macOS 15.4, *)
public final class NTFSFSItem: FSItem {
    public let recordNumber: UInt64
    public let itemType: FSItem.ItemType
    public var fileSize: UInt64
    public let creationTime: Date
    public let modificationTime: Date

    public init(
        recordNumber: UInt64,
        itemType: FSItem.ItemType,
        fileSize: UInt64,
        creationTime: Date = Date(),
        modificationTime: Date = Date()
    ) {
        self.recordNumber = recordNumber
        self.itemType = itemType
        self.fileSize = fileSize
        self.creationTime = creationTime
        self.modificationTime = modificationTime
        super.init()
    }
}

/// FSKit `FSVolume` implementation backed by `NTFSVolume` (plain or BitLocker-decrypted).
@available(macOS 15.4, *)
public final class BitLockerNTFSVolume: FSVolume,
    FSVolume.Operations,
    FSVolume.ReadWriteOperations,
    @unchecked Sendable
{
    public let ntfsVolume: NTFSVolume
    public let bitLockerDevice: BitLockerBlockDevice?
    public let volumeGUID: String

    private let itemsLock = NSLock()
    private var cachedItems: [UInt64: NTFSFSItem] = [:]

    public init(
        volumeID: FSVolume.Identifier,
        volumeName: FSFileName,
        ntfsVolume: NTFSVolume,
        bitLockerDevice: BitLockerBlockDevice?,
        volumeGUID: String
    ) {
        self.ntfsVolume = ntfsVolume
        self.bitLockerDevice = bitLockerDevice
        self.volumeGUID = volumeGUID
        super.init(volumeID: volumeID, volumeName: volumeName)
    }

    // MARK: - FSVolume.CommonOperations

    public var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let caps = FSVolume.SupportedCapabilities()
        caps.supportsPersistentObjectIDs = true
        caps.supportsSymbolicLinks = false
        caps.supportsHardLinks = false
        caps.supportsJournal = false
        caps.supportsActiveJournal = false
        caps.doesNotSupportRootTimes = false
        caps.supportsSparseFiles = true
        caps.supportsZeroRuns = true
        caps.caseFormat = .insensitiveCasePreserving
        return caps
    }

    public var volumeStatistics: FSStatFSResult {
        let stats = FSStatFSResult(fileSystemTypeName: "bitlocker_ntfs")
        let blockSize = ntfsVolume.bootSector.clusterSize
        let totalBlocks = ntfsVolume.bootSector.totalBytes / UInt64(blockSize)
        stats.blockSize = blockSize
        stats.ioSize = max(blockSize, 65536)
        stats.totalBlocks = totalBlocks
        stats.availableBlocks = totalBlocks / 2
        stats.freeBlocks = totalBlocks / 2
        stats.totalFiles = 1024
        stats.freeFiles = 512
        return stats
    }

    @available(macOS 26.4, *)
    public var requestedMountOptions: FSVolume.MountOptions {
        ntfsVolume.isReadOnly ? [.readOnly] : []
    }

    public func mount(options: FSTaskOptions) async throws {
        // Volume is already unlocked & validated during loadResource
    }

    public func unmount() async {
        try? ntfsVolume.sync()
        bitLockerDevice?.wipeKeys()
    }

    public func synchronize(flags: FSSyncFlags) async throws {
        try ntfsVolume.sync()
    }

    public func attributes(
        _ desiredAttributes: FSItem.GetAttributesRequest,
        of item: FSItem
    ) async throws -> FSItem.Attributes {
        guard let ntfsItem = item as? NTFSFSItem else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }
        return makeAttributes(for: ntfsItem, requested: desiredAttributes)
    }

    public func setAttributes(
        _ newAttributes: FSItem.SetAttributesRequest,
        on item: FSItem
    ) async throws -> FSItem.Attributes {
        guard !ntfsVolume.isReadOnly else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        }
        guard let ntfsItem = item as? NTFSFSItem else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }
        return makeAttributes(for: ntfsItem, requested: nil)
    }

    public func reclaimItem(_ item: FSItem) async throws {
        if let ntfsItem = item as? NTFSFSItem {
            itemsLock.withLock {
                _ = cachedItems.removeValue(forKey: ntfsItem.recordNumber)
            }
        }
    }

    // MARK: - FSVolume.PathConfOperations

    public var maximumLinkCount: Int { 1 }
    public var maximumNameLength: Int { 255 }
    public var restrictsOwnershipChanges: Bool { true }
    public var truncatesLongNames: Bool { false }

    // MARK: - FSVolume.Operations

    public func activate(options: FSTaskOptions) async throws -> FSItem {
        let root = NTFSFSItem(
            recordNumber: NTFSMFTIndex.rootDir.rawValue,
            itemType: .directory,
            fileSize: 0
        )
        itemsLock.withLock {
            cachedItems[root.recordNumber] = root
        }
        return root
    }

    public func deactivate(options: FSDeactivateOptions) async throws {
        bitLockerDevice?.wipeKeys()
        itemsLock.withLock {
            cachedItems.removeAll()
        }
    }

    public func lookupItem(
        named name: FSFileName,
        inDirectory directory: FSItem
    ) async throws -> (FSItem, FSFileName) {
        guard let dirItem = directory as? NTFSFSItem, dirItem.itemType == .directory else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTDIR))
        }
        guard let targetName = name.string else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }

        let entries = try ntfsVolume.listDirectory(dirItem.recordNumber)
        guard let match = entries.first(where: {
            !$0.isSystemHiddenMetadata && $0.name.caseInsensitiveCompare(targetName) == .orderedSame
        }) else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOENT))
        }

        let item = getOrCreateItem(from: match)
        return (item, FSFileName(string: match.name))
    }

    public func enumerateDirectory(
        _ directory: FSItem,
        startingAt cookie: FSDirectoryCookie,
        verifier: FSDirectoryVerifier,
        attributes: FSItem.GetAttributesRequest?,
        packer: FSDirectoryEntryPacker
    ) async throws -> FSDirectoryVerifier {
        guard let dirItem = directory as? NTFSFSItem, dirItem.itemType == .directory else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTDIR))
        }

        let entries = try ntfsVolume.listDirectory(dirItem.recordNumber)
            .filter { !$0.isSystemHiddenMetadata }

        let startIndex = Int(cookie.rawValue)
        if startIndex < entries.count {
            for idx in startIndex..<entries.count {
                let entry = entries[idx]
                let item = getOrCreateItem(from: entry)
                let attrs = attributes.map { makeAttributes(for: item, requested: $0) }
                let ok = packer.packEntry(
                    name: FSFileName(string: entry.name),
                    itemType: entry.isDirectory ? .directory : .file,
                    itemID: FSItem.Identifier(rawValue: entry.mftRecordNumber) ?? .invalid,
                    nextCookie: FSDirectoryCookie(rawValue: UInt64(idx + 1)),
                    attributes: attrs
                )
                if !ok { break }
            }
        }
        return verifier
    }

    public func createItem(
        named name: FSFileName,
        type: FSItem.ItemType,
        inDirectory directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest
    ) async throws -> (FSItem, FSFileName) {
        guard !ntfsVolume.isReadOnly else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    public func createSymbolicLink(
        named name: FSFileName,
        inDirectory directory: FSItem,
        attributes newAttributes: FSItem.SetAttributesRequest,
        linkContents contents: FSFileName
    ) async throws -> (FSItem, FSFileName) {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    public func createLink(
        to item: FSItem,
        named name: FSFileName,
        inDirectory directory: FSItem
    ) async throws -> FSFileName {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    public func removeItem(
        _ item: FSItem,
        named name: FSFileName,
        fromDirectory directory: FSItem
    ) async throws {
        guard !ntfsVolume.isReadOnly else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    public func renameItem(
        _ item: FSItem,
        inDirectory sourceDirectory: FSItem,
        named sourceName: FSFileName,
        to destinationName: FSFileName,
        inDirectory destinationDirectory: FSItem,
        overItem: FSItem?
    ) async throws -> FSFileName {
        guard !ntfsVolume.isReadOnly else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        }
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    public func readSymbolicLink(_ item: FSItem) async throws -> FSFileName {
        throw NSError(domain: NSPOSIXErrorDomain, code: Int(ENOTSUP))
    }

    // MARK: - FSVolume.ReadWriteOperations

    public func read(
        from item: FSItem,
        at offset: off_t,
        length: Int,
        into buffer: FSMutableFileDataBuffer
    ) async throws -> Int {
        guard let ntfsItem = item as? NTFSFSItem, ntfsItem.itemType == .file else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EISDIR))
        }
        let data = try ntfsVolume.readFile(
            recordNumber: ntfsItem.recordNumber,
            offset: UInt64(max(0, offset)),
            length: length
        )
        _ = buffer.withUnsafeMutableBytes { dst in
            data.copyBytes(to: dst.assumingMemoryBound(to: UInt8.self), count: min(data.count, dst.count))
        }
        return data.count
    }

    public func write(
        contents: Data,
        to item: FSItem,
        at offset: off_t
    ) async throws -> Int {
        guard !ntfsVolume.isReadOnly else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EROFS))
        }
        guard let ntfsItem = item as? NTFSFSItem, ntfsItem.itemType == .file else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EISDIR))
        }
        try ntfsVolume.writeFile(
            recordNumber: ntfsItem.recordNumber,
            data: contents,
            offset: UInt64(max(0, offset))
        )
        return contents.count
    }

    // MARK: - Helpers

    private func getOrCreateItem(from entry: NTFSDirectoryEntry) -> NTFSFSItem {
        itemsLock.lock()
        defer { itemsLock.unlock() }
        if let existing = cachedItems[entry.mftRecordNumber] {
            return existing
        }
        let item = NTFSFSItem(
            recordNumber: entry.mftRecordNumber,
            itemType: entry.isDirectory ? .directory : .file,
            fileSize: entry.fileSize,
            creationTime: entry.creationTime,
            modificationTime: entry.modificationTime
        )
        cachedItems[entry.mftRecordNumber] = item
        return item
    }

    private func makeAttributes(
        for item: NTFSFSItem,
        requested: FSItem.GetAttributesRequest?
    ) -> FSItem.Attributes {
        let attrs = FSItem.Attributes()
        attrs.fileID = FSItem.Identifier(rawValue: item.recordNumber) ?? .invalid
        attrs.parentID = .rootDirectory
        attrs.type = item.itemType
        attrs.size = item.fileSize
        attrs.allocSize = item.fileSize
        attrs.mode = item.itemType == .directory ? UInt32(S_IFDIR | 0o755) : UInt32(S_IFREG | 0o644)
        attrs.linkCount = 1
        attrs.uid = 0
        attrs.gid = 0
        attrs.flags = 0

        let birthSpec = timespec(tv_sec: Int(item.creationTime.timeIntervalSince1970), tv_nsec: 0)
        let modSpec = timespec(tv_sec: Int(item.modificationTime.timeIntervalSince1970), tv_nsec: 0)
        attrs.birthTime = birthSpec
        attrs.modifyTime = modSpec
        attrs.changeTime = modSpec
        attrs.accessTime = modSpec
        _ = requested
        return attrs
    }
}
