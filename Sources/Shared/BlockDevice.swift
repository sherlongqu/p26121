import Foundation
import Darwin

/// Errors thrown by block device operations.
public enum BlockDeviceError: Error, LocalizedError, Sendable {
    case readOutOfBounds(offset: UInt64, length: Int, capacity: UInt64)
    case writeOutOfBounds(offset: UInt64, length: Int, capacity: UInt64)
    case readOnlyDevice
    case unalignedAccess(offset: UInt64, length: Int, sectorSize: Int)
    case ioFailure(String)
    case deviceRevoked

    public var errorDescription: String? {
        switch self {
        case .readOutOfBounds(let offset, let length, let capacity):
            return "Read out of bounds: offset=\(offset), length=\(length), capacity=\(capacity)"
        case .writeOutOfBounds(let offset, let length, let capacity):
            return "Write out of bounds: offset=\(offset), length=\(length), capacity=\(capacity)"
        case .readOnlyDevice:
            return "Attempted to write to a read-only block device."
        case .unalignedAccess(let offset, let length, let sectorSize):
            return "Unaligned block I/O: offset=\(offset), length=\(length), sectorSize=\(sectorSize)"
        case .ioFailure(let reason):
            return "Block device I/O failure: \(reason)"
        case .deviceRevoked:
            return "Block device resource has been revoked."
        }
    }
}

/// Abstract thread-safe block device interface shared across BitLocker, NTFS, FSKit, and tests.
public protocol BlockDeviceProtocol: Sendable {
    var sectorSize: Int { get }
    var totalSize: UInt64 { get }
    var isReadOnly: Bool { get }

    /// Reads `length` bytes starting at byte `offset`.
    func read(at offset: UInt64, length: Int) throws -> Data

    /// Writes `data` starting at byte `offset`.
    func write(_ data: Data, at offset: UInt64) throws

    /// Flushes any buffered writes to the underlying storage.
    func sync() throws
}

/// Thread-safe in-memory block device for unit testing and synthetic volume generation.
public final class MemoryBlockDevice: BlockDeviceProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private var storage: Data
    public let sectorSize: Int
    public var isReadOnly: Bool

    public var totalSize: UInt64 {
        lock.lock()
        defer { lock.unlock() }
        return UInt64(storage.count)
    }

    public init(size: Int, sectorSize: Int = 512, isReadOnly: Bool = false) {
        self.storage = Data(count: size)
        self.sectorSize = sectorSize
        self.isReadOnly = isReadOnly
    }

    public init(data: Data, sectorSize: Int = 512, isReadOnly: Bool = false) {
        self.storage = data
        self.sectorSize = sectorSize
        self.isReadOnly = isReadOnly
    }

    public func read(at offset: UInt64, length: Int) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard length >= 0, offset <= UInt64(storage.count),
              UInt64(length) <= UInt64(storage.count) - offset else {
            throw BlockDeviceError.readOutOfBounds(
                offset: offset,
                length: length,
                capacity: UInt64(storage.count)
            )
        }
        let start = Int(offset)
        return storage.subdata(in: start..<(start + length))
    }

    public func write(_ data: Data, at offset: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !isReadOnly else {
            throw BlockDeviceError.readOnlyDevice
        }
        guard offset <= UInt64(storage.count),
              UInt64(data.count) <= UInt64(storage.count) - offset else {
            throw BlockDeviceError.writeOutOfBounds(
                offset: offset,
                length: data.count,
                capacity: UInt64(storage.count)
            )
        }
        let start = Int(offset)
        storage.replaceSubrange(start..<(start + data.count), with: data)
    }

    public func sync() throws {
        // In-memory storage is always synchronized.
    }

    public func snapshot() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return storage
    }
}

/// File-backed block device (supports raw disk images for local CLI / testing).
public final class FileHandleBlockDevice: BlockDeviceProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private let handle: FileHandle
    public let sectorSize: Int
    public let totalSize: UInt64
    public let isReadOnly: Bool
    private var isClosed = false

    public init(url: URL, sectorSize: Int = 512, readOnly: Bool = false) throws {
        let flags = (readOnly ? O_RDONLY : O_RDWR) | O_CLOEXEC
        let fd = Darwin.open(url.path, flags)
        guard fd >= 0 else {
            let errCode = errno
            let errMsg = String(cString: strerror(errCode))
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(errCode), userInfo: [
                NSLocalizedDescriptionKey: "Cannot open \(url.path): \(errMsg) (errno=\(errCode))"
            ])
        }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        self.handle = handle
        self.isReadOnly = readOnly

        // Query macOS BSD block device geometry via ioctl if applicable; fallback to file end offset.
        var detectedSectorSize = sectorSize
        var detectedTotalSize: UInt64 = 0

        var blockSize: UInt32 = 0
        var blockCount: UInt64 = 0
        // DKIOCGETBLOCKSIZE = _IOR('d', 24, uint32_t) = 0x40046418
        // DKIOCGETBLOCKCOUNT = _IOR('d', 25, uint64_t) = 0x40086419
        if ioctl(fd, 0x40046418, &blockSize) == 0 && blockSize > 0,
           ioctl(fd, 0x40086419, &blockCount) == 0 && blockCount > 0 {
            detectedSectorSize = Int(blockSize)
            detectedTotalSize = blockCount * UInt64(blockSize)
        } else {
            detectedTotalSize = try handle.seekToEnd()
        }

        self.sectorSize = detectedSectorSize
        self.totalSize = detectedTotalSize
    }

    deinit {
        close()
    }

    /// Explicitly closes the underlying file descriptor so BSD media nodes are released immediately.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        isClosed = true
        try? handle.close()
    }

    public func read(at offset: UInt64, length: Int) throws -> Data {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else {
            throw BlockDeviceError.deviceRevoked
        }
        guard length > 0 else { return Data() }
        guard offset <= totalSize, UInt64(length) <= totalSize - offset else {
            throw BlockDeviceError.readOutOfBounds(offset: offset, length: length, capacity: totalSize)
        }

        // Raw BSD devices (/dev/rdisk*) require sector-aligned offsets and lengths.
        let sec = UInt64(max(512, sectorSize))
        let alignedStart = (offset / sec) * sec
        let alignedEnd = min(totalSize, ((offset + UInt64(length) + sec - 1) / sec) * sec)
        let alignedLen = Int(alignedEnd - alignedStart)

        var buffer = Data(count: alignedLen)
        let bytesRead = buffer.withUnsafeMutableBytes { ptr -> Int in
            guard let base = ptr.baseAddress else { return -1 }
            return pread(handle.fileDescriptor, base, alignedLen, off_t(alignedStart))
        }
        guard bytesRead >= 0 else {
            let errStr = String(cString: strerror(errno))
            throw BlockDeviceError.ioFailure("pread failed at \(alignedStart) (len=\(alignedLen)): \(errStr)")
        }

        let sliceStart = Int(offset - alignedStart)
        let sliceEnd = min(bytesRead, sliceStart + length)
        guard sliceStart < sliceEnd else {
            return Data()
        }
        return buffer.subdata(in: sliceStart..<sliceEnd)
    }

    public func write(_ data: Data, at offset: UInt64) throws {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else {
            throw BlockDeviceError.deviceRevoked
        }
        guard !isReadOnly else {
            throw BlockDeviceError.readOnlyDevice
        }
        guard offset <= totalSize, UInt64(data.count) <= totalSize - offset else {
            throw BlockDeviceError.writeOutOfBounds(offset: offset, length: data.count, capacity: totalSize)
        }
        try handle.seek(toOffset: offset)
        try handle.write(contentsOf: data)
    }

    public func sync() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else {
            throw BlockDeviceError.deviceRevoked
        }
        try handle.synchronize()
    }
}
