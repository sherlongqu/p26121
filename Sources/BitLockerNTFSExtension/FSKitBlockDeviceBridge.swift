import Foundation
import FSKit
import Shared

/// Adapts Apple FSKit's `FSBlockDeviceResource` to `BlockDeviceProtocol`.
/// Ensures all reads/writes to the underlying block device conform to `blockSize` alignment.
@available(macOS 15.4, *)
public final class FSKitBlockDeviceBridge: BlockDeviceProtocol, @unchecked Sendable {
    public let resource: FSBlockDeviceResource
    public let sectorSize: Int
    public let totalSize: UInt64
    public let isReadOnly: Bool

    public init(resource: FSBlockDeviceResource, readOnly: Bool = false) {
        self.resource = resource
        self.sectorSize = max(512, Int(resource.blockSize))
        self.totalSize = resource.blockCount * resource.blockSize
        self.isReadOnly = readOnly || !resource.isWritable
    }

    public func read(at offset: UInt64, length: Int) throws -> Data {
        guard !resource.isRevoked else {
            throw BlockDeviceError.deviceRevoked
        }
        guard length > 0 else { return Data() }
        guard offset + UInt64(length) <= totalSize else {
            throw BlockDeviceError.readOutOfBounds(offset: offset, length: length, capacity: totalSize)
        }

        let sec = UInt64(sectorSize)
        let alignedStart = (offset / sec) * sec
        let alignedEnd = ((offset + UInt64(length) + sec - 1) / sec) * sec
        let alignedLen = Int(alignedEnd - alignedStart)

        var buffer = Data(count: alignedLen)
        try buffer.withUnsafeMutableBytes { rawBuf in
            guard let base = rawBuf.baseAddress else {
                throw BlockDeviceError.ioFailure("Null read buffer.")
            }
            let mutableSpan = UnsafeMutableRawBufferPointer(start: base, count: alignedLen)
            _ = try resource.read(into: mutableSpan, startingAt: off_t(alignedStart), length: alignedLen)
        }

        let sliceOffset = Int(offset - alignedStart)
        return buffer.subdata(in: sliceOffset..<(sliceOffset + length))
    }

    public func write(_ data: Data, at offset: UInt64) throws {
        guard !resource.isRevoked else {
            throw BlockDeviceError.deviceRevoked
        }
        guard !isReadOnly else {
            throw BlockDeviceError.readOnlyDevice
        }
        guard !data.isEmpty else { return }
        guard offset + UInt64(data.count) <= totalSize else {
            throw BlockDeviceError.writeOutOfBounds(offset: offset, length: data.count, capacity: totalSize)
        }

        let sec = UInt64(sectorSize)
        let alignedStart = (offset / sec) * sec
        let alignedEnd = ((offset + UInt64(data.count) + sec - 1) / sec) * sec
        let alignedLen = Int(alignedEnd - alignedStart)

        var writeBuf: Data
        if offset == alignedStart && data.count == alignedLen {
            writeBuf = data
        } else {
            writeBuf = try read(at: alignedStart, length: alignedLen)
            let sliceOffset = Int(offset - alignedStart)
            writeBuf.replaceSubrange(sliceOffset..<(sliceOffset + data.count), with: data)
        }

        try writeBuf.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else {
                throw BlockDeviceError.ioFailure("Null write buffer.")
            }
            let span = UnsafeRawBufferPointer(start: base, count: alignedLen)
            _ = try resource.write(from: span, startingAt: off_t(alignedStart), length: alignedLen)
        }
    }

    public func sync() throws {
        guard !resource.isRevoked else {
            throw BlockDeviceError.deviceRevoked
        }
        try resource.metadataFlush()
    }
}
