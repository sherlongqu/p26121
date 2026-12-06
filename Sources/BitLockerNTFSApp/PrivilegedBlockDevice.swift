import Foundation
import Darwin
import Shared

/// Thread-safe read-only `BlockDeviceProtocol` backed by a privileged `blntfs serve-ro` Unix socket.
public final class SocketBlockDevice: BlockDeviceProtocol, @unchecked Sendable {
    private let lock = NSLock()
    private let fd: Int32
    private let socketPath: String
    public let sectorSize: Int
    public let totalSize: UInt64
    public let isReadOnly: Bool = true
    private var isClosed = false

    public init(socketPath: String) throws {
        self.socketPath = socketPath
        let sockFD = socket(AF_UNIX, SOCK_STREAM, 0)
        guard sockFD >= 0 else {
            throw BlockDeviceError.ioFailure("Failed to create client Unix socket.")
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        _ = withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
            socketPath.withCString { cstr in
                strncpy(UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self), cstr, maxLen - 1)
            }
        }

        let res = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                connect(sockFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else {
            let errStr = String(cString: strerror(errno))
            close(sockFD)
            throw BlockDeviceError.ioFailure("Failed to connect to read-only device helper: \(errStr)")
        }

        self.fd = sockFD
        guard let handshake = Self.readExact(fd: sockFD, count: 16) else {
            close(sockFD)
            throw BlockDeviceError.ioFailure("Failed to read handshake from read-only device helper.")
        }

        let sec = handshake.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt64.self).littleEndian }
        let tot = handshake.withUnsafeBytes { $0.load(fromByteOffset: 8, as: UInt64.self).littleEndian }
        self.sectorSize = Int(sec)
        self.totalSize = tot
    }

    deinit {
        shutdown()
    }

    public func shutdown() {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed else { return }
        isClosed = true

        var req = Data(capacity: 16)
        var quitOffset = UInt64.max.littleEndian
        var zeroLen = UInt64(0).littleEndian
        withUnsafeBytes(of: &quitOffset) { req.append(contentsOf: $0) }
        withUnsafeBytes(of: &zeroLen) { req.append(contentsOf: $0) }
        _ = Self.writeExact(fd: fd, data: req)
        close(fd)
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

        var req = Data(capacity: 16)
        var offLE = offset.littleEndian
        var lenLE = UInt64(length).littleEndian
        withUnsafeBytes(of: &offLE) { req.append(contentsOf: $0) }
        withUnsafeBytes(of: &lenLE) { req.append(contentsOf: $0) }

        guard Self.writeExact(fd: fd, data: req),
              let respHeader = Self.readExact(fd: fd, count: 8) else {
            throw BlockDeviceError.ioFailure("Socket communication lost with read-only helper.")
        }

        let respLen = respHeader.withUnsafeBytes { $0.load(fromByteOffset: 0, as: Int64.self).littleEndian }
        guard respLen >= 0 else {
            throw BlockDeviceError.ioFailure("Privileged helper failed to read at offset \(offset).")
        }
        if respLen == 0 { return Data() }
        guard let payload = Self.readExact(fd: fd, count: Int(respLen)) else {
            throw BlockDeviceError.ioFailure("Truncated read payload from helper.")
        }
        return payload
    }

    public func write(_ data: Data, at offset: UInt64) throws {
        throw BlockDeviceError.readOnlyDevice
    }

    public func sync() throws {
        // Read-only device
    }

    private static func writeExact(fd: Int32, data: Data) -> Bool {
        data.withUnsafeBytes { ptr in
            guard let base = ptr.baseAddress else { return false }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n <= 0 { return false }
                sent += n
            }
            return true
        }
    }

    private static func readExact(fd: Int32, count: Int) -> Data? {
        var buf = Data(count: count)
        let ok = buf.withUnsafeMutableBytes { ptr -> Bool in
            guard let base = ptr.baseAddress else { return false }
            var recvd = 0
            while recvd < count {
                let n = Darwin.read(fd, base.advanced(by: recvd), count - recvd)
                if n <= 0 { return false }
                recvd += n
            }
            return true
        }
        return ok ? buf : nil
    }
}

/// Represents a discovered physical disk partition or user-opened disk image.
public struct DiskDriveItem: Identifiable, Equatable, Sendable {
    public var id: String { devicePath }
    public let bsdName: String
    public let devicePath: String
    public let displayName: String
    public let contentType: String
    public let sizeBytes: UInt64
    public let isImageFile: Bool
    public let isExternal: Bool

    public init(
        bsdName: String,
        devicePath: String,
        displayName: String,
        contentType: String,
        sizeBytes: UInt64,
        isImageFile: Bool = false,
        isExternal: Bool = true
    ) {
        self.bsdName = bsdName
        self.devicePath = devicePath
        self.displayName = displayName
        self.contentType = contentType
        self.sizeBytes = sizeBytes
        self.isImageFile = isImageFile
        self.isExternal = isExternal
    }
}

/// Scans connected macOS disks using `diskutil list -plist` to locate Windows/BitLocker/NTFS partitions.
public enum DiskScanner {
    public static func scanPartitions() -> [DiskDriveItem] {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        proc.arguments = ["list", "-plist"]
        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = Pipe()

        do {
            try proc.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            proc.waitUntilExit()
            guard let plist = try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let allDisks = plist["AllDisksAndPartitions"] as? [[String: Any]] else {
                return []
            }

            var results: [DiskDriveItem] = []
            for disk in allDisks {
                let wholeDiskID = disk["DeviceIdentifier"] as? String ?? ""
                let isInternal = wholeDiskID == "disk0" || wholeDiskID == "disk1" || wholeDiskID == "disk3"
                if let partitions = disk["Partitions"] as? [[String: Any]] {
                    for part in partitions {
                        guard let devID = part["DeviceIdentifier"] as? String else { continue }
                        let content = part["Content"] as? String ?? ""
                        let size = (part["Size"] as? NSNumber)?.uint64Value ?? 0
                        let volName = part["VolumeName"] as? String

                        let isWindowsPart = content == "Microsoft Basic Data"
                            || content.localizedCaseInsensitiveContains("NTFS")
                            || content.localizedCaseInsensitiveContains("Windows")
                        guard isWindowsPart && size > 64 * 1024 * 1024 else { continue }

                        results.append(DiskDriveItem(
                            bsdName: devID,
                            devicePath: "/dev/r\(devID)",
                            displayName: volName?.isEmpty == false ? volName! : "Windows Partition (\(devID))",
                            contentType: content,
                            sizeBytes: size,
                            isImageFile: false,
                            isExternal: !isInternal
                        ))
                    }
                }
            }
            return results
        } catch {
            return []
        }
    }
}

/// Opens a `BlockDeviceProtocol` in strict read-only mode, prompting for macOS admin authorization
/// via `osascript` if direct `/dev/rdisk*` read permission is denied.
public enum ReadOnlyDeviceOpener {
    public static func openReadOnly(path: String) throws -> BlockDeviceProtocol {
        let url = URL(fileURLWithPath: path)
        do {
            return try FileHandleBlockDevice(url: url, readOnly: true)
        } catch {
            let nsErr = error as NSError
            let isPermError = nsErr.domain == NSCocoaErrorDomain && (
                nsErr.code == NSFileReadNoPermissionError ||
                nsErr.code == NSFileWriteNoPermissionError ||
                nsErr.code == 257 ||
                nsErr.code == 513
            )
            let isPOSIXPerm = nsErr.domain == NSPOSIXErrorDomain && (nsErr.code == Int(EACCES) || nsErr.code == Int(EPERM))
            guard path.hasPrefix("/dev/") && (isPermError || isPOSIXPerm || nsErr.code == 256) else {
                throw error
            }
            return try openViaPrivilegedHelper(devicePath: path)
        }
    }

    private static func resolveHelperBinary() throws -> String {
        // 1. Bundled inside BitLockerNTFS.app/Contents/MacOS/blntfs
        if let execURL = Bundle.main.executableURL {
            let sibling = execURL.deletingLastPathComponent().appendingPathComponent("blntfs")
            if FileManager.default.isExecutableFile(atPath: sibling.path) {
                return sibling.path
            }
        }
        // 2. Fallback to SwiftPM debug/release bin directory next to current executable
        if let execURL = Bundle.main.executableURL {
            let candidate = execURL.deletingLastPathComponent().appendingPathComponent("blntfs")
            if FileManager.default.isExecutableFile(atPath: candidate.path) {
                return candidate.path
            }
        }
        throw BlockDeviceError.ioFailure("Could not locate 'blntfs' read-only helper binary inside app bundle.")
    }

    private static func openViaPrivilegedHelper(devicePath: String) throws -> SocketBlockDevice {
        // Validate strict /dev/rdisk... device path format before passing to privileged helper
        guard devicePath.range(of: "^/dev/r?disk[0-9]+(s[0-9]+)?$", options: .regularExpression) != nil else {
            throw BlockDeviceError.ioFailure("Rejected invalid device path: \(devicePath)")
        }

        let bundledHelper = try resolveHelperBinary()
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let privateDir = appSupport.appendingPathComponent("\(SharedConfig.appBundleID)/run", isDirectory: true)
        try FileManager.default.createDirectory(at: privateDir, withIntermediateDirectories: true, attributes: [
            .posixPermissions: 0o700
        ])

        // Use bundled helper directly when installed in /Applications (inherits app Full Disk Access);
        // only stage into private 0700 dir if running directly from CloudStorage.
        let executableHelper: String
        if bundledHelper.contains("/Library/CloudStorage/") {
            let stagedHelper = privateDir.appendingPathComponent("blntfs_ro_helper").path
            try? FileManager.default.removeItem(atPath: stagedHelper)
            try FileManager.default.copyItem(atPath: bundledHelper, toPath: stagedHelper)
            chmod(stagedHelper, 0o755)
            executableHelper = stagedHelper
        } else {
            executableHelper = bundledHelper
        }

        // Use per-user private NSTemporaryDirectory (/var/folders/.../T/, mode 0700) for short socket path (< 104 bytes)
        let sockPath = FileManager.default.temporaryDirectory
            .appendingPathComponent("blntfs_\(ProcessInfo.processInfo.processIdentifier)_\(UUID().uuidString.prefix(8)).sock")
            .path
        let logPath = privateDir.appendingPathComponent("helper.log").path
        try? FileManager.default.removeItem(atPath: logPath)
        let uid = getuid()

        func shQuote(_ s: String) -> String {
            "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
        }

        let shellCmd = "\(shQuote(executableHelper)) serve-ro \(shQuote(devicePath)) --socket \(shQuote(sockPath)) --uid \(uid) >\(shQuote(logPath)) 2>&1 &"
        let asEscaped = shellCmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let appleScriptSource = "do shell script \"\(asEscaped)\" with administrator privileges"

        let osa = Process()
        osa.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        osa.arguments = ["-e", appleScriptSource]
        let errPipe = Pipe()
        osa.standardError = errPipe

        try osa.run()
        osa.waitUntilExit()

        guard osa.terminationStatus == 0 else {
            let errMsg = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? "Authorization canceled"
            throw BlockDeviceError.ioFailure("Administrator authorization failed: \(errMsg.trimmingCharacters(in: .whitespacesAndNewlines))")
        }

        // Wait up to 4 seconds for the socket file to be ready
        let deadline = Date().addingTimeInterval(4.0)
        while Date() < deadline {
            if access(sockPath, F_OK) == 0 || FileManager.default.fileExists(atPath: sockPath) {
                return try SocketBlockDevice(socketPath: sockPath)
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        let helperLog = (try? String(contentsOfFile: logPath, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if helperLog.contains("Operation not permitted") || helperLog.contains("errno=1") {
            throw BlockDeviceError.ioFailure("macOS blocked access to external disk (TCC). Grant Full Disk Access to BitLockerNTFS.app in System Settings -> Privacy & Security -> Full Disk Access.")
        }
        let detail = helperLog.isEmpty ? "" : " (\(helperLog))"
        throw BlockDeviceError.ioFailure("Timed out waiting for read-only device helper socket.\(detail)")
    }
}
