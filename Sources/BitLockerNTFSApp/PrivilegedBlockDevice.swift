import Foundation
import Darwin
import LocalAuthentication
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

        var noSigPipe: Int32 = 1
        _ = setsockopt(sockFD, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 15, tv_usec: 0)
        _ = setsockopt(sockFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(sockFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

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
        unlink(socketPath)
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

/// Manages optional one-time installation of the root-owned read-only helper and Touch ID authentication.
public enum TouchIDHelperManager {
    public static let installedHelperPath = "/usr/local/libexec/blntfs-ro-helper"
    public static let sudoersFilePath = "/etc/sudoers.d/bitlockerntfs"

    public static var isInstalled: Bool {
        var helperStat = stat()
        guard lstat(installedHelperPath, &helperStat) == 0,
              (helperStat.st_mode & S_IFMT) == S_IFREG,
              helperStat.st_uid == 0,
              (helperStat.st_mode & 0o022) == 0,
              access(installedHelperPath, X_OK) == 0 else {
            return false
        }
        var sudoStat = stat()
        guard lstat(sudoersFilePath, &sudoStat) == 0,
              (sudoStat.st_mode & S_IFMT) == S_IFREG,
              sudoStat.st_uid == 0 else {
            return false
        }
        return true
    }

    public static func install(fromBundledHelper bundledHelper: String) throws {
        let userName = NSUserName()
        guard userName.range(of: "^[A-Za-z0-9_.-]+$", options: .regularExpression) != nil else {
            throw BlockDeviceError.ioFailure("Unsupported username for sudoers configuration.")
        }

        let privateDir = try ensurePrivateRunDirectory()
        let sourceHelper: String
        if bundledHelper.contains("/Library/CloudStorage/") {
            let staged = privateDir.appendingPathComponent("blntfs_install_src").path
            try? FileManager.default.removeItem(atPath: staged)
            try FileManager.default.copyItem(atPath: bundledHelper, toPath: staged)
            chmod(staged, 0o755)
            sourceHelper = staged
        } else {
            sourceHelper = bundledHelper
        }

        let tmpSudoers = privateDir.appendingPathComponent("bitlockerntfs.sudoers.tmp").path
        try? FileManager.default.removeItem(atPath: tmpSudoers)
        let ruleContent = "\(userName) ALL=(root) NOPASSWD: \(installedHelperPath) serve-ro /dev/rdisk*\n"
        try ruleContent.write(toFile: tmpSudoers, atomically: true, encoding: .utf8)
        chmod(tmpSudoers, 0o600)

        defer {
            try? FileManager.default.removeItem(atPath: tmpSudoers)
            if bundledHelper.contains("/Library/CloudStorage/") {
                try? FileManager.default.removeItem(atPath: sourceHelper)
            }
        }

        let shellCmd = [
            "mkdir -p /usr/local/libexec",
            "chown root:wheel /usr/local/libexec",
            "chmod 0755 /usr/local/libexec",
            "cp \(shQuote(sourceHelper)) \(shQuote(installedHelperPath))",
            "chown root:wheel \(shQuote(installedHelperPath))",
            "chmod 0755 \(shQuote(installedHelperPath))",
            "/usr/sbin/visudo -cf \(shQuote(tmpSudoers))",
            "mkdir -p /etc/sudoers.d",
            "mv \(shQuote(tmpSudoers)) \(shQuote(sudoersFilePath))",
            "chown root:wheel \(shQuote(sudoersFilePath))",
            "chmod 0440 \(shQuote(sudoersFilePath))"
        ].joined(separator: " && ")

        try runAdminAppleScript(shellCommand: shellCmd)
    }

    public static func uninstall() throws {
        let shellCmd = "rm -f \(shQuote(installedHelperPath)) \(shQuote(sudoersFilePath))"
        try runAdminAppleScript(shellCommand: shellCmd)
    }

    public static func authenticateWithTouchID(reason: String) throws {
        let context = LAContext()
        var authError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError) else {
            throw BlockDeviceError.ioFailure(
                "Biometric or system authentication unavailable: \(authError?.localizedDescription ?? "Unknown error")"
            )
        }

        let sema = DispatchSemaphore(value: 0)
        final class AuthResultBox: @unchecked Sendable {
            var success = false
            var error: Error?
        }
        let result = AuthResultBox()

        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { ok, err in
            result.success = ok
            result.error = err
            sema.signal()
        }
        sema.wait()

        guard result.success else {
            let reasonMsg = result.error?.localizedDescription ?? "Authentication canceled"
            throw BlockDeviceError.ioFailure("Authentication canceled or failed: \(reasonMsg)")
        }
    }

    fileprivate static func ensurePrivateRunDirectory() throws -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        let privateDir = appSupport.appendingPathComponent("\(SharedConfig.appBundleID)/run", isDirectory: true)
        try FileManager.default.createDirectory(at: privateDir, withIntermediateDirectories: true, attributes: [
            .posixPermissions: 0o700
        ])
        return privateDir
    }

    fileprivate static func shQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    fileprivate static func runAdminAppleScript(shellCommand: String) throws {
        let asEscaped = shellCommand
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
    }
}

/// Opens a `BlockDeviceProtocol` in strict read-only mode, using Touch ID + installed root helper when available,
/// or prompting for macOS admin authorization via `osascript` if direct `/dev/rdisk*` read permission is denied.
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

    public static func resolveHelperBinary() throws -> String {
        // 1. Bundled inside BitLockerNTFS.app/Contents/MacOS/blntfs
        if let execURL = Bundle.main.executableURL {
            let sibling = execURL.deletingLastPathComponent().appendingPathComponent("blntfs")
            if FileManager.default.isExecutableFile(atPath: sibling.path) {
                return sibling.path
            }
        }
        throw BlockDeviceError.ioFailure("Could not locate 'blntfs' read-only helper binary inside app bundle.")
    }

    private static func openViaPrivilegedHelper(devicePath: String) throws -> SocketBlockDevice {
        // Validate strict /dev/r?disk... device path format and normalize to /dev/rdisk...
        guard devicePath.range(of: "^/dev/r?disk[0-9]+(s[0-9]+)?$", options: .regularExpression) != nil else {
            throw BlockDeviceError.ioFailure("Rejected invalid device path: \(devicePath)")
        }
        let normalizedDevice = devicePath.hasPrefix("/dev/disk")
            ? "/dev/r" + devicePath.dropFirst("/dev/".count)
            : devicePath

        let privateDir = try TouchIDHelperManager.ensurePrivateRunDirectory()
        let token = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8))
        // Use per-user private NSTemporaryDirectory (/var/folders/.../T/, mode 0700) for short socket path (< 104 bytes)
        let sockPath = FileManager.default.temporaryDirectory
            .appendingPathComponent("blntfs_\(ProcessInfo.processInfo.processIdentifier)_\(token).sock")
            .path
        let logPath = privateDir.appendingPathComponent("helper.log").path
        try? FileManager.default.removeItem(atPath: logPath)
        let uid = getuid()

        var spawnedProcess: Process?
        let usedTouchIDHelper: Bool

        if TouchIDHelperManager.isInstalled {
            usedTouchIDHelper = true
            try TouchIDHelperManager.authenticateWithTouchID(
                reason: "Unlock read-only access to \(normalizedDevice)"
            )

            FileManager.default.createFile(atPath: logPath, contents: nil, attributes: [.posixPermissions: 0o600])
            let logHandle = try FileHandle(forWritingTo: URL(fileURLWithPath: logPath))

            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/sudo")
            proc.arguments = [
                "-n",
                TouchIDHelperManager.installedHelperPath,
                "serve-ro",
                normalizedDevice,
                "--socket",
                sockPath,
                "--uid",
                "\(uid)"
            ]
            proc.standardOutput = logHandle
            proc.standardError = logHandle
            try proc.run()
            try? logHandle.close()
            spawnedProcess = proc
        } else {
            usedTouchIDHelper = false
            let bundledHelper = try resolveHelperBinary()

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

            let shellCmd = "\(TouchIDHelperManager.shQuote(executableHelper)) serve-ro \(TouchIDHelperManager.shQuote(normalizedDevice)) --socket \(TouchIDHelperManager.shQuote(sockPath)) --uid \(uid) >\(TouchIDHelperManager.shQuote(logPath)) 2>&1 &"
            try TouchIDHelperManager.runAdminAppleScript(shellCommand: shellCmd)
        }

        // Wait up to 4 seconds for the socket file to be ready and accepting connections
        let deadline = Date().addingTimeInterval(4.0)
        var lastConnectError: Error?
        while Date() < deadline {
            if access(sockPath, F_OK) == 0 || FileManager.default.fileExists(atPath: sockPath) {
                do {
                    return try SocketBlockDevice(socketPath: sockPath)
                } catch {
                    lastConnectError = error
                }
            }
            if let proc = spawnedProcess, !proc.isRunning {
                break
            }
            Thread.sleep(forTimeInterval: 0.05)
        }
        if let lastConnectError {
            throw lastConnectError
        }

        let helperLog = (try? String(contentsOfFile: logPath, encoding: .utf8))?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if helperLog.contains("Operation not permitted") || helperLog.contains("errno=1") {
            let targetLabel = usedTouchIDHelper
                ? TouchIDHelperManager.installedHelperPath
                : "BitLockerNTFS.app"
            throw BlockDeviceError.ioFailure(
                "macOS blocked access to external disk (TCC). Grant Full Disk Access to \(targetLabel) in System Settings -> Privacy & Security -> Full Disk Access."
            )
        }
        let detail = helperLog.isEmpty ? "" : " (\(helperLog))"
        throw BlockDeviceError.ioFailure("Timed out waiting for read-only device helper socket.\(detail)")
    }
}
