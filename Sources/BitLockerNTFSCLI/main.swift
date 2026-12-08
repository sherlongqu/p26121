import Foundation
import Darwin
import Shared
import BitLockerCore
import NTFSCore

enum CLIError: Error, LocalizedError {
    case invalidArguments(String)
    case fileNotFound(String)

    var errorDescription: String? {
        switch self {
        case .invalidArguments(let msg):
            return "Invalid arguments: \(msg)"
        case .fileNotFound(let name):
            return "File not found in volume: \(name)"
        }
    }
}

struct ParsedOptions {
    let command: String
    let targetPath: String?
    var password: String?
    var recoveryKey: String?
    var fileName: String?
    var outputPath: String?
    var inputPath: String?
    var recordNumber: UInt64 = NTFSMFTIndex.rootDir.rawValue
    var fileMFTNumber: UInt64?
    var offset: UInt64 = 0
    var forceReadOnly: Bool = false
    var socketPath: String?
    var targetUID: uid_t?
}

func printUsage() {
    let usage = """
    blntfs - BitLocker + NTFS User-Space CLI Test Tool

    USAGE:
      blntfs probe <image-or-device>
      blntfs ls <image-or-device> [--password <pwd> | --recovery <48-digits>] [--record <mft-id>]
      blntfs cat <image-or-device> --file <name> [--password <pwd> | --recovery <48-digits>] [--out <path>]
      blntfs write <image-or-device> --file <name> --in <local-file> [--offset <bytes>] [--password <pwd> | --recovery <48-digits>]
      blntfs help

    EXAMPLES:
      blntfs probe /dev/rdisk4s1
      blntfs ls ./bitlocker_ntfs.img --password "MyPassword"
      blntfs cat ./bitlocker_ntfs.img --file hello.txt --recovery 000121-000242-...
    """
    print(usage)
}

func parseArgs(_ args: [String]) throws -> ParsedOptions {
    guard args.count >= 2 else {
        return ParsedOptions(command: "help", targetPath: nil)
    }
    let command = args[1]
    if command == "help" || command == "--help" || command == "-h" {
        return ParsedOptions(command: "help", targetPath: nil)
    }

    guard args.count >= 3 else {
        throw CLIError.invalidArguments("Missing target image or device path.")
    }

    var opts = ParsedOptions(command: command, targetPath: args[2])
    var idx = 3
    while idx < args.count {
        let arg = args[idx]
        switch arg {
        case "--password", "-p":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for \(arg)") }
            opts.password = args[idx + 1]
            idx += 2
        case "--recovery", "-k":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for \(arg)") }
            opts.recoveryKey = args[idx + 1]
            idx += 2
        case "--file", "-f":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for \(arg)") }
            opts.fileName = args[idx + 1]
            idx += 2
        case "--out", "-o":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for \(arg)") }
            opts.outputPath = args[idx + 1]
            idx += 2
        case "--in", "-i":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for \(arg)") }
            opts.inputPath = args[idx + 1]
            idx += 2
        case "--record":
            guard idx + 1 < args.count, let val = UInt64(args[idx + 1]) else {
                throw CLIError.invalidArguments("Invalid MFT record number.")
            }
            opts.recordNumber = val
            idx += 2
        case "--mft":
            guard idx + 1 < args.count, let val = UInt64(args[idx + 1]) else {
                throw CLIError.invalidArguments("Invalid file MFT record number.")
            }
            opts.fileMFTNumber = val
            idx += 2
        case "--offset":
            guard idx + 1 < args.count, let val = UInt64(args[idx + 1]) else {
                throw CLIError.invalidArguments("Invalid byte offset.")
            }
            opts.offset = val
            idx += 2
        case "--rdonly", "-r":
            opts.forceReadOnly = true
            idx += 1
        case "--socket":
            guard idx + 1 < args.count else { throw CLIError.invalidArguments("Missing value for --socket") }
            opts.socketPath = args[idx + 1]
            idx += 2
        case "--uid":
            guard idx + 1 < args.count, let val = UInt32(args[idx + 1]) else {
                throw CLIError.invalidArguments("Invalid UID value.")
            }
            opts.targetUID = uid_t(val)
            idx += 2
        default:
            throw CLIError.invalidArguments("Unknown option: \(arg)")
        }
    }
    return opts
}

func openNTFSVolume(path: String, opts: ParsedOptions, readOnly: Bool) throws -> (NTFSVolume, BitLockerBlockDevice?) {
    let url = URL(fileURLWithPath: path)
    let rawDevice = try FileHandleBlockDevice(url: url, readOnly: readOnly)
    let sector0 = try rawDevice.read(at: 0, length: 512)

    if BitLockerParser.isBitLockerBootSector(sector0) {
        let bl = try BitLockerBlockDevice(underlying: rawDevice, readOnly: readOnly)
        if try !bl.unlockWithClearKeyIfPresent() {
            if let pwd = opts.password {
                try bl.unlock(password: pwd)
            } else if let rec = opts.recoveryKey {
                try bl.unlock(recoveryPassword: rec)
            } else {
                throw BitLockerError.authenticationRequired
            }
        }
        let ntfs = try NTFSVolume(device: bl, forceReadOnly: readOnly || opts.forceReadOnly)
        return (ntfs, bl)
    }

    let ntfs = try NTFSVolume(device: rawDevice, forceReadOnly: readOnly || opts.forceReadOnly)
    return (ntfs, nil)
}

func runProbe(path: String) throws {
    let url = URL(fileURLWithPath: path)
    let dev = try FileHandleBlockDevice(url: url, readOnly: true)
    let sector0 = try dev.read(at: 0, length: 512)

    print("Target: \(path)")
    print("Capacity: \(dev.totalSize) bytes (sectorSize=\(dev.sectorSize))")

    if BitLockerParser.isBitLockerBootSector(sector0) {
        let boot = try BitLockerParser.parseBootSector(from: dev)
        let meta = try BitLockerParser.parseMetadata(from: dev, boot: boot)
        print("Type: BitLocker (-FVE-FS-)")
        print("Volume GUID: \(meta.volumeGUID.uuidString)")
        print("Description: \(meta.description.isEmpty ? "(none)" : meta.description)")
        print("Cipher: \(meta.cipher.displayName)")
        print("Protectors: ClearKey=\(meta.hasClearKey), Password=\(meta.supportsUserPassword), RecoveryKey=\(meta.supportsRecoveryPassword)")
        for (i, vmk) in meta.vmkEntries.enumerated() {
            print(String(format: "  VMK[%d]: prot=0x%04X (%@) guid=%@ hasSalt=%@ hasEncVMK=%@ hasClear=%@",
                         i, vmk.rawProtectionType, String(describing: vmk.protectionType),
                         vmk.guid.uuidString,
                         "\(vmk.salt != nil)", "\(vmk.encryptedVMK != nil)", "\(vmk.clearVMK != nil)"))
        }
        print("FVE Datums: \(meta.debugDatumSummary.joined(separator: " | "))")
    } else if NTFSVolume.isNTFSBootSector(sector0) {
        let ntfs = try NTFSVolume(device: dev, forceReadOnly: true)
        print("Type: Plain NTFS")
        print("Volume Label: \(ntfs.volumeName)")
        print("Dirty Bit: \(ntfs.volumeFlags.contains(.isDirty))")
        print("Hibernation (Fast Startup): \(ntfs.hasHibernationState)")
    } else {
        print("Type: Unrecognized filesystem (neither BitLocker nor NTFS)")
    }
}

func runList(path: String, opts: ParsedOptions) throws {
    let (ntfs, bl) = try openNTFSVolume(path: path, opts: opts, readOnly: true)
    defer { bl?.wipeKeys() }

    print("Volume: \(ntfs.volumeName) | ReadOnly: \(ntfs.isReadOnly)")
    if let reason = ntfs.readOnlyReason {
        print("ReadOnly Reason: \(reason)")
    }

    let entries = try ntfs.listDirectory(opts.recordNumber)
        .filter { !$0.isSystemHiddenMetadata }

    for entry in entries {
        let kind = entry.isDirectory ? "<DIR>" : "<FILE>"
        print("\(kind)\tMFT#\(entry.mftRecordNumber)\t\(entry.fileSize) B\t\(entry.name)")
    }
}

func runCat(path: String, opts: ParsedOptions) throws {
    if opts.fileName == nil && opts.fileMFTNumber == nil {
        throw CLIError.invalidArguments("--file <name> or --mft <id> is required for 'cat'.")
    }
    let (ntfs, bl) = try openNTFSVolume(path: path, opts: opts, readOnly: true)
    defer { bl?.wipeKeys() }

    let targetMFT: UInt64
    if let explicitMFT = opts.fileMFTNumber {
        targetMFT = explicitMFT
    } else {
        let targetName = opts.fileName!
        let entries = try ntfs.listDirectory(opts.recordNumber)
        guard let match = entries.first(where: {
            !$0.isSystemHiddenMetadata && $0.name.caseInsensitiveCompare(targetName) == .orderedSame
        }) else {
            let available = entries.filter { !$0.isSystemHiddenMetadata }.map(\.name).joined(separator: ", ")
            throw CLIError.fileNotFound("\(targetName) (available in MFT#\(opts.recordNumber): [\(available)])")
        }
        targetMFT = match.mftRecordNumber
    }

    let size = try ntfs.fileSize(recordNumber: targetMFT)

    if let outPath = opts.outputPath {
        let outURL = URL(fileURLWithPath: outPath)
        FileManager.default.createFile(atPath: outURL.path, contents: nil)
        let outHandle = try FileHandle(forWritingTo: outURL)
        defer { try? outHandle.close() }

        let chunkSize: UInt64 = 4 * 1024 * 1024
        var offset: UInt64 = 0
        while offset < size {
            let toRead = Int(min(chunkSize, size - offset))
            let chunk = try ntfs.readFile(recordNumber: targetMFT, offset: offset, length: toRead)
            if chunk.isEmpty { break }
            try outHandle.write(contentsOf: chunk)
            offset += UInt64(chunk.count)
        }
        print("Extracted \(offset) bytes to \(outPath)")
    } else {
        let data = try ntfs.readFile(recordNumber: targetMFT, offset: 0, length: Int(size))
        if let text = String(data: data, encoding: .utf8) {
            print(text, terminator: "")
        } else {
            FileHandle.standardOutput.write(data)
        }
    }
}

func runWrite(path: String, opts: ParsedOptions) throws {
    guard let targetName = opts.fileName, let inputPath = opts.inputPath else {
        throw CLIError.invalidArguments("--file <name> and --in <local-file> are required for 'write'.")
    }
    let (ntfs, bl) = try openNTFSVolume(path: path, opts: opts, readOnly: opts.forceReadOnly)
    defer { bl?.wipeKeys() }

    let entries = try ntfs.listDirectory(opts.recordNumber)
    guard let match = entries.first(where: {
        !$0.isSystemHiddenMetadata && $0.name.caseInsensitiveCompare(targetName) == .orderedSame
    }) else {
        throw CLIError.fileNotFound(targetName)
    }

    let payload = try Data(contentsOf: URL(fileURLWithPath: inputPath))
    try ntfs.writeFile(recordNumber: match.mftRecordNumber, data: payload, offset: opts.offset)
    try ntfs.sync()
    print("Wrote \(payload.count) bytes to '\(match.name)' at offset \(opts.offset).")
}

func writeExact(fd: Int32, data: Data) -> Bool {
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

func readExact(fd: Int32, count: Int) -> Data? {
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

private nonisolated(unsafe) var serveShouldStop: sig_atomic_t = 0

private func handleStopSignal(_ sig: Int32) {
    serveShouldStop = 1
}

func runServeReadOnly(path: String, opts: ParsedOptions) throws {
    guard let sockPath = opts.socketPath else {
        throw CLIError.invalidArguments("--socket <path> is required for 'serve-ro'.")
    }
    guard !sockPath.contains(".."),
          sockPath.range(
            of: "^/(private/)?(var/folders/[A-Za-z0-9_/+=-]+/T|tmp)/blntfs_[0-9]+_[A-Za-z0-9]{8}\\.sock$",
            options: .regularExpression
          ) != nil else {
        throw CLIError.invalidArguments("Rejected unsafe socket path: \(sockPath)")
    }

    // When invoked via sudo, enforce /dev/r?disk... device path and bind to SUDO_UID so callers cannot spoof --uid.
    var effectiveTargetUID = opts.targetUID
    if let sudoUIDStr = ProcessInfo.processInfo.environment["SUDO_UID"] {
        guard path.range(of: "^/dev/r?disk[0-9]+(s[0-9]+)?$", options: .regularExpression) != nil else {
            throw CLIError.invalidArguments("Rejected device path under sudo: \(path)")
        }
        guard let sudoUID = uid_t(sudoUIDStr), sudoUID > 0 else {
            throw CLIError.invalidArguments("Invalid SUDO_UID.")
        }
        effectiveTargetUID = sudoUID
    }

    signal(SIGPIPE, SIG_IGN)
    var sa = sigaction()
    sa.__sigaction_u.__sa_handler = handleStopSignal
    sigemptyset(&sa.sa_mask)
    sa.sa_flags = 0
    sigaction(SIGTERM, &sa, nil)
    sigaction(SIGINT, &sa, nil)

    // Probe geometry once, then immediately close the descriptor so the BSD media node is not held open.
    let probeDev = try FileHandleBlockDevice(url: URL(fileURLWithPath: path), readOnly: true)
    let probedSectorSize = probeDev.sectorSize
    let probedTotalSize = probeDev.totalSize
    probeDev.close()

    var st = stat()
    if lstat(sockPath, &st) == 0 {
        guard (st.st_mode & S_IFMT) == S_IFSOCK else {
            throw CLIError.invalidArguments("Refusing to overwrite non-socket file at \(sockPath).")
        }
        unlink(sockPath)
    }

    let serverFD = socket(AF_UNIX, SOCK_STREAM, 0)
    guard serverFD >= 0 else {
        throw BlockDeviceError.ioFailure("Failed to create Unix socket.")
    }
    var serverOpen = true
    var socketUnlinked = false
    defer {
        if serverOpen { close(serverFD) }
        if !socketUnlinked { unlink(sockPath) }
    }

    var addr = sockaddr_un()
    addr.sun_family = sa_family_t(AF_UNIX)
    let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
    guard sockPath.utf8.count < maxLen else {
        throw CLIError.invalidArguments("Socket path too long.")
    }
    _ = withUnsafeMutablePointer(to: &addr.sun_path) { ptr in
        sockPath.withCString { cstr in
            strncpy(UnsafeMutableRawPointer(ptr).assumingMemoryBound(to: CChar.self), cstr, maxLen - 1)
        }
    }

    let bindRes = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
            bind(serverFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
        }
    }
    guard bindRes == 0 else {
        throw BlockDeviceError.ioFailure("Failed to bind Unix socket at \(sockPath).")
    }

    if let targetUID = effectiveTargetUID {
        chown(sockPath, targetUID, gid_t(bitPattern: -1))
    }
    chmod(sockPath, 0o600)

    guard listen(serverFD, 1) == 0 else {
        throw BlockDeviceError.ioFailure("Failed to listen on Unix socket.")
    }

    // Single-client lifetime: wait up to 15s for the parent app to connect, then exit cleanly on disconnect.
    var acceptPFD = pollfd(fd: serverFD, events: Int16(POLLIN), revents: 0)
    let acceptReady = Darwin.poll(&acceptPFD, 1, 15_000)
    guard acceptReady > 0, serveShouldStop == 0 else {
        return
    }

    let clientFD = accept(serverFD, nil, nil)
    // Close listening socket and unlink path immediately after single-client accept.
    close(serverFD)
    serverOpen = false
    unlink(sockPath)
    socketUnlinked = true

    guard clientFD >= 0 else {
        return
    }
    defer { close(clientFD) }

    // Enforce peer UID matches the authorized user who spawned the helper.
    if let expectedUID = effectiveTargetUID {
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        if getpeereid(clientFD, &peerUID, &peerGID) != 0 || peerUID != expectedUID {
            return
        }
    }

    // Handshake: sectorSize (UInt64 LE) + totalSize (UInt64 LE)
    var handshake = Data(capacity: 16)
    var secLE = UInt64(probedSectorSize).littleEndian
    var totLE = probedTotalSize.littleEndian
    withUnsafeBytes(of: &secLE) { handshake.append(contentsOf: $0) }
    withUnsafeBytes(of: &totLE) { handshake.append(contentsOf: $0) }
    guard writeExact(fd: clientFD, data: handshake) else {
        return
    }

    var activeDev: FileHandleBlockDevice? = nil
    defer { activeDev?.close() }
    let maxReadChunk: UInt64 = 64 * 1024 * 1024

    while serveShouldStop == 0 {
        var clientPFD = pollfd(fd: clientFD, events: Int16(POLLIN), revents: 0)
        let pollRes = Darwin.poll(&clientPFD, 1, 1_000)
        if pollRes == 0 {
            // Release kernel BSD media descriptor after 1s of idle time so sleep/unplug never deadlocks IOMediaBSDClient.
            activeDev?.close()
            activeDev = nil
            continue
        }
        if pollRes < 0 {
            if errno == EINTR && serveShouldStop == 0 { continue }
            break
        }
        if (clientPFD.revents & Int16(POLLHUP | POLLERR | POLLNVAL)) != 0,
           (clientPFD.revents & Int16(POLLIN)) == 0 {
            break
        }

        guard let req = readExact(fd: clientFD, count: 16) else {
            break
        }
        let offset = req.withUnsafeBytes { $0.load(fromByteOffset: 0, as: UInt64.self).littleEndian }
        let length = req.withUnsafeBytes { $0.load(fromByteOffset: 8, as: UInt64.self).littleEndian }

        if offset == UInt64.max && length == 0 {
            break
        }

        guard length <= maxReadChunk else {
            var errLE = Int64(-1).littleEndian
            var respHeader = Data()
            withUnsafeBytes(of: &errLE) { respHeader.append(contentsOf: $0) }
            _ = writeExact(fd: clientFD, data: respHeader)
            continue
        }

        do {
            if activeDev == nil {
                activeDev = try FileHandleBlockDevice(url: URL(fileURLWithPath: path), readOnly: true)
            }
            let data = try activeDev!.read(at: offset, length: Int(length))
            var lenLE = Int64(data.count).littleEndian
            var respHeader = Data()
            withUnsafeBytes(of: &lenLE) { respHeader.append(contentsOf: $0) }
            if !writeExact(fd: clientFD, data: respHeader) || (!data.isEmpty && !writeExact(fd: clientFD, data: data)) {
                break
            }
        } catch {
            activeDev?.close()
            activeDev = nil
            var errLE = Int64(-1).littleEndian
            var respHeader = Data()
            withUnsafeBytes(of: &errLE) { respHeader.append(contentsOf: $0) }
            if !writeExact(fd: clientFD, data: respHeader) {
                break
            }
        }
    }
}

do {
    let opts = try parseArgs(CommandLine.arguments)
    switch opts.command {
    case "help":
        printUsage()
    case "probe":
        try runProbe(path: opts.targetPath!)
    case "ls":
        try runList(path: opts.targetPath!, opts: opts)
    case "cat":
        try runCat(path: opts.targetPath!, opts: opts)
    case "write":
        try runWrite(path: opts.targetPath!, opts: opts)
    case "serve-ro":
        try runServeReadOnly(path: opts.targetPath!, opts: opts)
    default:
        throw CLIError.invalidArguments("Unknown command '\(opts.command)'.")
    }
} catch {
    FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8))
    exit(1)
}
