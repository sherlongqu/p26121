import Foundation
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
    default:
        throw CLIError.invalidArguments("Unknown command '\(opts.command)'.")
    }
} catch {
    FileHandle.standardError.write(Data("Error: \(error.localizedDescription)\n".utf8))
    exit(1)
}
