import Foundation
import AppKit
import Combine
import DiskArbitration
import Shared
import BitLockerCore
import NTFSCore

public struct BreadcrumbNode: Identifiable, Equatable, Sendable {
    public var id: UInt64 { mftRecordNumber }
    public let name: String
    public let mftRecordNumber: UInt64
}

public enum ExplorerSortField: String, CaseIterable, Sendable {
    case name = "Name"
    case modified = "Date Modified"
    case kind = "Type"
    case size = "Size"
}

public struct ExportProgressState: Equatable, Sendable {
    public var isExporting: Bool = false
    public var currentFileName: String = ""
    public var filesCompleted: Int = 0
    public var bytesCopied: UInt64 = 0
    public var totalBytes: UInt64 = 0
    public var isCanceled: Bool = false

    public var fraction: Double {
        guard totalBytes > 0 else { return 0 }
        return min(1.0, Double(bytesCopied) / Double(totalBytes))
    }
}

/// Holds an active opened/unlocked read-only volume session.
public final class ActiveVolumeSession: @unchecked Sendable {
    public let drive: DiskDriveItem
    public let rawDevice: BlockDeviceProtocol
    public let bitLockerDevice: BitLockerBlockDevice?
    public let ntfsVolume: NTFSVolume
    public let volumeGUID: String?

    public init(
        drive: DiskDriveItem,
        rawDevice: BlockDeviceProtocol,
        bitLockerDevice: BitLockerBlockDevice?,
        ntfsVolume: NTFSVolume,
        volumeGUID: String?
    ) {
        self.drive = drive
        self.rawDevice = rawDevice
        self.bitLockerDevice = bitLockerDevice
        self.ntfsVolume = ntfsVolume
        self.volumeGUID = volumeGUID
    }

    public func close() {
        bitLockerDevice?.wipeKeys()
        if let sock = rawDevice as? SocketBlockDevice {
            sock.shutdown()
        }
        if let fileDev = rawDevice as? FileHandleBlockDevice {
            fileDev.close()
        }
    }
}

private let diskDisappearedCallback: DADiskDisappearedCallback = { disk, context in
    guard let context,
          let cName = DADiskGetBSDName(disk) else { return }
    let bsdName = String(cString: cName)
    let vm = Unmanaged<ExplorerViewModel>.fromOpaque(context).takeUnretainedValue()
    Task { @MainActor in
        vm.handleDiskDisappeared(bsdName: bsdName)
    }
}

@MainActor
public final class ExplorerViewModel: ObservableObject {
    // Drives & Unlock State
    @Published public var drives: [DiskDriveItem] = []
    @Published public var selectedDriveID: String?
    @Published public var activeSession: ActiveVolumeSession?
    @Published public var isBusy: Bool = false
    @Published public var statusText: String = "Select a BitLocker or NTFS drive on the left to begin (Read-Only Safe Mode)."
    @Published public var errorBanner: String?

    // Unlock Prompt State
    @Published public var showUnlockSheet: Bool = false
    @Published public var unlockTargetDrive: DiskDriveItem?
    @Published public var unlockVolumeGUID: String = ""
    @Published public var unlockDescription: String = ""
    @Published public var unlockCipherName: String = ""
    @Published public var unlockIsRecoveryKey: Bool = false
    @Published public var unlockSecretInput: String = ""
    @Published public var unlockRememberKey: Bool = true
    @Published public var unlockErrorText: String?
    private var pendingRawDevice: BlockDeviceProtocol?
    private var pendingBitLockerDevice: BitLockerBlockDevice?

    // Explorer Navigation & Listing State
    @Published public var breadcrumbs: [BreadcrumbNode] = []
    @Published public var currentEntries: [NTFSDirectoryEntry] = []
    @Published public var selectedRecordNumbers: Set<UInt64> = []
    @Published public var searchQuery: String = ""
    @Published public var sortField: ExplorerSortField = .name
    @Published public var sortAscending: Bool = true

    private var backStack: [[BreadcrumbNode]] = []
    private var forwardStack: [[BreadcrumbNode]] = []

    // Export Progress
    @Published public var exportState = ExportProgressState()
    private var exportTask: Task<Void, Never>?

    // Touch ID Helper State
    @Published public var isTouchIDEnabled: Bool = TouchIDHelperManager.isInstalled

    // System Lifecycle & DiskArbitration Observers
    nonisolated(unsafe) private var sleepObserver: NSObjectProtocol?
    nonisolated(unsafe) private var terminateObserver: NSObjectProtocol?
    nonisolated(unsafe) private var daSession: DASession?

    public init() {
        refreshDrives()
        setupLifecycleMonitoring()
    }

    deinit {
        if let obs = sleepObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
        if let obs = terminateObserver {
            NotificationCenter.default.removeObserver(obs)
        }
        if let session = daSession {
            let ctx = Unmanaged.passUnretained(self).toOpaque()
            DAUnregisterCallback(session, unsafeBitCast(diskDisappearedCallback, to: UnsafeMutableRawPointer.self), ctx)
            DASessionSetDispatchQueue(session, nil)
        }
    }

    // MARK: - Computed Properties

    public var canGoBack: Bool { !backStack.isEmpty }
    public var canGoForward: Bool { !forwardStack.isEmpty }
    public var canGoUp: Bool { breadcrumbs.count > 1 }

    public var filteredAndSortedEntries: [NTFSDirectoryEntry] {
        let query = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines)
        let filtered = query.isEmpty
            ? currentEntries
            : currentEntries.filter { $0.name.localizedCaseInsensitiveContains(query) }

        return filtered.sorted { lhs, rhs in
            // Always group folders before files like Windows File Explorer
            if lhs.isDirectory != rhs.isDirectory {
                return lhs.isDirectory && !rhs.isDirectory
            }
            let ordered: Bool
            switch sortField {
            case .name:
                ordered = lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
            case .modified:
                ordered = lhs.modificationTime < rhs.modificationTime
            case .kind:
                let lExt = (lhs.name as NSString).pathExtension
                let rExt = (rhs.name as NSString).pathExtension
                ordered = lExt.localizedCaseInsensitiveCompare(rExt) == .orderedAscending
            case .size:
                ordered = lhs.fileSize < rhs.fileSize
            }
            return sortAscending ? ordered : !ordered
        }
    }

    public var selectedEntries: [NTFSDirectoryEntry] {
        filteredAndSortedEntries.filter { selectedRecordNumbers.contains($0.mftRecordNumber) }
    }

    // MARK: - Drive Discovery & Open

    public func refreshDrives() {
        let scanned = DiskScanner.scanPartitions()
        let customImages = drives.filter { $0.isImageFile }
        drives = scanned + customImages
    }

    public func openImageFilePanel() {
        let panel = NSOpenPanel()
        panel.title = "Open BitLocker or NTFS Disk Image"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let size = (attrs?[.size] as? NSNumber)?.uint64Value ?? 0
        let item = DiskDriveItem(
            bsdName: url.lastPathComponent,
            devicePath: url.path,
            displayName: url.lastPathComponent,
            contentType: "Disk Image",
            sizeBytes: size,
            isImageFile: true,
            isExternal: false
        )
        if !drives.contains(where: { $0.devicePath == item.devicePath }) {
            drives.append(item)
        }
        selectAndOpenDrive(item)
    }

    public func selectAndOpenDrive(_ drive: DiskDriveItem) {
        guard !isBusy else { return }
        selectedDriveID = drive.id
        errorBanner = nil

        if activeSession?.drive.id == drive.id {
            return
        }

        lockCurrentSession()
        isBusy = true
        statusText = "Opening \(drive.displayName) in read-only safe mode..."

        Task.detached { [weak self] in
            var openedRawDev: BlockDeviceProtocol?
            do {
                let rawDev = try ReadOnlyDeviceOpener.openReadOnly(path: drive.devicePath)
                openedRawDev = rawDev
                let sector0 = try rawDev.read(at: 0, length: 512)

                if BitLockerParser.isBitLockerBootSector(sector0) {
                    let blDev = try BitLockerBlockDevice(underlying: rawDev, readOnly: true)
                    let guid = blDev.metadata.volumeGUID.uuidString

                    // Try Clear Key or saved local vault credential automatically
                    var unlocked = (try? blDev.unlockWithClearKeyIfPresent()) ?? false
                    if !unlocked, let savedCred = KeychainStore.shared.loadCredential(forVolumeGUID: guid) {
                        do {
                            try blDev.unlock(credential: savedCred)
                            unlocked = true
                        } catch {
                            unlocked = false
                        }
                    }

                    if unlocked {
                        let ntfs = try NTFSVolume(device: blDev, forceReadOnly: true)
                        let session = ActiveVolumeSession(
                            drive: drive,
                            rawDevice: rawDev,
                            bitLockerDevice: blDev,
                            ntfsVolume: ntfs,
                            volumeGUID: guid
                        )
                        let entries = try ntfs.listDirectory(NTFSMFTIndex.rootDir.rawValue)
                            .filter { !$0.isSystemHiddenMetadata }
                        await MainActor.run {
                            self?.activateSession(session, rootEntries: entries)
                        }
                    } else {
                        await MainActor.run {
                            guard let self else { return }
                            self.isBusy = false
                            self.pendingRawDevice = rawDev
                            self.pendingBitLockerDevice = blDev
                            self.unlockTargetDrive = drive
                            self.unlockVolumeGUID = guid
                            self.unlockDescription = blDev.metadata.description.isEmpty ? drive.displayName : blDev.metadata.description
                            self.unlockCipherName = blDev.metadata.cipher.displayName
                            self.unlockSecretInput = ""
                            self.unlockErrorText = nil
                            self.showUnlockSheet = true
                            self.statusText = "BitLocker volume \(self.unlockDescription) requires a password or recovery key."
                        }
                    }
                } else if NTFSVolume.isNTFSBootSector(sector0) {
                    let ntfs = try NTFSVolume(device: rawDev, forceReadOnly: true)
                    let session = ActiveVolumeSession(
                        drive: drive,
                        rawDevice: rawDev,
                        bitLockerDevice: nil,
                        ntfsVolume: ntfs,
                        volumeGUID: nil
                    )
                    let entries = try ntfs.listDirectory(NTFSMFTIndex.rootDir.rawValue)
                        .filter { !$0.isSystemHiddenMetadata }
                    await MainActor.run {
                        self?.activateSession(session, rootEntries: entries)
                    }
                } else {
                    throw NTFSError.notAnNTFSVolume
                }
            } catch {
                if let sock = openedRawDev as? SocketBlockDevice { sock.shutdown() }
                if let fileDev = openedRawDev as? FileHandleBlockDevice { fileDev.close() }
                await MainActor.run {
                    self?.isBusy = false
                    self?.errorBanner = error.localizedDescription
                    self?.statusText = "Failed to open \(drive.displayName)."
                }
            }
        }
    }

    public func submitUnlock() {
        guard let drive = unlockTargetDrive,
              let rawDev = pendingRawDevice,
              let blDev = pendingBitLockerDevice else {
            return
        }

        let secret = unlockSecretInput
        let isRecovery = unlockIsRecoveryKey
        let remember = unlockRememberKey
        let guid = unlockVolumeGUID

        isBusy = true
        unlockErrorText = nil

        Task.detached { [weak self] in
            do {
                let cred = StoredUnlockCredential(
                    kind: isRecovery ? .recoveryPassword : .userPassword,
                    secret: secret
                )
                try blDev.unlock(credential: cred)
                if remember {
                    try? KeychainStore.shared.saveCredential(cred, forVolumeGUID: guid)
                }

                let ntfs = try NTFSVolume(device: blDev, forceReadOnly: true)
                let session = ActiveVolumeSession(
                    drive: drive,
                    rawDevice: rawDev,
                    bitLockerDevice: blDev,
                    ntfsVolume: ntfs,
                    volumeGUID: guid
                )
                let entries = try ntfs.listDirectory(NTFSMFTIndex.rootDir.rawValue)
                    .filter { !$0.isSystemHiddenMetadata }

                await MainActor.run {
                    guard let self else { return }
                    self.pendingRawDevice = nil
                    self.pendingBitLockerDevice = nil
                    self.unlockSecretInput = ""
                    self.showUnlockSheet = false
                    self.activateSession(session, rootEntries: entries)
                }
            } catch {
                await MainActor.run {
                    self?.isBusy = false
                    self?.unlockErrorText = error.localizedDescription
                }
            }
        }
    }

    public func cancelUnlockSheet() {
        pendingBitLockerDevice?.wipeKeys()
        if let sock = pendingRawDevice as? SocketBlockDevice {
            sock.shutdown()
        }
        if let fileDev = pendingRawDevice as? FileHandleBlockDevice {
            fileDev.close()
        }
        pendingRawDevice = nil
        pendingBitLockerDevice = nil
        unlockSecretInput = ""
        unlockErrorText = nil
        showUnlockSheet = false
        statusText = "Unlock canceled."
    }

    public func lockCurrentSession() {
        exportTask?.cancel()
        activeSession?.close()
        activeSession = nil
        pendingBitLockerDevice?.wipeKeys()
        if let sock = pendingRawDevice as? SocketBlockDevice {
            sock.shutdown()
        }
        if let fileDev = pendingRawDevice as? FileHandleBlockDevice {
            fileDev.close()
        }
        pendingRawDevice = nil
        pendingBitLockerDevice = nil
        unlockSecretInput = ""
        unlockErrorText = nil
        showUnlockSheet = false
        breadcrumbs = []
        currentEntries = []
        selectedRecordNumbers = []
        backStack = []
        forwardStack = []
        statusText = "Volume locked and in-memory keys wiped."
    }

    public func enableTouchID() {
        guard !isBusy else { return }
        isBusy = true
        errorBanner = nil
        statusText = "Installing Touch ID read-only helper..."

        Task.detached { [weak self] in
            do {
                let bundled = try ReadOnlyDeviceOpener.resolveHelperBinary()
                try TouchIDHelperManager.install(fromBundledHelper: bundled)
                await MainActor.run {
                    guard let self else { return }
                    self.isBusy = false
                    self.isTouchIDEnabled = TouchIDHelperManager.isInstalled
                    self.statusText = self.isTouchIDEnabled
                        ? "Touch ID unlock enabled."
                        : "Touch ID helper installation did not complete."
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.isBusy = false
                    self.isTouchIDEnabled = TouchIDHelperManager.isInstalled
                    self.errorBanner = error.localizedDescription
                    self.statusText = "Failed to enable Touch ID."
                }
            }
        }
    }

    public func disableTouchID() {
        guard !isBusy else { return }
        isBusy = true
        errorBanner = nil
        statusText = "Removing Touch ID read-only helper..."

        Task.detached { [weak self] in
            do {
                try TouchIDHelperManager.uninstall()
                await MainActor.run {
                    guard let self else { return }
                    self.isBusy = false
                    self.isTouchIDEnabled = TouchIDHelperManager.isInstalled
                    self.statusText = "Touch ID helper removed."
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.isBusy = false
                    self.isTouchIDEnabled = TouchIDHelperManager.isInstalled
                    self.errorBanner = error.localizedDescription
                    self.statusText = "Failed to remove Touch ID helper."
                }
            }
        }
    }

    public func handleDiskDisappeared(bsdName: String) {
        let activeBSD = activeSession?.drive.bsdName
        let pendingBSD = unlockTargetDrive?.bsdName
        let matchesActive = activeBSD.map { bsdName == $0 || $0.hasPrefix(bsdName + "s") } ?? false
        let matchesPending = pendingBSD.map { bsdName == $0 || $0.hasPrefix(bsdName + "s") } ?? false
        if matchesActive || matchesPending {
            lockCurrentSession()
            statusText = "External disk '\(bsdName)' disconnected; session closed safely."
        }
        refreshDrives()
    }

    private func setupLifecycleMonitoring() {
        sleepObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.lockCurrentSession()
            }
        }

        terminateObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.willTerminateNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.lockCurrentSession()
            }
        }

        if let session = DASessionCreate(kCFAllocatorDefault) {
            self.daSession = session
            let ctx = Unmanaged.passUnretained(self).toOpaque()
            DARegisterDiskDisappearedCallback(session, nil, diskDisappearedCallback, ctx)
            DASessionSetDispatchQueue(session, DispatchQueue.main)
        }
    }

    public func forgetActiveKey() {
        guard let guid = activeSession?.volumeGUID else { return }
        KeychainStore.shared.deleteCredential(forVolumeGUID: guid)
        statusText = "Removed cached BitLocker password from local encrypted vault."
    }

    public func hasSavedKey(for drive: DiskDriveItem) -> Bool {
        if let active = activeSession, active.drive.id == drive.id, let guid = active.volumeGUID {
            return KeychainStore.shared.loadCredential(forVolumeGUID: guid) != nil
        }
        return false
    }

    private func activateSession(_ session: ActiveVolumeSession, rootEntries: [NTFSDirectoryEntry]) {
        activeSession = session
        isBusy = false
        errorBanner = nil
        backStack = []
        forwardStack = []
        let rootName = session.ntfsVolume.volumeName.isEmpty ? session.drive.displayName : session.ntfsVolume.volumeName
        breadcrumbs = [BreadcrumbNode(name: rootName, mftRecordNumber: NTFSMFTIndex.rootDir.rawValue)]
        currentEntries = rootEntries
        selectedRecordNumbers = []
        statusText = "Mounted '\(rootName)' (Read-Only Safe Mode) — \(rootEntries.count) items"
    }

    // MARK: - Explorer Navigation

    public func openEntry(_ entry: NTFSDirectoryEntry) {
        if entry.isDirectory {
            let nextTrail = breadcrumbs + [BreadcrumbNode(name: entry.name, mftRecordNumber: entry.mftRecordNumber)]
            navigate(toTrail: nextTrail, recordHistory: true)
        } else {
            previewFile(entry)
        }
    }

    public func navigateToBreadcrumb(_ node: BreadcrumbNode) {
        guard let idx = breadcrumbs.firstIndex(of: node) else { return }
        let nextTrail = Array(breadcrumbs.prefix(through: idx))
        guard nextTrail != breadcrumbs else { return }
        navigate(toTrail: nextTrail, recordHistory: true)
    }

    public func goBack() {
        guard let prev = backStack.popLast() else { return }
        forwardStack.append(breadcrumbs)
        navigate(toTrail: prev, recordHistory: false)
    }

    public func goForward() {
        guard let next = forwardStack.popLast() else { return }
        backStack.append(breadcrumbs)
        navigate(toTrail: next, recordHistory: false)
    }

    public func goUp() {
        guard breadcrumbs.count > 1 else { return }
        let parentTrail = Array(breadcrumbs.dropLast())
        navigate(toTrail: parentTrail, recordHistory: true)
    }

    public func refreshCurrentDirectory() {
        navigate(toTrail: breadcrumbs, recordHistory: false)
    }

    private func navigate(toTrail trail: [BreadcrumbNode], recordHistory: Bool) {
        guard let session = activeSession, let target = trail.last else { return }
        if recordHistory && trail != breadcrumbs {
            backStack.append(breadcrumbs)
            forwardStack.removeAll()
        }

        isBusy = true
        errorBanner = nil
        let ntfs = session.ntfsVolume

        Task.detached { [weak self] in
            do {
                let entries = try ntfs.listDirectory(target.mftRecordNumber)
                    .filter { !$0.isSystemHiddenMetadata }
                await MainActor.run {
                    guard let self else { return }
                    self.breadcrumbs = trail
                    self.currentEntries = entries
                    self.selectedRecordNumbers = []
                    self.isBusy = false
                    self.statusText = "\(entries.count) items"
                }
            } catch {
                await MainActor.run {
                    self?.isBusy = false
                    self?.errorBanner = error.localizedDescription
                }
            }
        }
    }

    // MARK: - Copy / Export & Preview

    public func exportSelectedEntries() {
        let targets = selectedEntries
        guard !targets.isEmpty else { return }

        let panel = NSOpenPanel()
        panel.title = "Copy Selected Items To..."
        panel.prompt = "Copy Here"
        panel.canChooseFiles = false
        panel.canChooseDirectories = true
        panel.canCreateDirectories = true
        panel.allowsMultipleSelection = false

        guard panel.runModal() == .OK, let destFolder = panel.url else { return }
        startExport(entries: targets, to: destFolder)
    }

    public func startExport(entries: [NTFSDirectoryEntry], to destinationFolder: URL) {
        guard let ntfs = activeSession?.ntfsVolume else { return }
        exportTask?.cancel()

        exportState = ExportProgressState(
            isExporting: true,
            currentFileName: "Preparing...",
            filesCompleted: 0,
            bytesCopied: 0,
            totalBytes: entries.reduce(0) { $0 + ($1.isDirectory ? 0 : $1.fileSize) },
            isCanceled: false
        )

        exportTask = Task.detached { [weak self] in
            do {
                // Collect flat list of copy jobs (recursing into directories)
                var jobs: [(entry: NTFSDirectoryEntry, destURL: URL)] = []
                var totalBytes: UInt64 = 0

                func collect(_ entry: NTFSDirectoryEntry, into folder: URL) throws {
                    if Task.isCancelled { return }
                    let targetURL = folder.appendingPathComponent(entry.name)
                    if entry.isDirectory {
                        try FileManager.default.createDirectory(at: targetURL, withIntermediateDirectories: true)
                        let children = try ntfs.listDirectory(entry.mftRecordNumber)
                            .filter { !$0.isSystemHiddenMetadata }
                        for child in children {
                            try collect(child, into: targetURL)
                        }
                    } else {
                        let actualSize = try ntfs.fileSize(recordNumber: entry.mftRecordNumber)
                        totalBytes += actualSize
                        jobs.append((entry, targetURL))
                    }
                }

                for entry in entries {
                    try collect(entry, into: destinationFolder)
                }

                await MainActor.run {
                    self?.exportState.totalBytes = totalBytes
                }

                let chunkSize: UInt64 = 4 * 1024 * 1024
                var copiedSoFar: UInt64 = 0

                for (idx, job) in jobs.enumerated() {
                    if Task.isCancelled { break }
                    let fileName = job.entry.name
                    await MainActor.run {
                        self?.exportState.currentFileName = fileName
                        self?.exportState.filesCompleted = idx
                    }

                    let actualSize = try ntfs.fileSize(recordNumber: job.entry.mftRecordNumber)
                    FileManager.default.createFile(atPath: job.destURL.path, contents: nil)
                    let handle = try FileHandle(forWritingTo: job.destURL)
                    defer { try? handle.close() }

                    var offset: UInt64 = 0
                    while offset < actualSize {
                        if Task.isCancelled { break }
                        let toRead = Int(min(chunkSize, actualSize - offset))
                        let chunk = try ntfs.readFile(recordNumber: job.entry.mftRecordNumber, offset: offset, length: toRead)
                        if chunk.isEmpty { break }
                        try handle.write(contentsOf: chunk)
                        offset += UInt64(chunk.count)
                        copiedSoFar += UInt64(chunk.count)

                        let snapshotCopied = copiedSoFar
                        await MainActor.run {
                            self?.exportState.bytesCopied = snapshotCopied
                        }
                    }
                }

                await MainActor.run {
                    guard let self else { return }
                    let wasCanceled = Task.isCancelled
                    self.exportState.isExporting = false
                    self.statusText = wasCanceled
                        ? "Export canceled."
                        : "Copied \(jobs.count) file(s) to \(destinationFolder.path)."
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.exportState.isExporting = false
                    self.errorBanner = "Export failed: \(error.localizedDescription)"
                }
            }
        }
    }

    public func cancelExport() {
        exportTask?.cancel()
        exportState.isCanceled = true
        exportState.isExporting = false
    }

    public func previewFile(_ entry: NTFSDirectoryEntry) {
        guard !entry.isDirectory, let ntfs = activeSession?.ntfsVolume else { return }
        isBusy = true
        statusText = "Extracting '\(entry.name)' for preview..."

        Task.detached { [weak self] in
            do {
                let previewDir = FileManager.default.temporaryDirectory.appendingPathComponent("BitLockerNTFSPreview", isDirectory: true)
                try FileManager.default.createDirectory(at: previewDir, withIntermediateDirectories: true)
                let outURL = previewDir.appendingPathComponent(entry.name)

                let actualSize = try ntfs.fileSize(recordNumber: entry.mftRecordNumber)
                FileManager.default.createFile(atPath: outURL.path, contents: nil)
                let handle = try FileHandle(forWritingTo: outURL)
                defer { try? handle.close() }

                let chunkSize: UInt64 = 4 * 1024 * 1024
                var offset: UInt64 = 0
                while offset < actualSize {
                    let toRead = Int(min(chunkSize, actualSize - offset))
                    let chunk = try ntfs.readFile(recordNumber: entry.mftRecordNumber, offset: offset, length: toRead)
                    if chunk.isEmpty { break }
                    try handle.write(contentsOf: chunk)
                    offset += UInt64(chunk.count)
                }

                await MainActor.run {
                    self?.isBusy = false
                    self?.statusText = "Opened preview for '\(entry.name)'."
                    NSWorkspace.shared.open(outURL)
                }
            } catch {
                await MainActor.run {
                    self?.isBusy = false
                    self?.errorBanner = "Failed to open '\(entry.name)': \(error.localizedDescription)"
                }
            }
        }
    }
}
