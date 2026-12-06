import Foundation
import AppKit
import Combine
import DiskArbitration
import Shared
import BitLockerCore

@MainActor
public final class CompanionAppState: ObservableObject {
    @Published public var volumes: [DiscoveredVolumeInfo] = []
    @Published public var pendingUnlockVolume: DiscoveredVolumeInfo?
    @Published public var statusMessage: String?
    @Published public var isExtensionEnabledHintDismissed: Bool = false
    @Published public var unlockIsRecoveryKey: Bool = false
    @Published public var unlockSecretInput: String = ""
    @Published public var unlockRememberInKeychain: Bool = true
    @Published public var unlockMountReadOnly: Bool = false

    nonisolated(unsafe) private var observers: [NSObjectProtocol] = []
    private var logEntries: [String] = []

    public init() {
        refreshVolumes()
        setupObservers()
        appendLog("Companion App initialized.")
    }

    deinit {
        for obs in observers {
            DistributedNotificationCenter.default().removeObserver(obs)
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
        }
    }

    public func refreshVolumes() {
        volumes = SharedVolumeRegistry.shared.allVolumes()
    }

    public func unlockVolume(
        _ volume: DiscoveredVolumeInfo,
        secret: String,
        isRecoveryKey: Bool,
        rememberInKeychain: Bool,
        mountReadOnly: Bool
    ) {
        do {
            if isRecoveryKey {
                _ = try BitLockerCrypto.initialHashFromRecoveryPassword(secret)
            }
            let cred = StoredUnlockCredential(
                kind: isRecoveryKey ? .recoveryPassword : .userPassword,
                secret: secret
            )
            try KeychainStore.shared.saveCredential(cred, forVolumeGUID: volume.volumeGUID)
            SharedVolumeRegistry.shared.setForceReadOnly(mountReadOnly, guid: volume.volumeGUID)

            appendLog("Saved credential for \(volume.volumeGUID) (remember=\(rememberInKeychain), readOnly=\(mountReadOnly)). Triggering mount on \(volume.bsdName).")
            triggerDiskMount(bsdName: volume.bsdName)

            if !rememberInKeychain {
                // Schedule removal shortly after FSKit consumes it if user opted not to remember
                let guid = volume.volumeGUID
                DispatchQueue.main.asyncAfter(deadline: .now() + 8) {
                    KeychainStore.shared.deleteCredential(forVolumeGUID: guid)
                }
            }
            pendingUnlockVolume = nil
            statusMessage = "Mount requested for \(volume.volumeName)..."
        } catch {
            statusMessage = error.localizedDescription
            appendLog("Unlock failed for \(volume.volumeGUID): \(error.localizedDescription)")
        }
    }

    public func ejectVolume(_ volume: DiscoveredVolumeInfo) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        process.arguments = ["unmount", volume.bsdName]
        try? process.run()
        process.waitUntilExit()

        appendLog("Requested unmount for \(volume.bsdName) (exit=\(process.terminationStatus)).")
        if process.terminationStatus == 0 {
            SharedVolumeRegistry.shared.removeVolume(guid: volume.volumeGUID)
            refreshVolumes()
            statusMessage = "Safely ejected \(volume.volumeName)."
        } else {
            statusMessage = "Failed to eject \(volume.bsdName)."
        }
    }

    public func forgetSavedKey(for volume: DiscoveredVolumeInfo) {
        KeychainStore.shared.deleteCredential(forVolumeGUID: volume.volumeGUID)
        var updated = volume
        updated.hasSavedKey = false
        SharedVolumeRegistry.shared.upsertVolume(updated)
        refreshVolumes()
        appendLog("Removed saved Keychain key for \(volume.volumeGUID).")
        statusMessage = "Forgot saved key for \(volume.volumeName)."
    }

    public func toggleForceReadOnly(for volume: DiscoveredVolumeInfo) {
        let current = SharedVolumeRegistry.shared.isForceReadOnly(guid: volume.volumeGUID)
        SharedVolumeRegistry.shared.setForceReadOnly(!current, guid: volume.volumeGUID)
        appendLog("Set force-read-only=\(!current) for \(volume.volumeGUID).")
        statusMessage = !current
            ? "Force read-only enabled for \(volume.volumeName). Re-mount to apply."
            : "Force read-only disabled for \(volume.volumeName). Re-mount to apply."
        refreshVolumes()
    }

    public func openSystemExtensionSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension") {
            NSWorkspace.shared.open(url)
        }
    }

    public func exportLogs() -> URL? {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "BitLockerNTFS-Diagnostics.log"
        guard panel.runModal() == .OK, let url = panel.url else {
            return nil
        }
        let content = logEntries.joined(separator: "\n")
        try? content.write(to: url, atomically: true, encoding: .utf8)
        return url
    }

    // MARK: - Private Helpers

    private func triggerDiskMount(bsdName: String) {
        guard !bsdName.isEmpty else { return }
        if let session = DASessionCreate(kCFAllocatorDefault) {
            DASessionSetDispatchQueue(session, DispatchQueue.main)
            if let disk = DADiskCreateFromBSDName(kCFAllocatorDefault, session, bsdName) {
                DADiskMount(disk, nil, DADiskMountOptions(kDADiskMountOptionDefault), nil, nil)
                return
            }
        }
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/diskutil")
        process.arguments = ["mount", bsdName]
        try? process.run()
    }

    private func setupObservers() {
        let dnc = DistributedNotificationCenter.default()

        let unlockObs = dnc.addObserver(
            forName: SharedConfig.unlockNeededNotification,
            object: nil,
            queue: .main
        ) { [weak self] note in
            let guid = note.object as? String
            Task { @MainActor in
                guard let self else { return }
                self.refreshVolumes()
                if let guid,
                   let match = self.volumes.first(where: { $0.volumeGUID == guid }) {
                    self.pendingUnlockVolume = match
                    NSApp.activate(ignoringOtherApps: true)
                    self.appendLog("Unlock prompt triggered for \(guid).")
                }
            }
        }
        observers.append(unlockObs)

        let stateObs = dnc.addObserver(
            forName: SharedConfig.volumeStateChangedNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in
                self?.refreshVolumes()
            }
        }
        observers.append(stateObs)

        let sleepObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.willSleepNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            DistributedNotificationCenter.default().postNotificationName(
                SharedConfig.lockAllNotification,
                object: nil,
                deliverImmediately: true
            )
            Task { @MainActor in
                self?.appendLog("System sleep detected: notified extension to wipe in-memory keys.")
            }
        }
        observers.append(sleepObs)
    }

    private func appendLog(_ message: String) {
        let timestamp = ISO8601DateFormatter().string(from: Date())
        logEntries.append("[\(timestamp)] \(message)")
    }
}
