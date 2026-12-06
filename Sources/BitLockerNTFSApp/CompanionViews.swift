import SwiftUI
import Shared

public struct MenuBarControlView: View {
    @ObservedObject var state: CompanionAppState

    public init(state: CompanionAppState) {
        self.state = state
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(systemName: "externaldrive.fill.badge.checkmark")
                    .foregroundStyle(.blue)
                Text("BitLocker & NTFS")
                    .font(.headline)
                Spacer()
                Button {
                    state.refreshVolumes()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .buttonStyle(.borderless)
                .help("Refresh detected volumes")
            }

            if !state.isExtensionEnabledHintDismissed {
                OnboardingBannerView(
                    onOpenSettings: { state.openSystemExtensionSettings() },
                    onDismiss: { state.isExtensionEnabledHintDismissed = true }
                )
            }

            Divider()

            if state.volumes.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "externaldrive.badge.questionmark")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text("No BitLocker or NTFS volumes connected")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 16)
            } else {
                ForEach(state.volumes) { vol in
                    VolumeRowView(volume: vol, state: state)
                }
            }

            if let msg = state.statusMessage {
                Text(msg)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Divider()

            HStack {
                Button("Extension Settings") {
                    state.openSystemExtensionSettings()
                }
                .buttonStyle(.link)
                .font(.caption)

                Spacer()

                Button("Export Logs") {
                    _ = state.exportLogs()
                }
                .buttonStyle(.link)
                .font(.caption)

                Button("Quit") {
                    NSApp.terminate(nil)
                }
                .buttonStyle(.link)
                .font(.caption)
            }
        }
        .padding(14)
        .frame(width: 380)
        .sheet(item: $state.pendingUnlockVolume) { vol in
            UnlockSheetView(volume: vol, state: state)
        }
    }
}

private struct OnboardingBannerView: View {
    let onOpenSettings: () -> Void
    let onDismiss: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "info.circle.fill")
                .foregroundStyle(.blue)
            VStack(alignment: .leading, spacing: 4) {
                Text("Enable FSKit Driver")
                    .font(.caption.bold())
                Text("Go to System Settings -> General -> Login Items & Extensions to enable BitLocker & NTFS.")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                HStack {
                    Button("Open Settings", action: onOpenSettings)
                        .font(.caption2)
                    Button("Dismiss", action: onDismiss)
                        .font(.caption2)
                        .buttonStyle(.plain)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(8)
        .background(Color.blue.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

private struct VolumeRowView: View {
    let volume: DiscoveredVolumeInfo
    @ObservedObject var state: CompanionAppState

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: iconName)
                    .foregroundStyle(statusColor)
                VStack(alignment: .leading, spacing: 2) {
                    Text(volume.volumeName)
                        .font(.subheadline.bold())
                    Text("\(volume.bsdName) • \(formattedSize) • \(volume.cipherDescription)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if volume.state == .locked {
                    Button("Unlock") {
                        state.pendingUnlockVolume = volume
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                } else {
                    Button("Eject") {
                        state.ejectVolume(volume)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            Text(volume.state.displayTitle)
                .font(.caption2)
                .foregroundStyle(statusColor)

            if case .readOnlyDirtyBit(let reason) = volume.state {
                Text(reason)
                    .font(.caption2)
                    .foregroundStyle(.orange)
            }

            HStack(spacing: 12) {
                if volume.hasSavedKey {
                    Button("Forget Key") {
                        state.forgetSavedKey(for: volume)
                    }
                    .font(.caption2)
                    .buttonStyle(.link)
                }
                let isRO = SharedVolumeRegistry.shared.isForceReadOnly(guid: volume.volumeGUID)
                Button(isRO ? "Disable Force RO" : "Force Read-Only") {
                    state.toggleForceReadOnly(for: volume)
                }
                .font(.caption2)
                .buttonStyle(.link)
            }
        }
        .padding(8)
        .background(Color.primary.opacity(0.04))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }

    private var formattedSize: String {
        ByteCountFormatter.string(fromByteCount: Int64(volume.capacityBytes), countStyle: .file)
    }

    private var iconName: String {
        switch volume.state {
        case .locked: return "lock.fill"
        case .unlockedReadWrite, .plainNTFS: return "lock.open.fill"
        case .readOnlyDirtyBit, .readOnlyUserForced: return "exclamationmark.shield.fill"
        case .error: return "xmark.octagon.fill"
        }
    }

    private var statusColor: Color {
        switch volume.state {
        case .locked: return .yellow
        case .unlockedReadWrite, .plainNTFS: return .green
        case .readOnlyDirtyBit, .readOnlyUserForced: return .orange
        case .error: return .red
        }
    }
}

public struct UnlockSheetView: View {
    let volume: DiscoveredVolumeInfo
    @ObservedObject var state: CompanionAppState

    public init(volume: DiscoveredVolumeInfo, state: CompanionAppState) {
        self.volume = volume
        self.state = state
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Unlock BitLocker Volume")
                .font(.headline)

            Text("\(volume.volumeName) (\(volume.bsdName)) • \(volume.cipherDescription)")
                .font(.caption)
                .foregroundStyle(.secondary)

            Picker("Method", selection: $state.unlockIsRecoveryKey) {
                Text("Password").tag(false)
                Text("48-Digit Recovery Key").tag(true)
            }
            .pickerStyle(.segmented)

            if state.unlockIsRecoveryKey {
                TextField("XXXXXX-XXXXXX-XXXXXX-...", text: $state.unlockSecretInput)
                    .textFieldStyle(.roundedBorder)
            } else {
                SecureField("Enter BitLocker password", text: $state.unlockSecretInput)
                    .textFieldStyle(.roundedBorder)
            }

            Toggle("Save encrypted password locally (48h TTL)", isOn: $state.unlockRememberInKeychain)
                .font(.caption)
            Toggle("Mount in Read-Only mode", isOn: $state.unlockMountReadOnly)
                .font(.caption)

            HStack {
                Spacer()
                Button("Cancel") {
                    state.unlockSecretInput = ""
                    state.pendingUnlockVolume = nil
                }
                Button("Unlock & Mount") {
                    let secret = state.unlockSecretInput
                    state.unlockSecretInput = ""
                    state.unlockVolume(
                        volume,
                        secret: secret,
                        isRecoveryKey: state.unlockIsRecoveryKey,
                        rememberInKeychain: state.unlockRememberInKeychain,
                        mountReadOnly: state.unlockMountReadOnly
                    )
                }
                .buttonStyle(.borderedProminent)
                .disabled(state.unlockSecretInput.isEmpty)
            }
        }
        .padding(18)
        .frame(width: 360)
    }
}
