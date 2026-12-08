import SwiftUI
import AppKit
import Shared
import NTFSCore

public struct ExplorerMainView: View {
    @ObservedObject var vm: ExplorerViewModel

    public init(vm: ExplorerViewModel) {
        self.vm = vm
    }

    public var body: some View {
        HStack(spacing: 0) {
            DriveSidebarView(vm: vm)
                .frame(width: 240)

            Divider()

            VStack(spacing: 0) {
                ExplorerToolbarView(vm: vm)
                Divider()
                ExplorerAddressBarView(vm: vm)
                Divider()

                if let err = vm.errorBanner {
                    HStack(spacing: 8) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                        Text(err)
                            .font(.caption)
                            .lineLimit(2)
                        Spacer()
                        if err.contains("Full Disk Access") {
                            Button("Open Settings") {
                                if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles") {
                                    NSWorkspace.shared.open(url)
                                }
                            }
                            .font(.caption.bold())
                            .buttonStyle(.bordered)
                            .controlSize(.mini)
                        }
                        Button("Dismiss") {
                            vm.errorBanner = nil
                        }
                        .font(.caption)
                        .buttonStyle(.borderless)
                    }
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Color.orange.opacity(0.12))
                    Divider()
                }

                ExplorerFileTableView(vm: vm)
                Divider()
                ExplorerStatusBarView(vm: vm)
            }
        }
        .frame(minWidth: 880, minHeight: 540)
        .sheet(isPresented: $vm.showUnlockSheet) {
            ExplorerUnlockSheet(vm: vm)
        }
        .sheet(isPresented: .init(
            get: { vm.exportState.isExporting },
            set: { _ in }
        )) {
            ExportProgressSheet(vm: vm)
        }
    }
}

// MARK: - Left Sidebar (Devices & Drives)

private struct DriveSidebarView: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text("Devices & Drives")
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                Spacer()
                Button {
                    vm.refreshDrives()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Rescan connected disks")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 10)

            Divider()

            List(vm.drives, selection: .init(
                get: { vm.selectedDriveID },
                set: { newID in
                    if let newID, let drive = vm.drives.first(where: { $0.id == newID }) {
                        vm.selectAndOpenDrive(drive)
                    }
                }
            )) { drive in
                HStack(spacing: 8) {
                    Image(systemName: driveIcon(for: drive))
                        .foregroundStyle(isDriveActive(drive) ? .green : .blue)
                        .frame(width: 20)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(drive.displayName)
                            .font(.subheadline)
                            .lineLimit(1)
                        Text("\(drive.bsdName) - \(ByteCountFormatter.string(fromByteCount: Int64(drive.sizeBytes), countStyle: .file))")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if isDriveActive(drive) {
                        Image(systemName: "lock.open.fill")
                            .font(.caption2)
                            .foregroundStyle(.green)
                    }
                }
                .padding(.vertical, 3)
            }
            .listStyle(.sidebar)

            Divider()

            VStack(spacing: 6) {
                Button {
                    vm.openImageFilePanel()
                } label: {
                    Label("Open Disk Image...", systemImage: "doc.badge.plus")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if vm.activeSession != nil {
                    HStack(spacing: 6) {
                        Button {
                            vm.lockCurrentSession()
                        } label: {
                            Label("Lock", systemImage: "lock.fill")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        if vm.activeSession?.volumeGUID != nil {
                            Button {
                                vm.forgetActiveKey()
                            } label: {
                                Text("Forget Key")
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                        }
                    }
                }

                Divider()

                if vm.isTouchIDEnabled {
                    HStack(spacing: 6) {
                        Label("Touch ID On", systemImage: "touchid")
                            .font(.caption2)
                            .foregroundStyle(.green)
                        Spacer()
                        Button("Disable") {
                            vm.disableTouchID()
                        }
                        .buttonStyle(.borderless)
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .disabled(vm.isBusy)
                    }
                } else {
                    Button {
                        vm.enableTouchID()
                    } label: {
                        Label("Enable Touch ID", systemImage: "touchid")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(vm.isBusy)
                }
            }
            .padding(10)
        }
        .background(Color(nsColor: .controlBackgroundColor))
    }

    private func isDriveActive(_ drive: DiskDriveItem) -> Bool {
        vm.activeSession?.drive.id == drive.id
    }

    private func driveIcon(for drive: DiskDriveItem) -> String {
        if drive.isImageFile { return "internaldrive" }
        return drive.isExternal ? "externaldrive.fill" : "internaldrive.fill"
    }
}

// MARK: - Top Toolbar & Breadcrumb Address Bar

private struct ExplorerToolbarView: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        HStack(spacing: 10) {
            HStack(spacing: 4) {
                Button {
                    vm.goBack()
                } label: {
                    Image(systemName: "chevron.left")
                }
                .disabled(!vm.canGoBack)
                .help("Back")

                Button {
                    vm.goForward()
                } label: {
                    Image(systemName: "chevron.right")
                }
                .disabled(!vm.canGoForward)
                .help("Forward")

                Button {
                    vm.goUp()
                } label: {
                    Image(systemName: "arrow.up")
                }
                .disabled(!vm.canGoUp)
                .help("Up one level")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)

            Button {
                vm.refreshCurrentDirectory()
            } label: {
                Image(systemName: "arrow.clockwise")
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(vm.activeSession == nil)
            .help("Refresh directory")

            Divider()
                .frame(height: 18)

            Button {
                vm.exportSelectedEntries()
            } label: {
                Label("Copy To...", systemImage: "square.and.arrow.down")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(vm.selectedRecordNumbers.isEmpty || vm.exportState.isExporting)

            Spacer()

            HStack(spacing: 4) {
                Image(systemName: "lock.shield.fill")
                    .foregroundStyle(.green)
                    .font(.caption)
                Text("Read-Only Safe Mode")
                    .font(.caption2.bold())
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color.green.opacity(0.1))
            .clipShape(Capsule())
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }
}

private struct ExplorerAddressBarView: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        HStack(spacing: 8) {
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 4) {
                    Image(systemName: "externaldrive.fill")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    if vm.breadcrumbs.isEmpty {
                        Text("No volume mounted")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(Array(vm.breadcrumbs.enumerated()), id: \.element.id) { index, node in
                            if index > 0 {
                                Image(systemName: "chevron.right")
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                            }
                            Button(node.name) {
                                vm.navigateToBreadcrumb(node)
                            }
                            .buttonStyle(.plain)
                            .font(.caption.weight(index == vm.breadcrumbs.count - 1 ? .semibold : .regular))
                            .padding(.horizontal, 4)
                            .padding(.vertical, 2)
                            .background(Color.primary.opacity(index == vm.breadcrumbs.count - 1 ? 0.08 : 0.0))
                            .clipShape(RoundedRectangle(cornerRadius: 4))
                        }
                    }
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .background(Color(nsColor: .textBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .stroke(Color.primary.opacity(0.12), lineWidth: 1)
            )

            HStack(spacing: 4) {
                Image(systemName: "magnifyingglass")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("Filter current folder", text: $vm.searchQuery)
                    .textFieldStyle(.plain)
                    .font(.caption)
                if !vm.searchQuery.isEmpty {
                    Button {
                        vm.searchQuery = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 4)
            .frame(width: 200)
            .background(Color(nsColor: .textBackgroundColor))
            .clipShape(RoundedRectangle(cornerRadius: 6))
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .stroke(Color.primary.opacity(0.12), lineWidth: 1)
            )
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
    }
}

// MARK: - Windows-Style Detailed File List

private struct ExplorerFileTableView: View {
    @ObservedObject var vm: ExplorerViewModel

    private static let dateFormatter: DateFormatter = {
        let df = DateFormatter()
        df.dateStyle = .short
        df.timeStyle = .short
        return df
    }()

    var body: some View {
        VStack(spacing: 0) {
            // Sortable Column Headers
            HStack(spacing: 0) {
                columnHeader(.name, title: "Name", alignment: .leading)
                    .frame(maxWidth: .infinity, alignment: .leading)
                columnHeader(.modified, title: "Date Modified", alignment: .leading)
                    .frame(width: 150, alignment: .leading)
                columnHeader(.kind, title: "Type", alignment: .leading)
                    .frame(width: 110, alignment: .leading)
                columnHeader(.size, title: "Size", alignment: .trailing)
                    .frame(width: 100, alignment: .trailing)
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(Color(nsColor: .windowBackgroundColor))

            Divider()

            if vm.activeSession == nil {
                VStack(spacing: 10) {
                    Image(systemName: "externaldrive.badge.timemachine")
                        .font(.system(size: 38))
                        .foregroundStyle(.secondary)
                    Text("Select a drive on the left or open a disk image to browse files")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if vm.filteredAndSortedEntries.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "folder")
                        .font(.title)
                        .foregroundStyle(.secondary)
                    Text(vm.searchQuery.isEmpty ? "This folder is empty" : "No matching items")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                List(vm.filteredAndSortedEntries, id: \.mftRecordNumber, selection: $vm.selectedRecordNumbers) { entry in
                    HStack(spacing: 0) {
                        HStack(spacing: 8) {
                            Image(systemName: iconName(for: entry))
                                .foregroundStyle(entry.isDirectory ? .blue : .secondary)
                                .frame(width: 18)
                            Text(entry.name)
                                .font(.system(size: 13))
                                .lineLimit(1)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Text(Self.dateFormatter.string(from: entry.modificationTime))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(width: 150, alignment: .leading)

                        Text(fileTypeLabel(for: entry))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(width: 110, alignment: .leading)

                        Text(entry.isDirectory ? "--" : ByteCountFormatter.string(fromByteCount: Int64(entry.fileSize), countStyle: .file))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .frame(width: 100, alignment: .trailing)
                    }
                    .padding(.vertical, 2)
                    .contentShape(Rectangle())
                    .onTapGesture(count: 2) {
                        vm.openEntry(entry)
                    }
                    .onTapGesture(count: 1) {
                        vm.selectedRecordNumbers = [entry.mftRecordNumber]
                    }
                    .contextMenu {
                        if entry.isDirectory {
                            Button("Open Folder") {
                                vm.openEntry(entry)
                            }
                        } else {
                            Button("Open / Preview") {
                                vm.previewFile(entry)
                            }
                        }
                        Button("Copy To...") {
                            if !vm.selectedRecordNumbers.contains(entry.mftRecordNumber) {
                                vm.selectedRecordNumbers = [entry.mftRecordNumber]
                            }
                            vm.exportSelectedEntries()
                        }
                    }
                }
                .listStyle(.plain)
            }
        }
    }

    private func columnHeader(_ field: ExplorerSortField, title: String, alignment: Alignment) -> some View {
        Button {
            if vm.sortField == field {
                vm.sortAscending.toggle()
            } else {
                vm.sortField = field
                vm.sortAscending = true
            }
        } label: {
            HStack(spacing: 4) {
                Text(title)
                    .font(.caption.bold())
                    .foregroundStyle(.secondary)
                if vm.sortField == field {
                    Image(systemName: vm.sortAscending ? "chevron.up" : "chevron.down")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, alignment: alignment)
        }
        .buttonStyle(.plain)
    }

    private func iconName(for entry: NTFSDirectoryEntry) -> String {
        if entry.isDirectory { return "folder.fill" }
        let ext = (entry.name as NSString).pathExtension.lowercased()
        switch ext {
        case "zip", "7z", "rar", "tar", "gz": return "doc.zipper"
        case "pdf": return "doc.richtext"
        case "png", "jpg", "jpeg", "gif", "webp": return "photo"
        case "mp4", "mov", "mkv", "avi": return "film"
        case "txt", "md", "log", "json", "xml", "swift", "py", "tex": return "doc.text"
        default: return "doc"
        }
    }

    private func fileTypeLabel(for entry: NTFSDirectoryEntry) -> String {
        if entry.isDirectory { return "File folder" }
        let ext = (entry.name as NSString).pathExtension.uppercased()
        return ext.isEmpty ? "File" : "\(ext) File"
    }
}

// MARK: - Bottom Status Bar

private struct ExplorerStatusBarView: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        HStack(spacing: 12) {
            if vm.isBusy {
                ProgressView()
                    .controlSize(.small)
            }
            Text(vm.statusText)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)

            Spacer()

            if !vm.selectedRecordNumbers.isEmpty {
                let sel = vm.selectedEntries
                let totalSelSize = sel.reduce(UInt64(0)) { $0 + ($1.isDirectory ? 0 : $1.fileSize) }
                Text("\(sel.count) selected (\(ByteCountFormatter.string(fromByteCount: Int64(totalSelSize), countStyle: .file)))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .background(Color(nsColor: .windowBackgroundColor))
    }
}

// MARK: - Unlock & Export Sheets

private struct ExplorerUnlockSheet: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 8) {
                Image(systemName: "lock.fill")
                    .font(.title2)
                    .foregroundStyle(.blue)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Unlock BitLocker Drive")
                        .font(.headline)
                    Text("\(vm.unlockDescription) - \(vm.unlockCipherName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            Picker("Unlock Method", selection: $vm.unlockIsRecoveryKey) {
                Text("Password").tag(false)
                Text("48-Digit Recovery Key").tag(true)
            }
            .pickerStyle(.segmented)

            if vm.unlockIsRecoveryKey {
                TextField("XXXXXX-XXXXXX-XXXXXX-...", text: $vm.unlockSecretInput)
                    .textFieldStyle(.roundedBorder)
            } else {
                SecureField("Enter BitLocker password", text: $vm.unlockSecretInput)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit {
                        if !vm.unlockSecretInput.isEmpty && !vm.isBusy {
                            vm.submitUnlock()
                        }
                    }
            }

            Toggle("Save encrypted password locally (auto-clears after 48h)", isOn: $vm.unlockRememberKey)
                .font(.caption)

            if let err = vm.unlockErrorText {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
            }

            HStack {
                if vm.isBusy {
                    ProgressView()
                        .controlSize(.small)
                    Text("Deriving key...")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Button("Cancel") {
                    vm.cancelUnlockSheet()
                }
                .disabled(vm.isBusy)

                Button("Unlock") {
                    vm.submitUnlock()
                }
                .buttonStyle(.borderedProminent)
                .disabled(vm.unlockSecretInput.isEmpty || vm.isBusy)
            }
        }
        .padding(20)
        .frame(width: 400)
    }
}

private struct ExportProgressSheet: View {
    @ObservedObject var vm: ExplorerViewModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Copying Files (Read-Only Decrypt)")
                .font(.headline)

            Text(vm.exportState.currentFileName)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)

            ProgressView(value: vm.exportState.fraction)
                .progressViewStyle(.linear)

            HStack {
                let copied = ByteCountFormatter.string(fromByteCount: Int64(vm.exportState.bytesCopied), countStyle: .file)
                let total = ByteCountFormatter.string(fromByteCount: Int64(vm.exportState.totalBytes), countStyle: .file)
                Text("\(copied) / \(total)")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Button("Cancel") {
                    vm.cancelExport()
                }
            }
        }
        .padding(20)
        .frame(width: 380)
    }
}
