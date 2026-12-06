import Foundation
import FSKit
import Shared
import BitLockerCore
import NTFSCore

/// FSKit `FSUnaryFileSystem` delegate handling BitLocker (`-FVE-FS-`) and plain NTFS volumes.
@available(macOS 15.4, *)
public final class BitLockerNTFSFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations, @unchecked Sendable {

    private var activeBitLockerDevices: [String: BitLockerBlockDevice] = [:]
    private let stateLock = NSLock()
    private var sleepObserver: NSObjectProtocol?

    public override init() {
        super.init()
        sleepObserver = DistributedNotificationCenter.default().addObserver(
            forName: SharedConfig.lockAllNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.wipeAllKeys()
        }
    }

    deinit {
        if let obs = sleepObserver {
            DistributedNotificationCenter.default().removeObserver(obs)
        }
        wipeAllKeys()
    }

    public func probeResource(
        resource: FSResource,
        replyHandler reply: @escaping (FSProbeResult?, (any Error)?) -> Void
    ) {
        guard let blockResource = resource as? FSBlockDeviceResource else {
            reply(.notRecognized, nil)
            return
        }

        let bridge = FSKitBlockDeviceBridge(resource: blockResource, readOnly: true)
        guard let sector0 = try? bridge.read(at: 0, length: 512) else {
            reply(.notRecognized, nil)
            return
        }

        if BitLockerParser.isBitLockerBootSector(sector0) {
            do {
                let boot = try BitLockerParser.parseBootSector(from: bridge)
                let meta = try BitLockerParser.parseMetadata(from: bridge, boot: boot)
                let guidStr = meta.volumeGUID.uuidString
                let containerID = FSContainerIdentifier(uuid: meta.volumeGUID)
                let displayName = meta.description.isEmpty ? "BitLocker Volume" : meta.description

                let savedCred = KeychainStore.shared.loadCredential(forVolumeGUID: guidStr)
                let canAutoUnlock = meta.hasClearKey || savedCred != nil

                SharedVolumeRegistry.shared.upsertVolume(DiscoveredVolumeInfo(
                    volumeGUID: guidStr,
                    bsdName: blockResource.bsdName,
                    volumeName: displayName,
                    bitLockerDescription: meta.description,
                    capacityBytes: bridge.totalSize,
                    cipherDescription: meta.cipher.displayName,
                    state: canAutoUnlock ? .unlockedReadWrite : .locked,
                    hasSavedKey: savedCred != nil
                ))

                if canAutoUnlock {
                    reply(.usable(name: displayName, containerID: containerID), nil)
                } else {
                    // Recognized as BitLocker, notify Companion App to prompt user for passphrase/recovery key
                    DistributedNotificationCenter.default().postNotificationName(
                        SharedConfig.unlockNeededNotification,
                        object: guidStr,
                        userInfo: ["bsdName": blockResource.bsdName],
                        deliverImmediately: true
                    )
                    reply(.recognized(name: displayName, containerID: containerID), nil)
                }
            } catch {
                reply(.recognized(name: "BitLocker Volume (Unsupported)", containerID: FSContainerIdentifier()), nil)
            }
            return
        }

        if NTFSVolume.isNTFSBootSector(sector0) {
            let uuid = UUID()
            reply(.usable(name: "NTFS Volume", containerID: FSContainerIdentifier(uuid: uuid)), nil)
            return
        }

        reply(.notRecognized, nil)
    }

    public func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping (FSVolume?, (any Error)?) -> Void
    ) {
        guard let blockResource = resource as? FSBlockDeviceResource else {
            reply(nil, NSError(domain: NSPOSIXErrorDomain, code: Int(EINVAL)))
            return
        }

        let taskReadOnly = options.taskOptions.contains("--rdonly") || options.taskOptions.contains("-r")
        let bridge = FSKitBlockDeviceBridge(resource: blockResource, readOnly: taskReadOnly)

        do {
            let sector0 = try bridge.read(at: 0, length: 512)
            let targetDevice: BlockDeviceProtocol
            var blDevice: BitLockerBlockDevice?
            var volumeGUID = UUID().uuidString
            var cipherDesc = "None (Plain NTFS)"
            var blDesc = ""

            if BitLockerParser.isBitLockerBootSector(sector0) {
                let bl = try BitLockerBlockDevice(underlying: bridge, readOnly: taskReadOnly)
                volumeGUID = bl.metadata.volumeGUID.uuidString
                cipherDesc = bl.metadata.cipher.displayName
                blDesc = bl.metadata.description

                if try !bl.unlockWithClearKeyIfPresent() {
                    guard let cred = KeychainStore.shared.loadCredential(forVolumeGUID: volumeGUID) else {
                        DistributedNotificationCenter.default().postNotificationName(
                            SharedConfig.unlockNeededNotification,
                            object: volumeGUID,
                            userInfo: ["bsdName": blockResource.bsdName],
                            deliverImmediately: true
                        )
                        reply(nil, NSError(domain: NSPOSIXErrorDomain, code: Int(EACCES)))
                        return
                    }
                    try bl.unlock(credential: cred)
                }

                stateLock.lock()
                activeBitLockerDevices[volumeGUID] = bl
                stateLock.unlock()

                blDevice = bl
                targetDevice = bl
            } else {
                targetDevice = bridge
            }

            let userForcedRO = SharedVolumeRegistry.shared.isForceReadOnly(guid: volumeGUID)
            let ntfs = try NTFSVolume(device: targetDevice, forceReadOnly: taskReadOnly || userForcedRO)

            let finalState: VolumeMountState
            if let reason = ntfs.readOnlyReason {
                if ntfs.volumeFlags.contains(.isDirty) || ntfs.hasHibernationState {
                    finalState = .readOnlyDirtyBit(reason: reason)
                } else {
                    finalState = .readOnlyUserForced
                }
            } else {
                finalState = blDevice != nil ? .unlockedReadWrite : .plainNTFS
            }

            SharedVolumeRegistry.shared.upsertVolume(DiscoveredVolumeInfo(
                volumeGUID: volumeGUID,
                bsdName: blockResource.bsdName,
                volumeName: ntfs.volumeName,
                bitLockerDescription: blDesc,
                capacityBytes: bridge.totalSize,
                cipherDescription: cipherDesc,
                state: finalState,
                mountPoint: "/Volumes/\(ntfs.volumeName)",
                hasSavedKey: KeychainStore.shared.loadCredential(forVolumeGUID: volumeGUID) != nil
            ))
            DistributedNotificationCenter.default().postNotificationName(
                SharedConfig.volumeStateChangedNotification,
                object: volumeGUID,
                deliverImmediately: true
            )

            let volUUID = UUID(uuidString: volumeGUID) ?? UUID()
            let fsVolume = BitLockerNTFSVolume(
                volumeID: FSVolume.Identifier(uuid: volUUID),
                volumeName: FSFileName(string: ntfs.volumeName),
                ntfsVolume: ntfs,
                bitLockerDevice: blDevice,
                volumeGUID: volumeGUID
            )
            reply(fsVolume, nil)
        } catch {
            reply(nil, error)
        }
    }

    public func unloadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler reply: @escaping ((any Error)?) -> Void
    ) {
        if let blockResource = resource as? FSBlockDeviceResource {
            let bsd = blockResource.bsdName
            stateLock.lock()
            for (guid, dev) in activeBitLockerDevices {
                dev.wipeKeys()
                SharedVolumeRegistry.shared.removeVolume(guid: guid)
            }
            activeBitLockerDevices.removeAll()
            stateLock.unlock()
            _ = bsd
        }
        reply(nil)
    }

    private func wipeAllKeys() {
        stateLock.lock()
        for (_, dev) in activeBitLockerDevices {
            dev.wipeKeys()
        }
        stateLock.unlock()
    }
}
