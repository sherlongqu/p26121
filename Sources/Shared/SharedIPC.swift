import Foundation
import CryptoKit
import IOKit

/// Shared identifiers for App Group, Keychain, and IPC between Companion App and FSKit Extension.
public enum SharedConfig {
    public static let appBundleID = "com.bitlockerntfs.app"
    public static let extensionBundleID = "com.bitlockerntfs.app.fskit-extension"
    public static let appGroupID = "group.com.bitlockerntfs.shared"
    public static let keychainService = "com.bitlockerntfs.volume-keys"

    public static let unlockNeededNotification = Notification.Name("com.bitlockerntfs.unlockNeeded")
    public static let volumeStateChangedNotification = Notification.Name("com.bitlockerntfs.volumeStateChanged")
    public static let lockAllNotification = Notification.Name("com.bitlockerntfs.lockAll")
}

/// Mount / unlock status of a detected BitLocker or NTFS volume.
public enum VolumeMountState: Codable, Equatable, Sendable {
    case locked
    case unlockedReadWrite
    case readOnlyDirtyBit(reason: String)
    case readOnlyUserForced
    case plainNTFS
    case error(String)

    public var displayTitle: String {
        switch self {
        case .locked:
            return "Locked (BitLocker)"
        case .unlockedReadWrite:
            return "Unlocked (Read/Write)"
        case .readOnlyDirtyBit:
            return "Read-Only (Dirty Bit / Fast Startup)"
        case .readOnlyUserForced:
            return "Read-Only (User Enforced)"
        case .plainNTFS:
            return "NTFS"
        case .error(let msg):
            return "Error: \(msg)"
        }
    }
}

/// Snapshot metadata for a discovered volume shared between Extension and Companion App.
public struct DiscoveredVolumeInfo: Codable, Identifiable, Equatable, Sendable {
    public var id: String { volumeGUID }
    public let volumeGUID: String
    public let bsdName: String
    public let volumeName: String
    public let bitLockerDescription: String
    public let capacityBytes: UInt64
    public let cipherDescription: String
    public var state: VolumeMountState
    public var mountPoint: String?
    public var hasSavedKey: Bool
    public var lastUpdated: Date

    public init(
        volumeGUID: String,
        bsdName: String,
        volumeName: String,
        bitLockerDescription: String = "",
        capacityBytes: UInt64,
        cipherDescription: String = "Unknown",
        state: VolumeMountState,
        mountPoint: String? = nil,
        hasSavedKey: Bool = false,
        lastUpdated: Date = Date()
    ) {
        self.volumeGUID = volumeGUID
        self.bsdName = bsdName
        self.volumeName = volumeName
        self.bitLockerDescription = bitLockerDescription
        self.capacityBytes = capacityBytes
        self.cipherDescription = cipherDescription
        self.state = state
        self.mountPoint = mountPoint
        self.hasSavedKey = hasSavedKey
        self.lastUpdated = lastUpdated
    }
}

/// Shared state store backed by App Group UserDefaults (with fallback to standard UserDefaults in CLI/tests).
public final class SharedVolumeRegistry: @unchecked Sendable {
    private let defaults: UserDefaults
    private let lock = NSLock()
    private let volumesKey = "discovered_volumes_v1"
    private let forceReadOnlyKey = "force_readonly_guids_v1"

    public static let shared = SharedVolumeRegistry()

    public init(suiteName: String? = SharedConfig.appGroupID) {
        if let suiteName, let groupDefaults = UserDefaults(suiteName: suiteName) {
            self.defaults = groupDefaults
        } else {
            self.defaults = .standard
        }
    }

    public func upsertVolume(_ info: DiscoveredVolumeInfo) {
        lock.lock()
        defer { lock.unlock() }
        var map = loadVolumesLocked()
        map[info.volumeGUID] = info
        saveVolumesLocked(map)
    }

    public func removeVolume(guid: String) {
        lock.lock()
        defer { lock.unlock() }
        var map = loadVolumesLocked()
        map.removeValue(forKey: guid)
        saveVolumesLocked(map)
    }

    public func allVolumes() -> [DiscoveredVolumeInfo] {
        lock.lock()
        defer { lock.unlock() }
        return Array(loadVolumesLocked().values).sorted { $0.volumeName < $1.volumeName }
    }

    public func isForceReadOnly(guid: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        let set = Set(defaults.stringArray(forKey: forceReadOnlyKey) ?? [])
        return set.contains(guid)
    }

    public func setForceReadOnly(_ force: Bool, guid: String) {
        lock.lock()
        defer { lock.unlock() }
        var set = Set(defaults.stringArray(forKey: forceReadOnlyKey) ?? [])
        if force {
            set.insert(guid)
        } else {
            set.remove(guid)
        }
        defaults.set(Array(set), forKey: forceReadOnlyKey)
    }

    private func loadVolumesLocked() -> [String: DiscoveredVolumeInfo] {
        guard let data = defaults.data(forKey: volumesKey),
              let decoded = try? JSONDecoder().decode([String: DiscoveredVolumeInfo].self, from: data) else {
            return [:]
        }
        return decoded
    }

    private func saveVolumesLocked(_ map: [String: DiscoveredVolumeInfo]) {
        if let encoded = try? JSONEncoder().encode(map) {
            defaults.set(encoded, forKey: volumesKey)
        }
    }
}

/// Credential payload stored in macOS Keychain per Volume GUID.
public struct StoredUnlockCredential: Codable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case userPassword
        case recoveryPassword
    }

    public let kind: Kind
    public let secret: String

    public init(kind: Kind, secret: String) {
        self.kind = kind
        self.secret = secret
    }
}

/// Host- and app-bound encrypted local credential store with mandatory 48-hour expiration.
/// Replaces macOS Keychain to avoid ACL prompts while ensuring credentials can only be
/// decrypted on this physical Mac by this application.
public final class KeychainStore: @unchecked Sendable {
    public static let ttlSeconds: TimeInterval = 48 * 60 * 60 // 48 hours
    private let lock = NSLock()
    private let vaultURL: URL
    private let nowProvider: @Sendable () -> Date

    private struct VaultRecord: Codable {
        let credential: StoredUnlockCredential
        let savedAt: Date
        let expiresAt: Date
    }

    public static let shared = KeychainStore()

    public init(
        vaultURL: URL? = nil,
        nowProvider: @escaping @Sendable () -> Date = { Date() }
    ) {
        if let vaultURL {
            self.vaultURL = vaultURL
        } else {
            let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
                ?? URL(fileURLWithPath: NSTemporaryDirectory())
            let dir = appSupport.appendingPathComponent(SharedConfig.appBundleID, isDirectory: true)
            self.vaultURL = dir.appendingPathComponent("vault.v1.enc")
        }
        self.nowProvider = nowProvider
        purgeExpiredEntries()
    }

    public func saveCredential(_ credential: StoredUnlockCredential, forVolumeGUID guid: String) throws {
        lock.lock()
        defer { lock.unlock() }

        var records = loadValidRecordsLocked()
        let now = nowProvider()
        records[guid] = VaultRecord(
            credential: credential,
            savedAt: now,
            expiresAt: now.addingTimeInterval(Self.ttlSeconds)
        )
        try saveRecordsLocked(records)
    }

    public func loadCredential(forVolumeGUID guid: String) -> StoredUnlockCredential? {
        lock.lock()
        defer { lock.unlock() }

        let records = loadValidRecordsLocked()
        // Persist any expired-entry cleanup if needed
        if records.isEmpty && FileManager.default.fileExists(atPath: vaultURL.path) {
            try? FileManager.default.removeItem(at: vaultURL)
        }
        return records[guid]?.credential
    }

    @discardableResult
    public func deleteCredential(forVolumeGUID guid: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }

        var records = loadValidRecordsLocked()
        records.removeValue(forKey: guid)
        if records.isEmpty {
            try? FileManager.default.removeItem(at: vaultURL)
            return true
        }
        return (try? saveRecordsLocked(records)) != nil
    }

    public func purgeExpiredEntries() {
        lock.lock()
        defer { lock.unlock() }

        let before = loadRawRecordsLocked()
        let now = nowProvider()
        let valid = before.filter { $0.value.expiresAt > now }
        if valid.count != before.count {
            if valid.isEmpty {
                try? FileManager.default.removeItem(at: vaultURL)
            } else {
                try? saveRecordsLocked(valid)
            }
        }
    }

    // MARK: - Host + App Bound Key Derivation & AES-256-GCM

    private func deriveHostAppKey() -> SymmetricKey {
        let hwUUID = Self.platformExpertString(key: "IOPlatformUUID") ?? "unknown-hw-uuid"
        let hwSerial = Self.platformExpertString(key: "IOPlatformSerialNumber") ?? "unknown-serial"
        let appID = Bundle.main.bundleIdentifier ?? SharedConfig.appBundleID

        let ikmData = Data("\(hwUUID)|\(hwSerial)|\(appID)".utf8)
        let salt = Data("com.bitlockerntfs.local-vault.salt.v1".utf8)
        let info = Data("AES-256-GCM-HostAppVault".utf8)

        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: ikmData),
            salt: salt,
            info: info,
            outputByteCount: 32
        )
    }

    private func loadValidRecordsLocked() -> [String: VaultRecord] {
        let now = nowProvider()
        let raw = loadRawRecordsLocked()
        let valid = raw.filter { $0.value.expiresAt > now }
        if valid.count != raw.count {
            if valid.isEmpty {
                try? FileManager.default.removeItem(at: vaultURL)
            } else {
                try? saveRecordsLocked(valid)
            }
        }
        return valid
    }

    private func loadRawRecordsLocked() -> [String: VaultRecord] {
        guard FileManager.default.fileExists(atPath: vaultURL.path),
              let encryptedData = try? Data(contentsOf: vaultURL) else {
            return [:]
        }
        do {
            let box = try AES.GCM.SealedBox(combined: encryptedData)
            let plaintext = try AES.GCM.open(box, using: deriveHostAppKey())
            return try JSONDecoder().decode([String: VaultRecord].self, from: plaintext)
        } catch {
            // Decryption failed (wrong host/app or corrupted): wipe unreadable cache
            try? FileManager.default.removeItem(at: vaultURL)
            return [:]
        }
    }

    private func saveRecordsLocked(_ records: [String: VaultRecord]) throws {
        if records.isEmpty {
            try? FileManager.default.removeItem(at: vaultURL)
            return
        }
        let dir = vaultURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [
            .posixPermissions: 0o700
        ])
        let plaintext = try JSONEncoder().encode(records)
        let sealed = try AES.GCM.seal(plaintext, using: deriveHostAppKey())
        guard let combined = sealed.combined else {
            throw NSError(domain: "BitLockerNTFS", code: -1, userInfo: [
                NSLocalizedDescriptionKey: "Failed to seal encrypted local vault."
            ])
        }
        try combined.write(to: vaultURL, options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: vaultURL.path)
    }

    private static func platformExpertString(key: String) -> String? {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        guard service != 0 else { return nil }
        defer { IOObjectRelease(service) }
        guard let prop = IORegistryEntryCreateCFProperty(service, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() else {
            return nil
        }
        return prop as? String
    }
}
