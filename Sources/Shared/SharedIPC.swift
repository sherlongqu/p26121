import Foundation
import Security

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

/// Keychain wrapper keyed by BitLocker Volume GUID.
public final class KeychainStore: @unchecked Sendable {
    private let service: String

    public static let shared = KeychainStore()

    public init(service: String = SharedConfig.keychainService) {
        self.service = service
    }

    public func saveCredential(_ credential: StoredUnlockCredential, forVolumeGUID guid: String) throws {
        let data = try JSONEncoder().encode(credential)
        deleteCredential(forVolumeGUID: guid)

        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: guid,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlock
        ]
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status), userInfo: [
                NSLocalizedDescriptionKey: "Failed to save Keychain item (OSStatus \(status))."
            ])
        }
    }

    public func loadCredential(forVolumeGUID guid: String) -> StoredUnlockCredential? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: guid,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return try? JSONDecoder().decode(StoredUnlockCredential.self, from: data)
    }

    @discardableResult
    public func deleteCredential(forVolumeGUID guid: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: guid
        ]
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}
