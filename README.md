# BitLockerNTFS for macOS

A native user-space macOS file system extension and companion app built on Apple **FSKit** (macOS 15.4+) for transparent BitLocker-encrypted and plain NTFS volume access without disabling System Integrity Protection (SIP) or modifying original partition structures.

## Architecture

- **`Shared`**: Cross-process `BlockDeviceProtocol`, App Group volume registry, and macOS Keychain credential storage keyed by BitLocker Volume GUID.
- **`BitLockerCore`**: Clean-room Swift implementation of `-FVE-FS-` boot sector & FVE metadata parsing, 1,048,576-round SHA-256 key stretching, 48-digit recovery password validation, RFC 3610 AES-CCM key unwrapping, and hardware-accelerated AES-CBC / IEEE P1619 AES-XTS sector-level encryption/decryption.
- **`NTFSCore`**: Thread-safe NTFS parser and I/O engine with Update Sequence Array (USA) fixup verification, Data Run decoding, and automatic read-only protection when Windows Dirty Bit (`$VOLUME_INFORMATION`) or Fast Startup / Hibernation (`hiberfil.sys`) is detected.
- **`BitLockerNTFSExtension`**: FSKit `FSUnaryFileSystem` extension bridging `FSBlockDeviceResource` to `BitLockerBlockDevice` and `NTFSVolume`, handling non-blocking `probeResource`, Keychain auto-unlock, read-only downgrade, and key wiping on unmount/sleep.
- **`BitLockerNTFSApp`**: SwiftUI menu bar companion app for volume status monitoring, passphrase / 48-digit recovery key unlock prompts, Keychain management, force read-only toggle, safe ejection, and diagnostic log export.
- **`BitLockerNTFSCLI` (`blntfs`)**: User-space CLI tool to probe, unlock, list directories, read files, and write files on raw disk images or BSD block devices without FSKit entitlements or disabling SIP.

## Build & Test

Run the built-in unit and end-to-end integration test suite:

```bash
swift run BitLockerNTFSTestRunner
```

Use the CLI tool (`blntfs`) for local testing on raw images or `/dev/rdiskXsY` devices:

```bash
swift run blntfs probe <image-or-device>
swift run blntfs ls <image-or-device> --password "YourPassword"
swift run blntfs cat <image-or-device> --file hello.txt --recovery 000121-...
```

Build and package the `.app` and `.appex` bundle:

```bash
./scripts/build_bundle.sh
```

To sign for distribution with an Apple Developer ID certificate that has `com.apple.developer.fskit.fsmodule` entitlement approval:

```bash
SIGNING_IDENTITY="Developer ID Application: Your Name (TEAMID)" ./scripts/build_bundle.sh
```

## Requirements

- macOS 15.4 or later
- Swift 6.0+
- For production mounting of physical block devices via FSKit, the `com.apple.developer.fskit.fsmodule` entitlement must be approved by Apple and included in the provisioning profile.
