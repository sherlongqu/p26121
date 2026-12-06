import Foundation
import FSKit
import ExtensionFoundation

@available(macOS 15.4, *)
@main
struct BitLockerNTFSExtensionMain: UnaryFileSystemExtension {
    let fileSystem = BitLockerNTFSFileSystem()
}
