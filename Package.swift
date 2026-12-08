// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "BitLockerNTFS",
    platforms: [
        .macOS(.v15)
    ],
    products: [
        .library(name: "Shared", targets: ["Shared"]),
        .library(name: "BitLockerCore", targets: ["BitLockerCore"]),
        .library(name: "NTFSCore", targets: ["NTFSCore"]),
        .executable(name: "BitLockerNTFSExtension", targets: ["BitLockerNTFSExtension"]),
        .executable(name: "BitLockerNTFSApp", targets: ["BitLockerNTFSApp"]),
        .executable(name: "BitLockerNTFSTestRunner", targets: ["BitLockerNTFSTestRunner"]),
        .executable(name: "blntfs", targets: ["BitLockerNTFSCLI"])
    ],
    targets: [
        .target(
            name: "Shared",
            dependencies: [],
            linkerSettings: [
                .linkedFramework("IOKit")
            ]
        ),
        .target(
            name: "BitLockerCore",
            dependencies: ["Shared"]
        ),
        .target(
            name: "NTFSCore",
            dependencies: ["Shared"]
        ),
        .executableTarget(
            name: "BitLockerNTFSExtension",
            dependencies: ["Shared", "BitLockerCore", "NTFSCore"],
            linkerSettings: [
                .linkedFramework("FSKit"),
                .linkedFramework("ExtensionFoundation")
            ]
        ),
        .executableTarget(
            name: "BitLockerNTFSApp",
            dependencies: ["Shared", "BitLockerCore", "NTFSCore"],
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("SwiftUI"),
                .linkedFramework("DiskArbitration"),
                .linkedFramework("LocalAuthentication"),
                .linkedFramework("UserNotifications")
            ]
        ),
        .executableTarget(
            name: "BitLockerNTFSTestRunner",
            dependencies: ["Shared", "BitLockerCore", "NTFSCore"]
        ),
        .executableTarget(
            name: "BitLockerNTFSCLI",
            dependencies: ["Shared", "BitLockerCore", "NTFSCore"]
        ),
        .testTarget(
            name: "BitLockerNTFSTests",
            dependencies: ["Shared", "BitLockerCore", "NTFSCore"]
        )
    ]
)
