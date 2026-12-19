// swift-tools-version: 5.9
import Foundation
import PackageDescription

let stageDir = ProcessInfo.processInfo.environment["PLYFS_STAGE_DIR"] ?? "/tmp/plyfs-stg"

let package = Package(
    name: "PlyFSKitExtension",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "PlyFSKitExtension",
            targets: ["PlyFSKitExtension"]
        )
    ],
    targets: [
        .systemLibrary(
            name: "CPlyFSKitBridge",
            path: "Sources/CPlyFSKitBridge"
        ),
        .target(
            name: "PlyFSKitExtension",
            dependencies: ["CPlyFSKitBridge"],
            path: "Sources/PlyFSKitExtension",
            exclude: [
                "Info.plist",
                "PlyFSKit.entitlements"
            ],
            cSettings: [
                .unsafeFlags(["-I\(stageDir)/include"])
            ],
            swiftSettings: [
                .unsafeFlags(["-I\(stageDir)/include"])
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-L\(stageDir)/lib",
                    "-lplyfs-sdk",
                    "-lplyfs",
                    "-Xlinker", "-rpath",
                    "-Xlinker", "\(stageDir)/lib"
                ])
            ]
        ),
        .testTarget(
            name: "PlyFSKitExtensionTests",
            dependencies: ["PlyFSKitExtension"],
            path: "Tests/PlyFSKitExtensionTests",
            swiftSettings: [
                .unsafeFlags(["-I\(stageDir)/include"])
            ],
            linkerSettings: [
                .unsafeFlags([
                    "-L\(stageDir)/lib",
                    "-lplyfs-sdk",
                    "-lplyfs",
                    "-Xlinker", "-rpath",
                    "-Xlinker", "\(stageDir)/lib"
                ])
            ]
        )
    ]
)
