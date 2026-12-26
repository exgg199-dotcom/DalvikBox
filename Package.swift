// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "DalvikCore",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(
            name: "DalvikCore",
            targets: ["DalvikCore"]
        )
    ],
    dependencies: [],
    targets: [
        .target(
            name: "DalvikCore",
            dependencies: [],
            path: "Sources/DalvikCore"
        ),
        .testTarget(
            name: "DalvikCoreTests",
            dependencies: ["DalvikCore"],
            path: "Tests/DalvikCoreTests"
        )
    ]
)
