// swift-tools-version: 5.8
import PackageDescription

let package = Package(
    name: "MacHealthInspector",
    platforms: [
        .macOS(.v13)
    ],
    products: [
        .library(name: "MacHealthCore", targets: ["MacHealthCore"]),
        .executable(name: "mac-health", targets: ["mac-health"]),
        .executable(name: "MacHealthViewer", targets: ["MacHealthViewer"])
    ],
    targets: [
        .target(
            name: "MacHealthCore",
            dependencies: []
        ),
        .executableTarget(
            name: "mac-health",
            dependencies: ["MacHealthCore"]
        ),
        .executableTarget(
            name: "MacHealthViewer",
            dependencies: ["MacHealthCore"]
        ),
        .testTarget(
            name: "MacHealthTests",
            dependencies: ["MacHealthCore"]
        )
    ]
)
