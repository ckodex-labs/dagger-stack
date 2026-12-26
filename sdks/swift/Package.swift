// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DaggerClient",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "DaggerClient",
            targets: ["DaggerClient"]
        ),
    ],
    targets: [
        .target(
            name: "CDaggerABI",
            path: "Sources/CDaggerABI",
            publicHeadersPath: "include"
        ),
        .target(
            name: "DaggerClient",
            dependencies: ["CDaggerABI"],
            path: "Sources/DaggerClient"
        ),
        .testTarget(
            name: "DaggerClientTests",
            dependencies: ["DaggerClient"],
            path: "Tests/DaggerClientTests"
        ),
    ]
)
