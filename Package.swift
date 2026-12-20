// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "AppSeats",
    platforms: [
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "AppSeats",
            targets: ["AppSeats"]
        ),
    ],
    targets: [
        .target(
            name: "AppSeats",
            path: "Sources/AppSeats"
        ),
        .executableTarget(
            name: "AppSeatsVerify",
            dependencies: ["AppSeats"],
            path: "Sources/AppSeatsVerify"
        ),
        .testTarget(
            name: "AppSeatsTests",
            dependencies: ["AppSeats"],
            path: "Tests/AppSeatsTests"
        ),
    ]
)
