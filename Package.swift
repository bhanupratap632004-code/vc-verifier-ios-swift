// swift-tools-version: 6.0

import PackageDescription

let package = Package(
    name: "VCVerifier",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "VCVerifier",
            targets: ["VCVerifier"]),
    ],
    dependencies: [
        .package(url: "https://github.com/valpackett/SwiftCBOR.git", .upToNextMinor(from: "0.7.0")),
    ],
    targets: [
        .target(
            name: "VCVerifier",
            dependencies: ["SwiftCBOR"]
        ),
        .testTarget(
            name: "VCVerifierTests",
            dependencies: ["VCVerifier", "SwiftCBOR"],
            resources: [.copy("Fixtures")]
        )
    ]
)
