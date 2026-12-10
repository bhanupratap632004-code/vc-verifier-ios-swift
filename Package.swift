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
        // Same fork and range as the other Inji iOS libraries, so they resolve together in the wallet.
        .package(url: "https://github.com/abhip2565/SwiftCBOR", .upToNextMinor(from: "0.5.0")),
        // 1.18.0 is the last release that builds with Swift 6.0; newer toolchains resolve the latest 1.x.
        .package(url: "https://github.com/apple/swift-certificates.git", .upToNextMajor(from: "1.18.0")),
    ],
    targets: [
        .target(
            name: "VCVerifier",
            dependencies: [
                "SwiftCBOR",
                .product(name: "X509", package: "swift-certificates"),
            ]
        ),
        .testTarget(
            name: "VCVerifierTests",
            dependencies: [
                "VCVerifier",
                "SwiftCBOR",
                .product(name: "X509", package: "swift-certificates"),
            ],
            resources: [.copy("Fixtures")]
        )
    ]
)
