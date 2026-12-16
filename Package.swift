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
        // From 1.15.0, the version OpenID4VP pins, so both resolve together in the wallet.
        .package(url: "https://github.com/apple/swift-certificates.git", .upToNextMajor(from: "1.15.0")),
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
