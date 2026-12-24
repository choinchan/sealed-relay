// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SealedRelay",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "SealedRelay", targets: ["SealedRelay"])],
    dependencies: [
        // CryptoKit is used on Apple platforms; elsewhere (Linux, Windows) swift-crypto offers the same API as `Crypto`.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.0.0"),
    ],
    targets: [
        .target(
            name: "SealedRelay",
            dependencies: [.product(name: "Crypto", package: "swift-crypto",
                                    condition: .when(platforms: [.linux, .windows, .android]))]
        ),
        .testTarget(
            name: "SealedRelayTests",
            dependencies: ["SealedRelay"]
        ),
    ]
)
