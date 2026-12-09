// swift-tools-version:5.9
// Swift Package Manager manifest for the AttestKit iOS SDK.
// It lives at the repo root so apps can add https://github.com/sriharsha-y/attestkit directly.
import PackageDescription

let package = Package(
    name: "AttestKit",
    platforms: [.iOS(.v15), .macOS(.v11)],
    products: [
        .library(name: "AttestKit", targets: ["AttestKit"]),
    ],
    targets: [
        .target(name: "AttestKit", path: "packages/ios/Sources/AttestKit"),
        .testTarget(name: "AttestKitTests", dependencies: ["AttestKit"], path: "packages/ios/Tests/AttestKitTests"),
    ]
)
