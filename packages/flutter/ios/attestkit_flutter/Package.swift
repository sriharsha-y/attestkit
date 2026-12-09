// swift-tools-version: 5.9
// Swift Package Manager manifest for the attestkit_flutter iOS plugin (Flutter 3.44+ uses
// SwiftPM by default). The podspec next to this folder keeps CocoaPods working.

import PackageDescription

let package = Package(
    name: "attestkit_flutter",
    platforms: [
        .iOS("15.0")
    ],
    products: [
        .library(name: "attestkit-flutter", targets: ["attestkit_flutter"])
    ],
    dependencies: [
        .package(name: "FlutterFramework", path: "../FlutterFramework")
    ],
    targets: [
        .target(
            name: "attestkit_flutter",
            dependencies: [
                .product(name: "FlutterFramework", package: "FlutterFramework")
            ]
        )
    ]
)
