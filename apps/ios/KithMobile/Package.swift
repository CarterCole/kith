// swift-tools-version:5.9
// kith-mobile (crates/kith-mobile) for Swift. `apps/ios/build-rust.sh` makes the
// XCFramework and the generated bindings this package wraps.
import PackageDescription

let package = Package(
    name: "KithMobile",
    platforms: [.iOS(.v16)],
    products: [.library(name: "KithMobile", targets: ["KithMobile"])],
    targets: [
        .binaryTarget(name: "kith_mobileFFI", path: "kith_mobileFFI.xcframework"),
        .target(name: "KithMobile", dependencies: ["kith_mobileFFI"], path: "Sources/KithMobile"),
    ]
)
