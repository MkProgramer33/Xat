// swift-tools-version: 5.9
// libe2ee as a SwiftPM C library. Add this folder to the Xcode app as a local
// package and `import E2EECore` from Swift.
import PackageDescription

let package = Package(
    name: "E2EECore",
    platforms: [.iOS(.v17), .macOS(.v13)],
    products: [
        .library(name: "E2EECore", targets: ["E2EECore"]),
    ],
    targets: [
        .target(
            name: "E2EECore",
            path: ".",
            exclude: [
                "third_party/monocypher/LICENCE.md",
                "third_party/monocypher/AUTHORS.md",
            ],
            sources: ["src", "third_party/monocypher"],
            publicHeadersPath: "include",
            cSettings: [
                .headerSearchPath("src"),
                .headerSearchPath("third_party/monocypher"),
            ],
            linkerSettings: [.linkedFramework("Security")]
        ),
        .testTarget(
            name: "E2EECoreTests",
            dependencies: ["E2EECore"],
            path: "tests/swift"
        ),
    ],
    cLanguageStandard: .c11
)
