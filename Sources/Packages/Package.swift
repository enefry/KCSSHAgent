// swift-tools-version:6.4
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "SecretivePackages",
    defaultLocalization: "en",
    platforms: [
        .macOS(.v15), .iOS(.v18)
    ],
    products: [
        .library(name: "SSHClient", targets: ["SSHClient"]),
        .library(name: "VaultKit", targets: ["VaultKit"]),
        .library(
            name: "SecretKit",
            targets: ["SecretKit"]),
        .library(
            name: "SecureEnclaveSecretKit",
            targets: ["SecureEnclaveSecretKit"]),
        .library(
            name: "SmartCardSecretKit",
            targets: ["SmartCardSecretKit"]),
        .library(
            name: "CertificateKit",
            targets: ["CertificateKit"]),
        .library(
            name: "SettingsKit",
            targets: ["SettingsKit"]),
        .library(
            name: "SecretAgentKit",
            targets: ["SecretAgentKit"]),
        .library(
            name: "Formatters",
            targets: ["Formatters"]),
        .library(
            name: "Common",
            targets: ["Common"]),
        .library(
            name: "SharedXPCServices",
            targets: ["SharedXPCServices"]),
        .library(
            name: "Brief",
            targets: ["Brief"]),
        .library(
            name: "XPCWrappers",
            targets: ["XPCWrappers"]),
        .library(
            name: "SSHProtocolKit",
            targets: ["SSHProtocolKit"]),
    ],
    dependencies: [
        .package(url: "https://github.com/Lakr233/libghostty-spm.git", revision: "b18e91f82e56824adbea4c8c924a0291fd251b29"),
        .package(url: "https://github.com/Lakr233/libssh2-spm.git", revision: "d211fdf8587532cd952927d9f9f3f5167ce6a77f"),
    ],
    targets: [
        .target(name: "SSHClient", dependencies: [
            .product(name: "GhosttyTerminal", package: "libghostty-spm"),
            .product(name: "CSSH2", package: "libssh2-spm"),
            "SSHProtocolKit", "SecretKit", "VaultKit",
            .target(name: "Common", condition: .when(platforms: [.macOS])),
        ], resources: [.process("Resources")], swiftSettings: swiftSettings),
        .testTarget(name: "SSHClientTests", dependencies: [
            "SSHClient", "SSHProtocolKit", "SecretKit", "VaultKit",
            .product(name: "GhosttyTerminal", package: "libghostty-spm"),
        ], swiftSettings: swiftSettings),
        .target(name: "CArgon2", path: "Sources/CArgon2", exclude: ["LICENSE", "README.md"],
                cSettings: [.define("ARGON2_NO_THREADS")]),
        .target(name: "VaultKit", dependencies: ["SecretKit", "SSHProtocolKit", "CArgon2"],
                path: "Sources/VaultKit", resources: [localization], swiftSettings: swiftSettings),
        .testTarget(name: "VaultKitTests", dependencies: ["VaultKit", "SSHProtocolKit", "SecretKit"],
                    path: "Tests/VaultKitTests", swiftSettings: swiftSettings),
        .target(
            name: "SecretKit",
            dependencies: [],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SecretKitTests",
            dependencies: ["SecretKit", "SecretAgentKit", "SecureEnclaveSecretKit", "SmartCardSecretKit"],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SecureEnclaveSecretKit",
            dependencies: ["SecretKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SmartCardSecretKit",
            dependencies: ["SecretKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "CertificateKit",
            dependencies: ["SecretKit", "Formatters"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SettingsKit",
            dependencies: ["SecretKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SecretAgentKit",
            dependencies: ["SecretKit", "SSHProtocolKit", "CertificateKit", "Common", "Formatters", "SettingsKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SecretAgentKitTests",
            dependencies: ["SecretAgentKit", "VaultKit", "SSHClient"],
        ),
        .target(
            name: "SSHProtocolKit",
            dependencies: ["SecretKit", "CertificateKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "SSHProtocolKitTests",
            dependencies: ["SSHProtocolKit"],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "Formatters",
            dependencies: [],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "Common",
            dependencies: ["SSHProtocolKit", "SecretKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "SharedXPCServices",
            dependencies: ["XPCWrappers", "CertificateKit", "SSHProtocolKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .target(
            name: "Brief",
            dependencies: ["XPCWrappers", "SSHProtocolKit"],
            resources: [localization],
            swiftSettings: swiftSettings,
        ),
        .testTarget(
            name: "BriefTests",
            dependencies: ["Brief"],
        ),
        .target(
            name: "XPCWrappers",
            swiftSettings: swiftSettings,
        ),
    ]
)

var localization: Resource {
    .process("../../Resources/Localizable.xcstrings")
}

var swiftSettings: [PackageDescription.SwiftSetting] {
    [
        .swiftLanguageMode(.v6),
        .treatAllWarnings(as: .error),
        .strictMemorySafety()
    ]
}
