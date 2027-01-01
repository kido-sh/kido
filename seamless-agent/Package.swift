// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "kido-seamless-agent",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "SeamlessAgentCore", targets: ["SeamlessAgentCore"]),
        .executable(name: "kido-seamless-agent", targets: ["kido-seamless-agent"]),
    ],
    targets: [
        .target(
            name: "SeamlessAgentCore",
            linkerSettings: [
                .linkedFramework("AppKit"),
                .linkedFramework("ApplicationServices"),
                .linkedFramework("CoreGraphics"),
                .linkedFramework("CoreMedia"),
                .linkedFramework("CoreVideo"),
                .linkedFramework("ImageIO"),
                .linkedFramework("IOSurface"),
                .linkedFramework("Metal"),
                .linkedFramework("QuartzCore"),
                .linkedFramework("ScreenCaptureKit"),
            ]
        ),
        .executableTarget(
            name: "kido-seamless-agent",
            dependencies: ["SeamlessAgentCore"]
        ),
        .testTarget(
            name: "SeamlessAgentTests",
            dependencies: ["SeamlessAgentCore"]
        ),
    ]
)
