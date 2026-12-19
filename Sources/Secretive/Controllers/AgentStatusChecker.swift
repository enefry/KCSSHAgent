import AppKit
import Common

/// This presentation request never carries data or triggers authentication.
@MainActor enum VaultLauncher {
    static let agentBundleName = "KCSSH Agent.app"
    static let agentURL = Bundle.main.bundleURL.standardizedFileURL
        .appending(path: "Contents/Library/LoginItems").appending(path: agentBundleName)

    static func open() async throws -> NSRunningApplication {
        let config = NSWorkspace.OpenConfiguration()
        config.arguments = ["--show-vault"]
        config.activates = true
        let agent = try await NSWorkspace.shared.openApplication(at: agentURL, configuration: config)
        guard let path = agent.bundleURL?.standardizedFileURL.path,
              agent.bundleIdentifier == Bundle.agentBundleID, isCurrentCopy(path) else {
            throw LaunchError.differentCopy
        }
        return agent
    }

    static func reveal() {
        DistributedNotificationCenter.default().postNotificationName(
            .init(Bundle.agentBundleID + ".showVault"), object: nil, userInfo: nil, deliverImmediately: true)
    }

    private static func isCurrentCopy(_ path: String) -> Bool {
        if path == agentURL.path { return true }
        #if DEBUG
        return path == Bundle.main.bundleURL.standardizedFileURL.deletingLastPathComponent()
            .appending(path: agentBundleName).path
        #else
        return false
        #endif
    }

    private enum LaunchError: LocalizedError {
        case differentCopy
        var errorDescription: String? { "另一个版本的 KCSSH Agent 正在运行。请退出该版本后重试。" }
    }
}
