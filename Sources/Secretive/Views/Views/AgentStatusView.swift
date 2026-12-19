import SwiftUI
import Common

struct AgentStatusView: View {
    let runtime: Runtime
    @State private var error: String?

    var body: some View {
        Section("KCSSH Agent") {
            DisclosureGroup(runtime.startupError ?? "正在运行") {
                if let date = NSRunningApplication.current.launchDate {
                    LabeledContent("启动时间", value: date.formatted())
                }
                ConfigurationItemView(title: .agentDetailsSocketPathTitle, value: URL.socketPath,
                                      action: .copy(URL.socketPath))
                ConfigurationItemView(title: .agentDetailsLocationTitle, value: Bundle.main.bundlePath,
                                      action: .revealInFinder(Bundle.main.bundlePath))
            }
            #if !DEBUG
            if !ApplicationDirectoryController().isInApplicationsDirectory {
                Text(.appNotInApplicationsNoticeDetailDescription).foregroundStyle(.orange)
            }
            #endif
            HStack {
                if let host = Bundle.kcHostURL {
                    Button("管理登录项…") { Task { await showLoginConfirmation(host) } }
                } else {
                    Text("请从 KCSSH 主程序启动以管理登录项。").foregroundStyle(.secondary)
                }
                Spacer()
                Button("关于 KCSSH") { runtime.navigation.page = .about }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
    }

    private func showLoginConfirmation(_ host: URL) async {
        error = nil
        do {
            let running = NSRunningApplication.runningApplications(withBundleIdentifier: Bundle.hostBundleID)
                .first { $0.bundleURL?.standardizedFileURL.path == host.path }
            if running == nil {
                let config = NSWorkspace.OpenConfiguration()
                config.activates = false
                let launcher = try await NSWorkspace.shared.openApplication(at: host, configuration: config)
                for _ in 0..<60 where !launcher.isFinishedLaunching && !launcher.isTerminated {
                    try await Task.sleep(for: .milliseconds(50))
                }
                guard launcher.isFinishedLaunching, !launcher.isTerminated else {
                    error = "无法打开登录项设置，请重新打开 KCSSH 后重试。"
                    return
                }
            }
            DistributedNotificationCenter.default().postNotificationName(
                .init(Bundle.hostBundleID + ".showLoginItemConfirmation"),
                object: nil, userInfo: nil, deliverImmediately: true)
        } catch { self.error = error.localizedDescription }
    }
}
