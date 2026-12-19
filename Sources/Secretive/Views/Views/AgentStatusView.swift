import SwiftUI
import Common

struct AgentStatusView: View {
    let runtime: Runtime
    @State private var error: String?

    var body: some View {
        Section("KCSSH Agent") {
            DisclosureGroup(runtime.startupError ?? String(localized: .agentRunning)) {
                if let date = NSRunningApplication.current.launchDate {
                    LabeledContent(String(localized: .agentDetailsRunningSinceTitle), value: date.formatted())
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
                    Button(.agentLogin) { Task { await showLoginConfirmation(host) } }
                } else {
                    Text(.agentLoginHelp).foregroundStyle(.secondary)
                }
                Spacer()
                Button(.aboutMenuBarTitle) { runtime.navigation.page = .about }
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
                    error = String(localized: .agentLoginError)
                    return
                }
            }
            DistributedNotificationCenter.default().postNotificationName(
                .init(Bundle.hostBundleID + ".showLoginItemConfirmation"),
                object: nil, userInfo: nil, deliverImmediately: true)
        } catch { self.error = error.localizedDescription }
    }
}
