import SwiftUI
import SecretKit
import Common

struct AgentStatusView: View {
    let runtime: Runtime

    var body: some View {
        Section("KCSSH Agent") {
            DisclosureGroup(runtime.startupError ?? String(appLocalized: .agentRunning)) {
                if let date = NSRunningApplication.current.launchDate {
                    LabeledContent(String(appLocalized: .agentDetailsRunningSinceTitle), value: date.formatted())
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
                Button(.agentLogin) { Task { await KCSSHLifecycle.manageLoginItem() } }
                Spacer()
                Button(.aboutMenuBarTitle) { runtime.navigation.page = .about }
            }
        }
    }
}
