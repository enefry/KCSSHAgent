import SwiftUI
import SecretKit
import SecretAgentKit

struct ClientInstructions: View {
    let configuration: ClientConfiguration
    @State private var copied: String?

    var body: some View {
        Section(.clientTitle) {
            DisclosureGroup(String(appLocalized: .clientLogin)) {
                Text(.clientConfigHelp)
                    .font(.callout).foregroundStyle(.secondary)
                command(configuration.sshIdentity, title: String(appLocalized: .clientCopySsh))
            }
            DisclosureGroup(String(appLocalized: .clientGit)) {
                Text(.clientGitHelp)
                    .font(.callout).foregroundStyle(.secondary)
                command(configuration.agentEnvironment, title: String(appLocalized: .clientCopyEnvironment))
                command(configuration.git, title: String(appLocalized: .clientCopyGit))
            }
        }
    }

    private func command(_ value: String, title: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(value).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            Button(copied == value ? String(appLocalized: .copyableCopied) : title) {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(value, forType: .string) { copied = value }
            }
        }
    }
}
