import SwiftUI
import SecretAgentKit

struct ClientInstructions: View {
    let configuration: ClientConfiguration
    @State private var host = ""
    @State private var copied: String?

    var body: some View {
        Section(.clientTitle) {
            DisclosureGroup(String(localized: .clientLogin)) {
                TextField(String(localized: .clientHost), text: $host, prompt: Text("server.example.com"))
                    .textFieldStyle(.roundedBorder)
                Text(.clientConfigHelp)
                    .font(.callout).foregroundStyle(.secondary)
                if let snippet = configuration.ssh(host: host) {
                    command(snippet, title: String(localized: .clientCopySsh))
                } else if !host.isEmpty {
                    Text(.clientHostInvalid).foregroundStyle(.orange)
                }
            }
            DisclosureGroup(String(localized: .clientGit)) {
                Text(.clientGitHelp)
                    .font(.callout).foregroundStyle(.secondary)
                command(configuration.agentEnvironment, title: String(localized: .clientCopyEnvironment))
                command(configuration.git, title: String(localized: .clientCopyGit))
            }
        }
    }

    private func command(_ value: String, title: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(value).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            Button(copied == value ? String(localized: .copyableCopied) : title) {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(value, forType: .string) { copied = value }
            }
        }
    }
}
