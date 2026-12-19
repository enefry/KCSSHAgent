import SwiftUI
import SecretKit
import SSHProtocolKit
import Common

struct ToolConfigurationView: View {

    let runtime: Runtime
    let selectedInstruction: ConfigurationFileInstructions
    @State private var selectedSecret: AnySecret?
    @State private var email = ""

    private var hardwareKeys: [AnySecret] { runtime.hardwareStores.flatMap(\.secrets) }

    var body: some View {
        Form {
            if selectedInstruction.requiresSecret {
                Section(.workspaceIcloud) {
                    Text(.workspaceConnectHelp)
                    Button(.workspaceShowKeys) {
                        runtime.navigation.page = .library
                        runtime.navigation.reconcile(runtime.vault.snapshot.entries)
                    }
                }
                if hardwareKeys.isEmpty {
                    Section {
                        Text(.integrationsConfigureUsingSecretEmptyCreate)
                        Button(.workspaceManageKeys) { runtime.navigation.page = .hardware }
                    }
                } else {
                    Section {
                        Picker(.integrationsConfigureUsingSecretSecretTitle, selection: $selectedSecret) {
                            if selectedSecret == nil {
                                Text(.integrationsConfigureUsingSecretNoSecret)
                                    .tag(nil as (AnySecret?))
                            }
                            ForEach(hardwareKeys) { secret in
                                Text(secret.name)
                                    .tag(secret)
                            }
                        }
                        TextField(text: $email, prompt: Text(.integrationsConfigureUsingEmailPlaceholder)) {
                            Text(.integrationsConfigureUsingEmailTitle)
                            Text(.integrationsConfigureUsingEmailSubtitle)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        Text(.integrationsConfigureUsingSecretHeader)
                    }
                    .onAppear {
                        selectedSecret = hardwareKeys.first
                    }
                }
            }
            ForEach(selectedInstruction.steps) { stepGroup in
                Section {
                    ConfigurationItemView(title: .integrationsPathTitle, value: stepGroup.path, action: .revealInFinder(stepGroup.path))
                    ForEach(stepGroup.steps, id: \.self.key) { step in
                        ConfigurationItemView(title: .integrationsAddThisTitle, action: .copy(placeholdersReplaced(text: String(localized: step)))) {
                            HStack {
                                Text(placeholdersReplaced(text: String(localized: step)))
                                    .padding(8)
                                    .font(.system(.subheadline, design: .monospaced))
                                Spacer()
                            }
                            .frame(maxWidth: .infinity)
                            .background {
                                RoundedRectangle(cornerRadius: 6)
                                    .fill(.black.opacity(0.05))
                                    .stroke(.separator, lineWidth: 1)
                            }
                        }
                    }
                } footer: {
                    if let note = stepGroup.note {
                        Text(note)
                            .font(.caption)
                    }
                }
            }
            if let url = selectedInstruction.website {
                Section {
                    Link(destination: url) {
                        VStack(alignment: .leading, spacing: 5) {
                            Text(.integrationsWebLink)
                                .font(.headline)
                            Text(url.absoluteString)
                                .font(.caption2)
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)

    }

    func placeholdersReplaced(text: String) -> String {
        guard let selectedSecret else { return text }
        let writer = OpenSSHPublicKeyWriter()
        let gitAllowedSignersString = [email.isEmpty ? String(localized: .integrationsConfigureUsingEmailPlaceholder) : email, writer.openSSHString(secret: selectedSecret)]
            .joined(separator: " ")
        return text
            .replacingOccurrences(of: Instructions.Constants.publicKeyPlaceholder, with: gitAllowedSignersString)
            .replacingOccurrences(of: Instructions.Constants.publicKeyPathPlaceholder, with: URL.publicKeyPath(for: selectedSecret, in: URL.publicKeyDirectory))
    }

}
