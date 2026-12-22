import SwiftUI
import SecretKit

struct IntegrationsView: View {

    let runtime: Runtime
    @State private var selectedInstruction: ConfigurationFileInstructions? = Instructions().ssh

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                WorkspaceHeading(icon: "terminal", title: String(appLocalized: .workspaceIntegrations), subtitle: String(appLocalized: .workspaceIntegrationsHelp))
                Picker(.workspaceTool, selection: $selectedInstruction) {
                    ForEach(Instructions().instructions) { group in
                        Section(group.name) {
                            ForEach(group.instructions) { instruction in
                                Text(instruction.tool).tag(Optional(instruction))
                            }
                        }
                    }
                }
                .frame(maxWidth: 225)
            }
            .padding(.horizontal, 24).padding(.top, 16)
            IntegrationsDetailView(runtime: runtime, selectedInstruction: $selectedInstruction)
        }
    }
}

struct IntegrationsDetailView: View {
    let runtime: Runtime
    @Binding var selectedInstruction: ConfigurationFileInstructions?

    var body: some View {
        if let selectedInstruction {
            switch selectedInstruction.id {
            case .gettingStarted:
                GettingStartedView(selectedInstruction: $selectedInstruction)
                case .tool:
                    ToolConfigurationView(runtime: runtime, selectedInstruction: selectedInstruction).id(selectedInstruction)
                case .otherShell:
                    Form {
                        Section {
                            Link(.integrationsViewOtherGithubLink, destination: URL(string: "https://github.com/maxgoedjen/secretive-config-instructions/tree/main/shells")!)
                        } header: {
                            Text(.integrationsCommunityShellListDescription)
                                .font(.body)
                        }
                    }
                    .formStyle(.grouped)

                case .otherApp:
                    Form {
                        Section {
                            Link(.integrationsViewOtherGithubLink, destination: URL(string: "https://github.com/maxgoedjen/secretive-config-instructions/tree/main/apps")!)
                        } header: {
                            Text(.integrationsCommunityAppsListDescription)
                                .font(.body)
                        }
                    }
                    .formStyle(.grouped)
                }
        }

    }

}
