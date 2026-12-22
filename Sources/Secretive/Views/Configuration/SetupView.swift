import SwiftUI
import SecretKit
import VaultKit
import SSHClient

/// An empty library is a normal destination, including while iCloud is syncing.
struct SetupView: View {
    let runtime: Runtime

    var body: some View {
        if let failure = runtime.vault.lastError {
            ContentUnavailableView {
                Label(String(appLocalized: .workspaceVaultError), systemImage: "exclamationmark.icloud")
            } description: {
                Text(failure)
            } actions: { refresh }
        } else if !runtime.vault.snapshot.hasHeader {
            WorkspaceForm {
                WorkspaceHeading(icon: "lock.icloud", title: String(appLocalized: .workspaceIcloudSetup),
                                 subtitle: String(appLocalized: .workspaceIcloudHelp))
                Section(.workspaceExisting) {
                    HStack {
                        Text(.workspaceWait)
                        Spacer()
                        refresh
                    }
                }
                Section(.workspaceFirst) {
                    HStack {
                        Text(.workspaceFirstHelp)
                        Spacer()
                        Button(.vaultCreate) { runtime.navigation.editor = .vault(.initialize) }
                            .buttonStyle(.borderedProminent)
                    }
                }
                Text(.workspaceHardwareHelp).foregroundStyle(.secondary)
            }
        } else {
            ContentUnavailableView {
                Label(String(appLocalized: .workspaceNoKeys), systemImage: "key.icloud")
            } description: {
                Text(.workspaceNewHelp)
            } actions: {
                VStack(spacing: 12) {
                    Button(.vaultNewKey) { runtime.navigation.create(in: runtime.vault) }
                        .buttonStyle(.borderedProminent)
                    Button(BatchBackupView.title) { runtime.navigation.editor = .batchBackup }
                    Button(.backupRestoreMenu) { runtime.navigation.choosingBackup = true }
                }
            }
        }
    }

    private var refresh: some View {
        Button(.workspaceRefresh, systemImage: "arrow.clockwise") { Task { await runtime.refresh() } }
    }
}
