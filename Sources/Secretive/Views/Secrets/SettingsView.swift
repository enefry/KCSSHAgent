import SwiftUI
import Common
import SettingsKit
import VaultKit
import CryptoKit
import UserNotifications

struct SettingsView: View {
    let runtime: Runtime
    private var vault: VaultStore { runtime.vault }
    @Environment(\.settingsStore) private var settingsStore

    var body: some View {
        @Bindable var settingsStore = settingsStore
        WorkspaceForm {
            WorkspaceHeading(icon: "slider.horizontal.3", title: String(localized: .workspaceSettings), subtitle: String(localized: .workspaceSettingsHelp))
            Section(.settingsRecovery) {
                ViewThatFits(in: .horizontal) {
                    HStack {
                        Text(.settingsUnlockMethod)
                        Spacer()
                        Text(vault.snapshot.mode.title).foregroundStyle(.secondary)
                        unlockButtons
                    }
                    VStack(alignment: .leading, spacing: 8) {
                        Text(.settingsUnlockMethod)
                        Text(vault.snapshot.mode.title).foregroundStyle(.secondary)
                        HStack { unlockButtons }
                    }
                }
                LabeledContent(String(localized: .settingsMasterPassword)) {
                    Button(.vaultChangePassword) { runtime.navigation.editor = .vault(.change) }
                        .disabled(!vault.snapshot.hasHeader || vault.lastError != nil)
                }
                LabeledContent(String(localized: .settingsBackup)) {
                    Button(.settingsRestore) { runtime.navigation.choosingBackup = true }
                }
            }
            Section(.settingsSigning) {
                LabeledContent(String(localized: .noticeSuccess)) {
                    switch runtime.notifier.permission {
                    case .notDetermined:
                        Button(.settingsAllowNotices) { Task { await runtime.notifier.prompt() } }
                    case .authorized, .provisional:
                        Text(.settingsRuleNotices)
                    case nil: Text(.settingsReadNotices)
                    default: Text(.settingsNoNotices)
                    }
                }
                Text(.settingsNoticeHelp)
                    .font(.callout).foregroundStyle(.secondary)
                Toggle(isOn: $settingsStore.multipleRequestScreenEnabled) {
                    Text(.settingsMultipleAuthenticationEnabledLabel)
                }
                Group {
                    Toggle(isOn: $settingsStore.showDockItemWithPendingRequestsScreen) {
                        Text(.settingsMultipleAuthenticationShowsDockIconLabel)
                    }
                    Stepper(.settingsMultipleAuthenticationThresholdLabel, value: .init(get: {
                        Double(settingsStore.multipleRequestScreenCountThreshold)
                    }, set: { newValue in
                        settingsStore.multipleRequestScreenCountThreshold = Int(newValue)
                    }), in: 2...100, format: .number)
                }
                .disabled(!settingsStore.multipleRequestScreenEnabled)
            }
            AgentStatusView(runtime: runtime)
        }
        .task { await runtime.notifier.refreshPermission() }
    }

    @ViewBuilder private var unlockButtons: some View {
        Button(.settingsQuickUnlock) { runtime.navigation.editor = .vault(.remember) }
            .disabled(!vault.snapshot.hasHeader || vault.lastError != nil || !SecureEnclave.isAvailable)
        if vault.snapshot.mode != .password || vault.lastError != nil {
            Button(.vaultForget) { runtime.navigation.editor = .vault(.forget) }
        }
    }
}
