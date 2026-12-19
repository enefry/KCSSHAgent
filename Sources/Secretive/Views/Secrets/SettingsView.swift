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
            WorkspaceHeading(icon: "slider.horizontal.3", title: "本机设置", subtitle: "解锁方式和签名请求偏好仅用于这台 Mac。")
            Section("解锁与恢复") {
                HStack {
                    Text("解锁方式")
                    Spacer()
                    Text(vault.snapshot.mode.title).foregroundStyle(.secondary)
                    Button("设置快速解锁") { runtime.navigation.editor = .vault(.remember) }
                        .disabled(!vault.snapshot.hasHeader || vault.lastError != nil || !SecureEnclave.isAvailable)
                    if vault.snapshot.mode != .password || vault.lastError != nil {
                        Button("忘记这台 Mac") { runtime.navigation.editor = .vault(.forget) }
                    }
                }
                LabeledContent("主密码") {
                    Button("更改主密码") { runtime.navigation.editor = .vault(.change) }
                        .disabled(!vault.snapshot.hasHeader || vault.lastError != nil)
                }
                LabeledContent("加密备份") {
                    Button("验证或恢复…") { runtime.navigation.choosingBackup = true }
                }
            }
            Section("签名请求") {
                LabeledContent("成功通知") {
                    switch runtime.notifier.permission {
                    case .notDetermined:
                        Button("允许系统通知…") { Task { await runtime.notifier.prompt() } }
                    case .authorized, .provisional:
                        Text("按应用授权规则发送")
                    case nil: Text("正在读取系统通知设置…")
                    default: Text("已在系统设置中关闭")
                    }
                }
                Text("通知仅包含签名次数。关闭通知不会跳过授权确认。")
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
}
