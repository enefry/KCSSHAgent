import SwiftUI
import VaultKit

/// An empty library is a normal destination, including while iCloud is syncing.
struct SetupView: View {
    let runtime: Runtime

    var body: some View {
        if let failure = runtime.vault.lastError {
            ContentUnavailableView {
                Label("无法读取密钥库", systemImage: "exclamationmark.icloud")
            } description: {
                Text(failure)
            } actions: { refresh }
        } else if !runtime.vault.snapshot.hasHeader {
            WorkspaceForm {
                WorkspaceHeading(icon: "lock.icloud", title: "设置 iCloud 密钥库",
                                 subtitle: "请在系统设置中开启 iCloud 密码与钥匙串。")
                Section("已在其他设备上使用 KCSSH") {
                    HStack {
                        Text("请等待已有密钥库同步，再刷新检查，避免重复创建。")
                        Spacer()
                        refresh
                    }
                }
                Section("首次使用") {
                    HStack {
                        Text("设置主密码，保护将在多台设备间同步的 SSH 密钥。")
                        Spacer()
                        Button("创建密钥库") { runtime.navigation.editor = .vault(.initialize) }
                            .buttonStyle(.borderedProminent)
                    }
                }
                Text("无需同步的硬件密钥可在「本机与智能卡」中管理。").foregroundStyle(.secondary)
            }
        } else {
            ContentUnavailableView {
                Label("尚无 SSH 密钥", systemImage: "key.icloud")
            } description: {
                Text("默认使用 ECDSA-384。若其他设备已有密钥，请等待同步。")
            } actions: {
                Button("新建 SSH 密钥") { runtime.navigation.create(in: runtime.vault) }
                    .buttonStyle(.borderedProminent)
                Button("从加密备份恢复…") { runtime.navigation.choosingBackup = true }
            }
        }
    }

    private var refresh: some View {
        Button("刷新", systemImage: "arrow.clockwise") { Task { await runtime.refresh() } }
    }
}
