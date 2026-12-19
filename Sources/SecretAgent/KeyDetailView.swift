import SwiftUI
import SecretAgentKit
import Common
import VaultKit

struct KeyDetailView: View {
    let runtime: Runtime
    let entry: VaultEntry
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var key: VaultSecret { entry.secret }
    private var publicPath: String { URL.publicKeyPath(for: key, in: .publicKeyDirectory) }
    private var pending: [VaultEntry] { runtime.vault.snapshot.entries.filter { !$0.enabled } }

    var body: some View {
        WorkspaceForm {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { heading.fixedSize(horizontal: true, vertical: false); Spacer(); actions }
                VStack(alignment: .leading, spacing: 14) { heading; actions }
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 6, trailing: 0))
            if !entry.enabled {
                Section {
                    Text("这些字段尚未在本机确认。请在可信设备上核对指纹后再启用。")
                        .foregroundStyle(.orange)
                    HStack {
                        Button("核对并在本机启用") { edit(.enable([entry])) }.buttonStyle(.borderedProminent)
                        if pending.count > 1 { enablePending }
                    }
                }
            }
            Section("密钥信息") {
                value("指纹", text: key.fingerprint)
                if entry.enabled && runtime.publicationError == nil {
                    value("公钥路径", text: publicPath, truncate: true)
                }
                DisclosureGroup("OpenSSH 公钥") {
                    Text(key.openSSH).font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            Section("备注") {
                HStack(alignment: .firstTextBaseline) {
                    fieldLabel("明文备注")
                    Text(entry.note.isEmpty ? "无" : entry.note).textSelection(.enabled)
                }
                HStack {
                    fieldLabel("秘密备注")
                    Text(entry.hasSecretNote ? "已单独加密" : "无").foregroundStyle(.secondary)
                    Spacer()
                    if entry.hasSecretNote {
                        Button("验证并查看", systemImage: "lock") { edit(.reveal(entry)) }
                    }
                }
            }
            if entry.enabled, runtime.publicationError == nil, runtime.startupError == nil,
               let config = ClientConfiguration(socket: URL.socketPath, publicKey: publicPath) {
                ClientInstructions(configuration: config)
            }
        }
    }

    private var heading: some View {
        WorkspaceHeading(icon: "key.fill", title: key.name, subtitle: entry.algorithm.name, enabled: entry.enabled)
    }

    private var actions: some View {
        HStack(spacing: 10) {
            if entry.enabled {
                Button("复制公钥", systemImage: "doc.on.doc") { copy(key.openSSH, label: "公钥") }
                    .buttonStyle(.borderedProminent)
            }
            Button("编辑") { edit(.edit(entry)) }
            Menu {
                if entry.enabled { Button("创建加密备份") { edit(.backup(entry)) } }
                Button("从加密备份恢复…") { navigation.choosingBackup = true }
                if !pending.isEmpty { enablePending }
                Divider()
                if entry.enabled { Button("仅在本机停用") { edit(.disable(entry)) } }
                Button("从 iCloud 删除", role: .destructive) { edit(.delete(entry)) }
            } label: {
                Label("更多操作", systemImage: "ellipsis").labelStyle(.iconOnly)
            }.menuIndicator(.hidden).fixedSize().help("备份、启用与删除")
        }.controlSize(.large).fixedSize()
    }

    private var enablePending: some View {
        Button("选择并启用密钥 (\(pending.count))") { edit(.enable(pending)) }
    }

    private func fieldLabel(_ label: String) -> some View {
        Text(label).frame(width: 88, alignment: .leading)
    }

    private func value(_ label: String, text: String, truncate: Bool = false) -> some View {
        HStack {
            fieldLabel(label)
            Text(text).font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
                .lineLimit(truncate ? 1 : nil).truncationMode(.middle).help(text).textSelection(.enabled)
            Spacer()
            if entry.enabled {
                Button("复制\(label)", systemImage: "doc.on.doc") { copy(text, label: label) }
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help("复制\(label)")
            }
        }
    }

    private func edit(_ action: VaultAction) { navigation.editor = .vault(action) }

    private func copy(_ value: String, label: String) {
        NSPasteboard.general.clearContents()
        navigation.status = NSPasteboard.general.setString(value, forType: .string) ? "已复制\(label)" : "未能写入剪贴板"
    }
}
