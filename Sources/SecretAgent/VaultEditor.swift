import SwiftUI
import VaultKit
import CryptoKit

extension DeviceMode {
    var title: String {
        switch self {
        case .password: "每次使用密钥库主密码"
        case .userPresence: "Secure Enclave · 生物识别或系统密码"
        case .currentBiometrics: "Secure Enclave · 仅当前生物识别"
        }
    }
}

enum VaultAction: Identifiable {
    case initialize, remember, forget, change, create, retryDeletions
    case backup(VaultEntry), restore(KeyBackup)
    case edit(VaultEntry), enable([VaultEntry]), disable(VaultEntry), reveal(VaultEntry), delete(VaultEntry)

    var id: String { title }
    var title: String {
        switch self {
        case .backup: "创建加密备份"
        case .restore: "从加密备份恢复"
        case .retryDeletions: "清理已删除的密钥"
        case .initialize: "创建 iCloud 密钥库"
        case .remember: "允许这台 Mac 快速解锁"
        case .forget: "忘记这台 Mac"
        case .change: "更改主密码"
        case .create: "新建 SSH 密钥"
        case .enable: "在本机启用"
        case .disable: "仅在本机停用"
        case .edit: "编辑密钥信息"
        case .reveal: "查看秘密备注"
        case .delete: "从 iCloud 钥匙串删除"
        }
    }
}

struct VaultEditor: View {
    let action: VaultAction
    let vault: VaultStore
    let finished: (String, String?) -> Void
    let dismiss: () -> Void
    @State private var name = ""
    @State private var note = ""
    @State private var secretNote = ""
    @State private var replaceNote = false
    @State private var password = ""
    @State private var newPassword = ""
    @State private var confirm = ""
    @State private var algorithm = VaultAlgorithm.p384
    @State private var mode = DeviceMode.userPresence
    @State private var error: String?
    @State private var revealed: String?
    @State private var usePassword = false
    @State private var selectedIDs: Set<String> = []
    @State private var remember = false
    @State private var verifiedFingerprint: String?
    @State private var confirmedFingerprint = false

    private var submitLabel: String {
        if case .restore = action, verifiedFingerprint == nil { return "验证备份" }
        if case .edit = action { return "验证并保存" }
        return action.title
    }

    private var canRestore: Bool { vault.lastError == nil && vault.snapshot.hasHeader }

    private var canOfferEnrollment: Bool {
        guard SecureEnclave.isAvailable, vault.snapshot.mode == .password else { return false }
        switch action {
        case .initialize, .enable: return true
        default: return false
        }
    }

    private var requiresSelection: Bool {
        if case .enable = action { return selectedIDs.isEmpty }
        if case .restore = action { return verifiedFingerprint == nil ? newPassword.isEmpty : !canRestore || !confirmedFingerprint }
        return false
    }
    @State private var task: Task<Void, Never>?

    private var needsPassword: Bool {
        switch action {
        case .initialize, .disable, .forget: false
        case .change, .remember, .backup: true
        case .restore: verifiedFingerprint != nil && canRestore
        default: vault.snapshot.mode == .password || usePassword
        }
    }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "key.fill", title: action.title, subtitle: "iCloud 钥匙串 · 加密同步")
            if let revealed {
                Text(revealed).privacySensitive().frame(maxWidth: .infinity, alignment: .leading)
                Text("关闭后将清除显示内容。").foregroundStyle(.secondary)
            } else {
                Section {
                    inputs
                }.disabled(task != nil)
                Section {
                    authentication
                }.disabled(task != nil)
                if let error { Text(error).foregroundStyle(.red) }
            }
        }
        .safeAreaInset(edge: .bottom) {
            controls
        }
        .onAppear {
            if case .edit(let entry) = action { name = entry.secret.name; note = entry.note }
            if case .enable(let entries) = action, entries.count == 1, let first = entries.first {
                selectedIDs = [first.id]
            }
        }
        .onDisappear {
            task?.cancel()
            password = ""
            newPassword = ""
            confirm = ""
            revealed = nil
            secretNote = ""
        }
    }

    @ViewBuilder private var authentication: some View {
        if needsPassword {
            SecureField("密钥库主密码", text: $password)
        } else {
            switch action {
            case .create, .enable, .delete, .reveal, .edit, .retryDeletions:
                Button("改用主密码") { usePassword = true }
            default: EmptyView()
            }
        }
        if canOfferEnrollment {
            Toggle("允许这台 Mac 使用 Secure Enclave 快速解锁", isOn: $remember)
            if remember {
                modePicker
                Text("保存凭据前需另行验证。取消验证不影响本次创建或启用。")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private var controls: some View {
        HStack {
            if task != nil { ProgressView().controlSize(.small) }
            Spacer()
            Button(revealed == nil ? "取消" : "关闭") { task?.cancel(); dismiss() }
                .keyboardShortcut(.cancelAction)
            if revealed == nil {
                Button(submitLabel, role: isDeletion ? .destructive : nil) { task = Task { await submit() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(task != nil || requiresSelection || (needsPassword && password.isEmpty))
            }
        }
        .padding(.horizontal, 28).padding(.vertical, 16)
        .background(.bar)
    }

    private var modePicker: some View {
        Picker("本机验证", selection: $mode) {
            Text(DeviceMode.userPresence.title).tag(DeviceMode.userPresence)
            Text(DeviceMode.currentBiometrics.title).tag(DeviceMode.currentBiometrics)
        }
    }

    @ViewBuilder private var inputs: some View {
        switch action {
        case .backup(let entry):
            Text(entry.secret.name).font(.headline)
            Text(entry.secret.fingerprint).font(.system(.callout, design: .monospaced))
            Text("备份包含此密钥的私钥和备注。请设置与主密码不同的独立密码，至少 12 个字符。即使从 iCloud 删除密钥，备份仍可恢复。")
            SecureField("备份密码", text: $newPassword)
            SecureField("再次输入备份密码", text: $confirm)
        case .restore:
            if let verifiedFingerprint {
                Text("备份验证通过").font(.headline)
                Text(verifiedFingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                if canRestore {
                    Text("恢复会新增一条同步记录，不会替换已有密钥。恢复后需单独启用并设置授权。")
                    Toggle("已与可信来源核对指纹，确认恢复到当前密钥库", isOn: $confirmedFingerprint)
                } else {
                    Text("当前只验证了备份。创建或重新连接密钥库后才能恢复。")
                }
            } else {
                Text("只接受 KCSSH 加密备份。验证文件和密钥指纹不会写入密钥库。")
                SecureField("文件的备份密码", text: $newPassword)
            }
        case .retryDeletions:
            Text("只清理已通过删除标记和密钥摘要校验的记录，会同步到其他设备。")
        case .initialize, .change:
            if case .initialize = action {
                Text("若已在其他设备上创建过密钥库，请取消并等待 iCloud 同步。").foregroundStyle(.orange)
            }
            if case .change = action {
                Text("更改密码不会撤销已记住的设备。怀疑私钥泄露时应更换 SSH 密钥，并在服务器移除旧公钥。")
            }
            Text("至少 12 个字符。请使用唯一长密码并独立保管。若失去所有解锁方式，将无法恢复。")
            SecureField("新主密码", text: $newPassword)
            SecureField("再次输入新主密码", text: $confirm)
        case .remember:
            modePicker
            Text("首次登录另一台 Mac 时需要主密码。硬件仅保护本机的主密钥副本，不保存主密码。生物识别变化后可能需要重新登记。")
        case .forget:
            Text("删除本机快速解锁凭据并撤销所有授权。保留其他设备和 iCloud 上的密钥。")
        case .create, .edit:
            if case .create = action {
                Picker("算法", selection: $algorithm) {
                    ForEach(VaultAlgorithm.allCases, id: \.self) { Text($0.name).tag($0) }
                }
            }
            TextField("名称", text: $name, prompt: Text("例如 Production"))
            TextField("明文备注（可选）", text: $note, axis: .vertical).lineLimit(2...5)
            Text("密钥库锁定时仍可见，敏感信息请填入秘密备注。每类备注最多 1024 字节。")
                .font(.callout).foregroundStyle(.secondary)
            if case .edit = action {
                Toggle("替换秘密备注，留空将清除原备注", isOn: $replaceNote)
            }
            if replaceNote || isCreation {
                TextField("秘密备注（可选）", text: $secretNote, prompt: Text("单独加密保存"), axis: .vertical)
                    .lineLimit(2...5).privacySensitive().autocorrectionDisabled().writingToolsBehavior(.disabled)
            }
        case .enable(let entries):
            Text("请在可信设备上逐一核对指纹。输入一次主密码或完成本机验证即可启用所选密钥。")
            VStack(alignment: .leading, spacing: 12) {
                ForEach(entries) { entry in
                    Toggle(isOn: Binding(get: { selectedIDs.contains(entry.id) }, set: { checked in
                        if checked { selectedIDs.insert(entry.id) } else { selectedIDs.remove(entry.id) }
                    })) {
                        VStack(alignment: .leading) {
                            Text(entry.secret.name + " · " + entry.algorithm.name).font(.headline)
                            Text(entry.secret.fingerprint).font(.system(.callout, design: .monospaced))
                        }
                    }.toggleStyle(.checkbox)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
        case .disable(let entry), .reveal(let entry), .delete(let entry):
            Text(entry.secret.name).font(.headline)
            Text(entry.secret.fingerprint).font(.system(.body, design: .monospaced))
            if case .delete = action {
                Text("同步后所有设备都将停用该密钥。此操作无法撤销，也不会移除服务器上的公钥。").foregroundStyle(.red)
            }
        }
    }

    private var isDeletion: Bool { if case .delete = action { true } else { false } }

    private var isCreation: Bool { if case .create = action { true } else { false } }

    private func submit() async {
        defer { task = nil; password = "" }
        error = nil
        let command: VaultStore.Command
        switch action {
        case .backup(let item):
            guard newPassword.count >= 12, newPassword.utf8.elementsEqual(confirm.utf8), newPassword != password else {
                error = "请两次输入相同的备份密码，至少 12 个字符，并与主密码区分。"
                return
            }
            command = .backup(item.secret, password: newPassword)
        case .restore(let backup):
            guard let fingerprint = verifiedFingerprint else {
                do {
                    let result = try await backup.verifiedFingerprint(password: newPassword)
                    guard !Task.isCancelled else { return }
                    verifiedFingerprint = result
                } catch { self.error = error.localizedDescription }
                return
            }
            guard canRestore && confirmedFingerprint else { return }
            command = .restore(backup, password: newPassword, confirmedFingerprint: fingerprint)
        case .initialize, .change:
            guard newPassword.count >= 12, newPassword.utf8.elementsEqual(confirm.utf8) else {
                error = "请确保两次新密码相同且至少有 12 个字符。"
                return
            }
            if case .initialize = action { command = .initialize(newPassword) }
            else { command = .changePassword(password, newPassword) }
        case .retryDeletions: command = .retryDeletions
        case .remember: command = .remember(mode, password)
        case .forget: command = .forget
        case .create: command = .create(name, note, secretNote, algorithm)
        case .edit(let item): command = .edit(item.secret, name, note, replaceNote ? secretNote : nil)
        case .enable(let entries): command = .enable(entries.filter { selectedIDs.contains($0.id) }.map(\.secret))
        case .disable(let item): command = .disable(item.secret)
        case .delete(let item): command = .delete(item.secret)
        case .reveal(let item): command = .reveal(item.secret)
        }
        do {
            let previous = Set(vault.snapshot.entries.map(\.id))
            let result = try await vault.perform(command, password: needsPassword ? password : nil,
                                                 rememberOnSuccess: canOfferEnrollment && remember ? mode : nil)
            switch result {
            case .note(let text):
                guard !Task.isCancelled else { return }
                revealed = text
            case .backup(let encrypted):
                guard !Task.isCancelled else { return }
                password = ""
                newPassword = ""
                confirm = ""
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "SSH-Key.kcsshbackup"
                panel.canCreateDirectories = true
                guard await panel.begin() == .OK, let url = panel.url, !Task.isCancelled else { return }
                try encrypted.bytes.write(to: url, options: .atomic)
                finished("已保存加密备份。请将文件与备份密码分开保管。", nil)
            case nil:
                let created: String?
                switch action {
                case .create, .restore:
                    // Avoid picking a different key if other devices also synced new entries.
                    let added = vault.snapshot.entries.filter { !previous.contains($0.id) }
                    created = added.count == 1 ? added.first?.id : nil
                default: created = nil
                }
                if case .restore = action { finished("已恢复。请核对指纹后启用密钥，原有授权不会随备份恢复。", created) }
                else { finished("已在本机完成操作。同步时间取决于 iCloud。", created) }
            }
        } catch {
            switch action {
            case .disable, .forget:
                finished("未能完成本机停用操作，请刷新并重试。", nil)
            default:
                self.error = error.localizedDescription
            }
        }
    }
}
