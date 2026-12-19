import SwiftUI
import UniformTypeIdentifiers
import UserNotifications
import Common
import VaultKit
import SecretAgentKit
import CryptoKit

struct VaultWindow: View {
    let runtime: Runtime
    @State private var selection: String?
    @State private var tab = 0
    @State private var editor: VaultAction?
    @State private var status: String?
    @State private var choosingBackup = false
    private var vault: VaultStore { runtime.vault }

    init(runtime: Runtime, selection: String? = nil, tab: Int = 0) {
        self.runtime = runtime
        _selection = State(initialValue: selection)
        _tab = State(initialValue: tab)
    }

    var body: some View {
        VStack(spacing: 0) {
            if let error = runtime.startupError { Text(error).foregroundStyle(.red).padding(8) }
            if let error = runtime.publicationError { Text(error).foregroundStyle(.orange).padding(8) }
            if vault.snapshot.pendingDeletions > 0 {
                HStack {
                    Text("已停用 \(vault.snapshot.pendingDeletions) 把待清理的密钥，正在等待同步删除。")
                    Button("验证并重试清理…") { editor = .retryDeletions }
                }.padding(8)
            }
            if runtime.handler.policyUnavailable {
                HStack {
                    Label("本机授权尚未配置或无法验证，已暂停签名。", systemImage: "lock.trianglebadge.exclamationmark")
                    Button("查看授权设置") { tab = 1 }
                }.padding(8)
            }
            Picker("页面", selection: $tab) {
                Text("iCloud 钥匙串").tag(0)
                Text("应用授权").tag(1)
                Text("本机设置").tag(2)
            }.labelsHidden().pickerStyle(.segmented).fixedSize().padding(12)
            Divider()
            if tab == 0 { library }
            if tab == 1 { AuthorizationView(runtime: runtime) }
            if tab == 2 { settings }
            Divider()
            HStack {
                Text(vault.lastError ?? vault.enrollmentWarning ?? status ?? "仅显示本机记录。同步进度由 iCloud 钥匙串管理。")
                    .foregroundStyle(.secondary).font(.callout)
                Spacer()
                Button("刷新", systemImage: "arrow.clockwise") {
                    Task { await runtime.refresh(); status = nil }
                }
                Button("立即锁定", systemImage: "lock") { runtime.handler.lock(); status = "已清除当前授权" }
            }.padding(12)
        }
        .frame(minWidth: 740, minHeight: 500)
        .task { await vault.reloadSecrets() }
        .sheet(item: $editor) { action in
            VaultEditor(action: action, vault: vault) { message in status = message }
        }
        .fileImporter(isPresented: $choosingBackup, allowedContentTypes: [.data]) { selection in
            do {
                let url = try selection.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                editor = .restore(try KeyBackup(reading: url))
            } catch { status = error.localizedDescription }
        }
        .onChange(of: runtime.handler.generation) { editor = nil; choosingBackup = false }
        .onDisappear { editor = nil }
    }

    @ViewBuilder private var library: some View {
        if let failure = vault.lastError {
            ContentUnavailableView("无法读取密钥库", systemImage: "exclamationmark.icloud", description: Text(failure))
        } else if !vault.snapshot.hasHeader {
            ContentUnavailableView {
                Label("等待密钥库记录", systemImage: "icloud")
            } description: {
                Text("请在系统设置中开启 iCloud 密码与钥匙串。已有密钥库时请等待同步并刷新，避免重复创建。")
            } actions: {
                Button("首次使用，创建密钥库") { editor = .initialize }.buttonStyle(.borderedProminent)
            }
        } else {
            HSplitView {
                VStack(spacing: 0) {
                    List(vault.snapshot.entries, selection: $selection) { entry in
                        VStack(alignment: .leading, spacing: 4) {
                            Label(entry.secret.name, systemImage: entry.enabled ? "key.fill" : "key")
                                .lineLimit(1)
                            Text(entry.algorithm.name + (entry.enabled ? " · 本机已启用" : " · 待验证或已停用"))
                                .font(.caption).foregroundStyle(.secondary)
                        }.padding(.vertical, 4).tag(entry.id)
                    }
                    Divider()
                    let pending = vault.snapshot.entries.filter { !$0.enabled }
                    if !pending.isEmpty {
                        Button("选择并启用密钥…", systemImage: "checklist") { editor = .enable(pending) }
                            .padding(.top, 12)
                    }
                    Button("新建 SSH 密钥", systemImage: "plus") { editor = .create }
                        .buttonStyle(.borderedProminent).padding(.top, 12)
                    Button("从加密备份恢复…", systemImage: "square.and.arrow.down") { choosingBackup = true }
                        .padding(.vertical, 12)
                }.frame(minWidth: 208, idealWidth: 232, maxWidth: 270)
                if let entry = vault.snapshot.entries.first(where: { $0.id == selection }) {
                    detail(entry)
                } else {
                    if vault.snapshot.entries.isEmpty {
                        ContentUnavailableView("尚无 SSH 密钥", systemImage: "key.icloud",
                            description: Text("可新建密钥或从加密备份恢复。若其他设备已有密钥，请等待同步。"))
                    } else {
                        ContentUnavailableView("选择一把 SSH 密钥", systemImage: "key",
                            description: Text("查看公钥和连接配置。秘密备注和签名需要单独验证。"))
                    }
                }
            }
        }
    }

    private func detail(_ entry: VaultEntry) -> some View {
        let key = entry.secret
        return Form {
            Section {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(key.name).font(.title2.weight(.semibold))
                        Text(entry.algorithm.name).font(.callout).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("编辑") { editor = .edit(entry) }
                    if entry.enabled { Button("加密备份…") { editor = .backup(entry) } }
                }
                Text(key.fingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                DisclosureGroup("OpenSSH 公钥") {
                    Text(key.openSSH).font(.system(.caption, design: .monospaced))
                    if entry.enabled && runtime.publicationError == nil {
                        Text(URL.publicKeyPath(for: key, in: .publicKeyDirectory)).textSelection(.enabled)
                    }
                }
                if entry.enabled {
                    HStack {
                        Button("复制公钥", systemImage: "doc.on.doc") { copy(key.openSSH, label: "公钥") }
                        Button("复制指纹") { copy(key.fingerprint, label: "指纹") }
                        if runtime.publicationError == nil {
                            Button("复制公钥路径") { copy(URL.publicKeyPath(for: key, in: .publicKeyDirectory), label: "公钥路径") }
                        }
                    }
                } else {
                    Text("这些字段尚未在本机确认。请在可信设备上核对指纹后再启用。").foregroundStyle(.orange)
                }
            }
            if entry.enabled, runtime.publicationError == nil, runtime.startupError == nil,
               let config = ClientConfiguration(socket: URL.socketPath, publicKey: URL.publicKeyPath(for: key, in: .publicKeyDirectory)) {
                ClientInstructions(configuration: config).id(key.id)
            }
            Section("明文备注") {
                Text(entry.note.isEmpty ? "无" : entry.note).textSelection(.enabled)
            }
            Section("秘密备注") {
                if entry.hasSecretNote {
                    Button("验证并查看", systemImage: "lock") { editor = .reveal(entry) }
                } else { Text("无") }
            }
            Section {
                HStack {
                    Button(entry.enabled ? "仅在本机停用" : "核对并在本机启用") {
                        editor = entry.enabled ? .disable(entry) : .enable([entry])
                    }
                    Spacer()
                    Button("从 iCloud 删除…", role: .destructive) { editor = .delete(entry) }
                }
            }
        }.formStyle(.grouped)
    }

    private func copy(_ value: String, label: String) {
        NSPasteboard.general.clearContents()
        status = NSPasteboard.general.setString(value, forType: .string) ? "已复制\(label)" : "未能写入剪贴板"
    }

    private var settings: some View {
        Form {
            Section("本机解锁方式") {
                Text(vault.snapshot.mode.title)
                Text("首次登录另一台 Mac 时需要主密码。本机硬件保护主密钥的副本，主密码不会保存。")
                    .foregroundStyle(.secondary)
                Button("设置 Secure Enclave 快速解锁…") { editor = .remember }
                    .disabled(!vault.snapshot.hasHeader || !SecureEnclave.isAvailable)
                Button("忘记这台 Mac…") { editor = .forget }
                    .disabled(vault.snapshot.mode == .password && vault.lastError == nil)
            }
            Section("密钥库") {
                Button("验证或恢复加密备份…") { choosingBackup = true }
                Text("只验证文件时无需连接 iCloud。恢复前请先创建或解锁目标密钥库。")
                    .font(.callout).foregroundStyle(.secondary)
                Button("更改主密码…") { editor = .change }.disabled(!vault.snapshot.hasHeader)
                Text("更改密码不会撤销已记住的设备。怀疑私钥泄露时应更换 SSH 密钥，并在服务器移除旧公钥。")
            }
            Section("签名成功通知") {
                switch runtime.notifier.permission {
                case .notDetermined:
                    Button("允许系统通知…") { Task { await runtime.notifier.prompt() } }
                case .authorized, .provisional:
                    Text("系统已允许通知，可在「应用授权」中按规则选择提示方式。")
                case nil: Text("正在读取系统通知设置…")
                default: Text("系统通知已关闭。可在系统设置的「通知」中调整。")
                }
                Text("通知仅包含签名次数。关闭通知不会跳过授权确认。")
                    .font(.callout).foregroundStyle(.secondary)
            }
            Section("OpenSSH") {
                Text("IdentityAgent " + URL.socketPath).font(.system(.body, design: .monospaced)).textSelection(.enabled)
            }
        }.formStyle(.grouped)
        .task { await runtime.notifier.refreshPermission() }
    }
}

private struct ClientInstructions: View {
    let configuration: ClientConfiguration
    @State private var host = ""
    @State private var copied: String?

    var body: some View {
        Section("连接与签名") {
            DisclosureGroup("SSH 登录") {
                TextField("主机名或已有别名", text: $host, prompt: Text("server.example.com"))
                    .textFieldStyle(.roundedBorder)
                Text("将配置放入 ~/.ssh/config 对应主机段，置于通用规则之前。")
                    .font(.callout).foregroundStyle(.secondary)
                if let snippet = configuration.ssh(host: host) {
                    command(snippet, title: "复制 SSH 配置")
                } else if !host.isEmpty {
                    Text("请输入单个主机名、IP 地址或别名，不要包含通配符或用户名。").foregroundStyle(.orange)
                }
            }
            DisclosureGroup("Git 提交签名") {
                Text("先在当前终端设置 Agent。再进入目标仓库，执行本地配置命令。")
                    .font(.callout).foregroundStyle(.secondary)
                command(configuration.agentEnvironment, title: "复制终端环境变量")
                command(configuration.git, title: "复制仓库配置")
            }
        }
    }

    private func command(_ value: String, title: String) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(value).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
            Button(copied == value ? "已复制" : title) {
                NSPasteboard.general.clearContents()
                if NSPasteboard.general.setString(value, forType: .string) { copied = value }
            }
        }
    }
}

private extension DeviceMode {
    var title: String {
        switch self {
        case .password: "每次使用密钥库主密码"
        case .userPresence: "Secure Enclave · 生物识别或系统密码"
        case .currentBiometrics: "Secure Enclave · 仅当前生物识别"
        }
    }
}

private enum VaultAction: Identifiable {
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

private struct VaultEditor: View {
    let action: VaultAction
    let vault: VaultStore
    let finished: (String) -> Void
    @Environment(\.dismiss) private var dismiss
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
        VStack(alignment: .leading, spacing: 14) {
            Text(action.title).font(.title2.bold())
            if let revealed {
                ScrollView { Text(revealed).frame(maxWidth: .infinity, alignment: .leading) }.frame(height: 150)
                Text("关闭后将清除显示内容。").foregroundStyle(.secondary)
            } else {
                inputs.disabled(task != nil)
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
                if let error { Text(error).foregroundStyle(.red) }
            }
            HStack {
                if task != nil { ProgressView().controlSize(.small) }
                Spacer()
                Button(revealed == nil ? "取消" : "关闭") { task?.cancel(); dismiss() }
                    .keyboardShortcut(.cancelAction)
                if revealed == nil {
                    Button(submitLabel) { task = Task { await submit() } }
                        .buttonStyle(.borderedProminent)
                        .disabled(task != nil || requiresSelection || (needsPassword && password.isEmpty))
                }
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding(24).frame(width: 520)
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
                Text("只接受 KCSSHAgent 加密备份。验证文件和密钥指纹不会写入密钥库。")
                SecureField("文件的备份密码", text: $newPassword)
            }
        case .retryDeletions:
            Text("只清理已通过删除标记和密钥摘要校验的记录，会同步到其他设备。")
        case .initialize, .change:
            Text("至少 12 个字符。请使用唯一长密码并独立保管。若失去所有解锁方式，将无法恢复。")
            SecureField("新主密码", text: $newPassword)
            SecureField("再次输入新主密码", text: $confirm)
        case .remember:
            modePicker
            Text("生物识别设置变更后，可能需要使用主密码重新登记。")
        case .forget:
            Text("删除本机快速解锁凭据并撤销所有授权。保留其他设备和 iCloud 上的密钥。")
        case .create, .edit:
            if case .create = action {
                Picker("iCloud 钥匙串 · 加密同步", selection: $algorithm) {
                    ForEach(VaultAlgorithm.allCases, id: \.self) { Text($0.name).tag($0) }
                }
            }
            TextField("名称", text: $name)
            TextField("明文备注（可选）", text: $note, axis: .vertical).lineLimit(3...5)
            Text("密钥库锁定时仍可见，敏感信息请填入秘密备注。每类备注最多 1024 字节。")
                .font(.callout).foregroundStyle(.secondary)
            if case .edit = action {
                Toggle("替换秘密备注，留空将清除原备注", isOn: $replaceNote)
            } else {
                Text("秘密备注（可选）").font(.headline)
            }
            if replaceNote || isCreation {
                TextField("单独加密保存", text: $secretNote, axis: .vertical).lineLimit(3...5).privacySensitive()
            }
        case .enable(let entries):
            Text("请在可信设备上逐一核对指纹。输入一次主密码或完成本机验证即可启用所选密钥。")
            ScrollView {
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
            }.frame(height: CGFloat(min(entries.count, 4)) * 62)
        case .disable(let entry), .reveal(let entry), .delete(let entry):
            Text(entry.secret.name).font(.headline)
            Text(entry.secret.fingerprint).font(.system(.body, design: .monospaced))
            if case .delete = action {
                Text("同步后所有设备都将停用该密钥。此操作无法撤销，也不会移除服务器上的公钥。").foregroundStyle(.red)
            }
        }
    }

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
                finished("已保存加密备份。请将文件与备份密码分开保管。")
                dismiss()
            case nil:
                if case .restore = action { finished("已恢复。请核对指纹后启用密钥，原有授权不会随备份恢复。") }
                else { finished("已在本机完成操作。同步时间取决于 iCloud。") }
                dismiss()
            }
        } catch {
            switch action {
            case .disable, .forget:
                finished("未能完成本机停用操作，请刷新并重试。")
            default:
                self.error = error.localizedDescription
            }
        }
    }
}
