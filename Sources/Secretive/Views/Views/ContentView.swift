import SwiftUI
import VaultKit
import SecretAgentKit
import CertificateKit

enum WorkspacePage: Hashable {
    case library, key(String), hardware, authorization, activity, integrations, settings, about

    var title: String {
        switch self {
        case .library, .key: "iCloud 钥匙串"
        case .hardware: "本机与智能卡"
        case .authorization: "应用授权"
        case .activity: "最近活动"
        case .integrations: "连接配置"
        case .settings: "本机设置"
        case .about: "关于 KCSSH"
        }
    }
}

@Observable @MainActor
final class WorkspaceNavigation {
    enum Editor {
        case vault(VaultAction), rule(AuthorizationRule), hardware(HardwareEditor)
    }

    var page = WorkspacePage.library {
        didSet { if page != oldValue { status = nil } }
    }
    var editor: Editor? {
        didSet { if editor != nil { editID = UUID() } }
    }
    private(set) var editID = UUID()
    var status: String?
    var choosingBackup = false
    var hardwareSelection: HardwareSelection?
    var search = ""

    func abandonEdit() {
        editID = UUID()
        editor = nil
        status = nil
        choosingBackup = false
        search = ""
    }

    func reset() {
        abandonEdit()
        hardwareSelection = nil
        page = .library
    }

    func invalidateVaultEditor() {
        // A successful change can invalidate the vault before perform() returns.
        // Remove the sensitive form now, but allow that operation to report its result.
        if case .vault = editor { editor = nil }
        choosingBackup = false
    }

    func finishEdit(_ ticket: UUID, message: String?, created: String? = nil) {
        guard ticket == editID else { return }
        editID = UUID()
        editor = nil
        if let created {
            search = ""
            page = .key(created)
        }
        status = message
    }

    func create(in vault: VaultStore) {
        guard editor == nil, vault.lastError == nil else { return }
        if vault.snapshot.hasHeader {
            editor = .vault(.create)
        } else if page == .library {
            editor = .vault(.initialize)
        } else {
            page = .library
        }
    }

    func reconcile(_ entries: [VaultEntry]) {
        switch page {
        case .key(let id) where entries.contains(where: { $0.id == id }): return
        case .key, .library:
            page = entries.first.map { .key($0.id) } ?? .library
        default: return
        }
    }
}

struct WorkspaceSidebar: View {
    let runtime: Runtime
    @Bindable var navigation: WorkspaceNavigation

    private var entries: [VaultEntry] {
        runtime.vault.lastError == nil ? runtime.vault.snapshot.entries : []
    }

    private var filtered: [VaultEntry] {
        let query = navigation.search.trimmingCharacters(in: .whitespacesAndNewlines)
        return entries.filter {
            query.isEmpty || $0.secret.name.localizedCaseInsensitiveContains(query) ||
                $0.secret.fingerprint.localizedCaseInsensitiveContains(query)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
                TextField("搜索密钥", text: $navigation.search)
                    .textFieldStyle(.plain)
                    .onSubmit { if let first = filtered.first { navigation.page = .key(first.id) } }
                if !navigation.search.isEmpty {
                    Button("清空", systemImage: "xmark.circle.fill") { navigation.search = "" }
                        .buttonStyle(.plain).foregroundStyle(.secondary).labelStyle(.iconOnly)
                }
            }
            .padding(8)
            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 9))
            .padding(.horizontal, 13).padding(.top, 6).padding(.bottom, 8)
            List(selection: $navigation.page) {
                Section {
                    if entries.isEmpty {
                        let title = runtime.vault.snapshot.hasHeader ? "我的密钥" : "设置密钥库"
                        Label(runtime.vault.lastError != nil ? "密钥库" : title, systemImage: "lock.icloud")
                            .tag(WorkspacePage.library)
                    } else if filtered.isEmpty {
                        Text("未找到密钥").foregroundStyle(.secondary).selectionDisabled()
                    } else {
                        ForEach(filtered) { entry in
                            Label(entry.secret.name, systemImage: entry.enabled ? "key" : "key.slash")
                                .lineLimit(1).truncationMode(.middle)
                                .help(entry.secret.name + " · " + entry.secret.fingerprint)
                                .tag(WorkspacePage.key(entry.id))
                        }
                    }
                } header: {
                    HStack {
                        Text("iCloud 钥匙串")
                        Spacer()
                        Text("\(entries.count)").monospacedDigit().padding(.trailing, 12)
                    }
                }
                Section("管理") {
                    item(.hardware, "cpu")
                    Label("应用授权", systemImage: "checkmark.shield")
                        .badge(runtime.handler.grants.count)
                        .tag(WorkspacePage.authorization)
                    item(.activity, "clock.arrow.circlepath")
                    item(.integrations, "terminal")
                    item(.settings, "slider.horizontal.3")
                }
            }
            .listStyle(.sidebar)
            .environment(\.defaultMinListRowHeight, 34)
            Divider().padding(.horizontal, 14)
            Button { navigation.page = .about } label: {
                HStack(spacing: 8) {
                    Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 42, height: 42)
                    VStack(alignment: .leading, spacing: 3) {
                        Text(verbatim: "KCSSH").font(.headline)
                        HStack(spacing: 5) {
                            Circle().fill(runtime.startupError == nil ? Color.green : .red).frame(width: 7, height: 7)
                            Text(runtime.startupError == nil ? "Agent 正在运行" : "Agent 启动失败")
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).padding(14).help("关于 KCSSH")
        }
        .navigationSplitViewColumnWidth(min: 200, ideal: 228, max: 320)
    }

    private func item(_ page: WorkspacePage, _ symbol: String) -> some View {
        Label(page.title, systemImage: symbol).tag(page)
    }
}

struct WorkspaceForm<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        Form { content() }
            .formStyle(.grouped)
            .frame(maxWidth: 850)
            .frame(maxWidth: .infinity)
            .background(Color(nsColor: .windowBackgroundColor))
    }
}

struct WorkspaceHeading: View {
    let icon: String
    let title: String
    let subtitle: String
    var enabled: Bool?

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: icon).font(.system(size: 25, weight: .medium))
                .foregroundStyle(Color.accentColor)
                .frame(width: 52, height: 52)
                .background(Color.accentColor.opacity(0.11), in: RoundedRectangle(cornerRadius: 15))
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text(title).font(.system(size: 22, weight: .bold))
                    .lineLimit(2).truncationMode(.middle).help(title)
                HStack(spacing: 6) {
                    Text(subtitle)
                    if let enabled {
                        Text("·")
                        Circle().fill(enabled ? Color.green : .orange).frame(width: 7, height: 7)
                        Text(enabled ? "本机已启用" : "待验证或已停用")
                    }
                }
                .font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}
