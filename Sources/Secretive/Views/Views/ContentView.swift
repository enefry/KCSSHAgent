import SwiftUI
import VaultKit
import SecretKit
import SecretAgentKit
import CertificateKit

enum WorkspacePage: Hashable {
    case library, key(String), hardware, authorization, activity, integrations, settings, about

    var title: String {
        switch self {
        case .library, .key: String(localized: .workspaceIcloud)
        case .hardware: String(localized: .workspaceHardware)
        case .authorization: String(localized: .workspaceAuthorization)
        case .activity: String(localized: .workspaceActivity)
        case .integrations: String(localized: .workspaceIntegrations)
        case .settings: String(localized: .workspaceSettings)
        case .about: String(localized: .aboutMenuBarTitle)
        }
    }
}

@Observable @MainActor
final class WorkspaceNavigation {
    enum Editor {
        case vault(VaultAction), rule(PolicyDraft), hardware(HardwareEditor), group(GroupEdit)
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
    var authorizationTab = AuthorizationTab.application
    var authorizationKey: PolicyKey?
    var authorizationApp: SigningIdentity?

    func showAuthorizations(_ key: PolicyKey) {
        authorizationKey = key
        authorizationTab = .key
        page = .authorization
    }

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
        authorizationKey = nil
        authorizationApp = nil
        authorizationTab = .application
        page = .library
    }

    func invalidateVaultEditor() {
        // A successful change can invalidate the vault before perform() returns.
        // Remove the sensitive form now, but allow that operation to report its result.
        if case .vault = editor { editor = nil }
        if case .group = editor { abandonEdit() }
        if case .rule = editor { abandonEdit() }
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
                TextField(String(localized: .sidebarSearch), text: $navigation.search)
                    .textFieldStyle(.plain)
                    .onSubmit { if let first = filtered.first { navigation.page = .key(first.id) } }
                if !navigation.search.isEmpty {
                    Button(.sidebarClear, systemImage: "xmark.circle.fill") { navigation.search = "" }
                        .buttonStyle(.plain).foregroundStyle(.secondary).labelStyle(.iconOnly)
                }
            }
            .padding(8)
            .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 9))
            .padding(.horizontal, 13).padding(.top, 6).padding(.bottom, 8)
            List(selection: $navigation.page) {
                Section {
                    if entries.isEmpty {
                        let title = runtime.vault.snapshot.hasHeader ? String(localized: .sidebarKeys) : String(localized: .workspaceSetup)
                        sidebarLabel(runtime.vault.lastError != nil ? String(localized: .sidebarVault) : title, "lock.icloud")
                            .tag(WorkspacePage.library)
                    } else if filtered.isEmpty {
                        Text(.sidebarEmpty).foregroundStyle(.secondary).selectionDisabled()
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
                        Text(.workspaceIcloud)
                        Spacer()
                        Text("\(entries.count)").monospacedDigit().padding(.trailing, 12)
                    }
                }
                Section(.sidebarManage) {
                    item(.hardware, "cpu")
                    item(.authorization, "checkmark.shield")
                        .badge(runtime.handler.pendingGroupReviews)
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
                            Text(runtime.startupError == nil ? String(localized: .sidebarRunning) : String(localized: .sidebarFailed))
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).padding(14).help(String(localized: .aboutMenuBarTitle))
        }
        .navigationSplitViewColumnWidth(min: 200, ideal: 228, max: 320)
    }

    private func item(_ page: WorkspacePage, _ symbol: String) -> some View {
        sidebarLabel(page.title, symbol).tag(page)
    }

    private func sidebarLabel(_ title: String, _ symbol: String) -> some View {
        Label {
            Text(title).lineLimit(2).fixedSize(horizontal: false, vertical: true)
        } icon: {
            Image(systemName: symbol)
        }
        .help(title)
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
                        Text(enabled ? String(localized: .keyEnabled) : String(localized: .keyDisabled))
                    }
                }
                .font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}
