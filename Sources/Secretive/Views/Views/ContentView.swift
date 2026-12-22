import SwiftUI
import VaultKit
import SecretKit
import SecretAgentKit
import CertificateKit

enum WorkspacePage: Hashable {
    case library, key(String), hardware, authorization, activity, integrations, settings, about

    var title: String {
        switch self {
        case .library, .key: String(appLocalized: .workspaceIcloud)
        case .hardware: String(appLocalized: .workspaceHardware)
        case .authorization: String(appLocalized: .workspaceAuthorization)
        case .activity: String(appLocalized: .workspaceActivity)
        case .integrations: String(appLocalized: .workspaceIntegrations)
        case .settings: String(appLocalized: .workspaceSettings)
        case .about: String(appLocalized: .aboutMenuBarTitle)
        }
    }
}

@Observable @MainActor
final class WorkspaceNavigation {
    enum Editor {
        case vault(VaultAction), verifyPassword, batchBackup, rule(PolicyDraft), hardware(HardwareEditor), group(GroupEdit)
    }

    var page = WorkspacePage.library {
        didSet {
            if page != oldValue { status = nil }
            if case .key(let id) = page { librarySelection = id }
        }
    }
    // Key details belong to the library, not to individual sidebar destinations.
    var sidebarPage: WorkspacePage {
        get {
            if case .key = page { return .library }
            return page
        }
        set { page = newValue }
    }
    var editor: Editor? {
        didSet { if editor != nil { editID = UUID() } }
    }
    private(set) var editID = UUID()
    var status: String?
    var choosingBackup = false
    var hardwareSelection: HardwareSelection?
    var librarySelection: String?
    var search = ""
    var activityEvent: AuthenticationHandler.Event?
    var authorizationTab = AuthorizationTab.application
    var authorizationKey: PolicyKey?
    var authorizationApp: SigningIdentity?

    func showAuthorizations(_ key: PolicyKey) {
        authorizationKey = key
        authorizationTab = .key
        page = .authorization
    }

    func abandonEdit() {
        activityEvent = nil
        editID = UUID()
        editor = nil
        status = nil
        choosingBackup = false
        search = ""
    }

    func reset() {
        abandonEdit()
        librarySelection = nil
        hardwareSelection = nil
        authorizationKey = nil
        authorizationApp = nil
        authorizationTab = .application
        page = .library
    }

    func invalidateVaultEditor() {
        activityEvent = nil
        // A successful change can invalidate the vault before perform() returns.
        // Remove the sensitive form now, but allow that operation to report its result.
        if case .vault = editor { editor = nil }
        if case .batchBackup = editor { abandonEdit() }
        if case .verifyPassword = editor { abandonEdit() }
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
        if let librarySelection, !entries.contains(where: { $0.id == librarySelection }) {
            self.librarySelection = nil
        }
        if case .key(let id) = page, !entries.contains(where: { $0.id == id }) {
            page = .library
        }
    }
}

struct WorkspaceSidebar: View {
    let runtime: Runtime
    @Bindable var navigation: WorkspaceNavigation

    var body: some View {
        VStack(spacing: 0) {
            List(selection: $navigation.sidebarPage) {
                Section(.sidebarKeys) {
                    sidebarLabel(WorkspacePage.library.title, "lock.icloud")
                        .badge(runtime.vault.lastError == nil ? runtime.vault.snapshot.entries.count : 0)
                        .tag(WorkspacePage.library)
                    item(.hardware, "cpu")
                }
                Section(.sidebarManage) {
                    // On macOS a badge outside the tag makes this sidebar row unselectable.
                    sidebarLabel(WorkspacePage.authorization.title, "checkmark.shield")
                        .badge(runtime.handler.pendingGroupReviews)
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
                            Text(runtime.startupError == nil ? String(appLocalized: .sidebarRunning) : String(appLocalized: .sidebarFailed))
                                .font(.callout).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain).padding(14).help(String(appLocalized: .aboutMenuBarTitle))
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
                        Text(enabled ? String(appLocalized: .keyEnabled) : String(appLocalized: .keyDisabled))
                    }
                }
                .font(.callout).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
        }
    }
}
