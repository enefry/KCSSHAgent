import SwiftUI
import SecretKit
import UniformTypeIdentifiers
import Common
import VaultKit
import SSHClient
import SecretAgentKit
import CertificateKit
import SharedXPCServices

struct VaultWindow: View {
    let runtime: Runtime
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var vault: VaultStore { runtime.vault }

    var body: some View {
        @Bindable var navigation = navigation
        return NavigationSplitView {
            WorkspaceSidebar(runtime: runtime, navigation: navigation)
                .disabled(!runtime.canNavigate)
                .privacySensitive()
        } detail: {
            VStack(spacing: 0) {
                if navigation.editor == nil { notices }
                // Center compact pages in the space between the notices and status.
                detail
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                if let message = vault.enrollmentWarning ?? navigation.status {
                    Text(message).font(.callout).foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 24).padding(.bottom, 10)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle(navigation.page.title)
            .toolbar { toolbar }
        }
        .navigationSplitViewStyle(.balanced)
        .frame(minWidth: 820, minHeight: 540)
        .onChange(of: vault.snapshot.entries, initial: true) { _, entries in
            navigation.reconcile(entries)
        }
        .fileImporter(isPresented: $navigation.choosingBackup, allowedContentTypes: [.data]) { selection in
            guard runtime.canNavigate else { return }
            do {
                let url = try selection.get()
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                navigation.editor = .vault(.restore(try KeyBackup(reading: url)))
            } catch { navigation.status = error.localizedDescription }
        }
        .dropDestination(for: URL.self) { items, _ in
            guard runtime.canNavigate, let url = items.first, url.pathExtension == "pub" else { return false }
            Task { await importCertificate(url) }
            return true
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button("SSH", systemImage: "terminal") { runtime.showTerminal() }
                .labelStyle(.titleAndIcon)
            Button(.workspaceRefresh, systemImage: "arrow.clockwise") {
                Task { await runtime.refresh(); navigation.status = nil }
            }
            .keyboardShortcut("r").help(String(appLocalized: .workspaceRefresh)).disabled(!runtime.canNavigate)
            Button(.menuLock, systemImage: "lock") {
                runtime.lock()
                navigation.status = String(appLocalized: .workspaceCleared)
            }
            .keyboardShortcut("l").help(String(appLocalized: .workspaceLockHelp))
        }
        ToolbarItem(placement: .primaryAction) {
            let title = navigation.page == .hardware ? String(appLocalized: .menuNewKey) : runtime.creationTitle
            Button(title, systemImage: "plus") { runtime.createKey() }
                .accessibilityLabel(runtime.creationTitle)
                .labelStyle(.titleAndIcon).buttonStyle(.borderedProminent)
                .disabled(!runtime.canCreateKey)
                .help(runtime.creationTitle + " (⌘N)")
        }
    }

    @ViewBuilder private var notices: some View {
        if let error = runtime.startupError { Text(error).foregroundStyle(.red).padding(8) }
        if let error = runtime.publicationError { Text(error).foregroundStyle(.orange).padding(8) }
        if vault.snapshot.pendingDeletions > 0 {
            HStack {
                Text(.workspaceDeletions(count: vault.snapshot.pendingDeletions))
                Button(.workspaceRetryCleanup) { navigation.editor = .vault(.retryDeletions) }
            }.padding(8)
        }
        if runtime.handler.policyUnavailable, navigation.page != .authorization, navigation.page != .about {
            HStack(spacing: 10) {
                Label {
                    Text(.workspacePolicyWarning)
                } icon: {
                    Image(systemName: "exclamationmark.shield").foregroundStyle(.orange)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Button(.workspaceShowPolicy) { navigation.page = .authorization }
                    .fixedSize()
            }
            .padding(.horizontal, 20).padding(.vertical, 8).background(.orange.opacity(0.09))
        }
    }

    @ViewBuilder private var detail: some View {
        let ticket = navigation.editID
        switch navigation.editor {
        case .batchBackup:
            BatchBackupView(vault: vault) {
                navigation.finishEdit(ticket, message: nil)
            }.id(ticket)
        case .verifyPassword:
            VaultPasswordCheck(vault: vault) {
                navigation.finishEdit(ticket, message: nil)
            }.id(ticket)
        case .vault(let action):
            VaultEditor(action: action, vault: vault) { message, created in
                navigation.finishEdit(ticket, message: message, created: created)
            } dismiss: {
                navigation.finishEdit(ticket, message: nil)
            }
            .id(ticket)
        case .rule(let rule):
            ManagedRuleEditor(runtime: runtime, draft: rule) {
                if ticket == navigation.editID { navigation.editor = nil }
            }
            .id(ticket)
        case .group(let change):
            GroupEditor(runtime: runtime, edit: change) {
                if ticket == navigation.editID { navigation.editor = nil }
            }.id(ticket)
        case .hardware(let editor):
            HardwareEditorView(editor: editor, runtime: runtime).id(ticket)
        case nil:
            page.id(navigation.page)
        }
    }

    @ViewBuilder private var page: some View {
        switch navigation.page {
        case .library:
            if vault.lastError == nil, !vault.snapshot.entries.isEmpty {
                KeyLibraryView(navigation: navigation, entries: vault.snapshot.entries)
            } else { SetupView(runtime: runtime) }
        case .key(let id):
            if vault.lastError == nil, let entry = vault.snapshot.entries.first(where: { $0.id == id }) {
                VStack(spacing: 0) {
                    Button(.sidebarKeys, systemImage: "chevron.backward") { navigation.page = .library }
                        .buttonStyle(.borderless)
                        .keyboardShortcut("[")
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(.horizontal, 24).padding(.top, 12)
                    KeyDetailView(runtime: runtime, entry: entry)
                }
            } else { SetupView(runtime: runtime) }
        case .hardware: StoreListView(runtime: runtime)
        case .authorization: AuthorizationView(runtime: runtime, activity: false)
        case .activity: AuthorizationView(runtime: runtime, activity: true)
        case .settings: SettingsView(runtime: runtime)
        case .integrations: IntegrationsView(runtime: runtime)
        case .about: AboutViewContent()
        }
    }

    private func importCertificate(_ url: URL) async {
        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let parser = try await XPCCertificateParser()
            let data = try Data(contentsOf: url)
            let certificate = try await parser.parse(data: data)
            let wrapped = Certificate(openSSHCertificate: certificate, rawData: data)
            try runtime.certificates.save(certificate: wrapped)
            guard runtime.canNavigate else { return }
            navigation.hardwareSelection = .certificate(wrapped.id)
            navigation.page = .hardware
        } catch { navigation.status = String(appLocalized: .workspaceImportError) }
    }
}
