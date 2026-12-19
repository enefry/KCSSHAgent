import SwiftUI
import UniformTypeIdentifiers
import Common
import VaultKit
import SecretAgentKit
import CertificateKit
import SharedXPCServices

struct VaultWindow: View {
    let runtime: Runtime
    @Environment(\.dismissWindow) private var dismiss
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var vault: VaultStore { runtime.vault }

    var body: some View {
        Group {
            if !runtime.managementVisible && runtime.reviewing {
                // A background request should not expose the library or require
                // opening a second window just to enter a password.
                review
                    .frame(minWidth: 500, idealWidth: 600, maxWidth: .infinity,
                           minHeight: 260, idealHeight: 390, maxHeight: .infinity)
                    .navigationTitle(String(localized: .workspaceRequests))
            } else {
                workspace
            }
        }
        .onChange(of: runtime.reviewing) { _, reviewing in
            guard !reviewing else { return }
            runtime.finishReview()
            if !runtime.managementVisible { dismiss(id: "vault") }
        }
    }

    private var workspace: some View {
        @Bindable var navigation = navigation
        return NavigationSplitView {
            WorkspaceSidebar(runtime: runtime, navigation: navigation)
                .disabled(!runtime.canNavigate)
                .privacySensitive()
        } detail: {
            ZStack {
                // Preserve an in-progress editor while handling a signing request.
                // The inactive controls cannot receive clicks, shortcuts or VoiceOver focus.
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
                .opacity(runtime.reviewing ? 0 : 1)
                .disabled(runtime.reviewing)
                .allowsHitTesting(!runtime.reviewing)
                .accessibilityHidden(runtime.reviewing)
                if runtime.reviewing { review }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle(runtime.reviewing ? String(localized: .workspaceRequests) : navigation.page.title)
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

    @ViewBuilder private var review: some View {
        if runtime.prompt.reason != nil {
            PasswordPanel(prompt: runtime.prompt).id(runtime.prompt.id)
        } else {
            PendingRequestsView(authenticationHandler: runtime.handler)
        }
    }

    @ToolbarContentBuilder private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .primaryAction) {
            Button(.workspaceRefresh, systemImage: "arrow.clockwise") {
                Task { await runtime.refresh(); navigation.status = nil }
            }
            .keyboardShortcut("r").help(String(localized: .workspaceRefresh)).disabled(!runtime.canNavigate)
            Button(.menuLock, systemImage: "lock") {
                runtime.lock()
                navigation.status = String(localized: .workspaceCleared)
            }
            .keyboardShortcut("l").help(String(localized: .workspaceLockHelp))
        }
        ToolbarItem(placement: .primaryAction) {
            let title = navigation.page == .hardware ? String(localized: .menuNewKey) : runtime.creationTitle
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
        case .vault(let action):
            VaultEditor(action: action, vault: vault) { message, created in
                navigation.finishEdit(ticket, message: message, created: created)
            } dismiss: {
                navigation.finishEdit(ticket, message: nil)
            }
            .id(ticket)
        case .rule(let rule):
            RuleEditor(handler: runtime.handler, rule: rule) {
                if ticket == navigation.editID { navigation.editor = nil }
            }
            .id(ticket)
        case .hardware(let editor):
            HardwareEditorView(editor: editor, runtime: runtime).id(ticket)
        case nil:
            page.id(navigation.page)
        }
    }

    @ViewBuilder private var page: some View {
        switch navigation.page {
        case .library: SetupView(runtime: runtime)
        case .key(let id):
            if vault.lastError == nil, let entry = vault.snapshot.entries.first(where: { $0.id == id }) {
                KeyDetailView(runtime: runtime, entry: entry)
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
        } catch { navigation.status = String(localized: .workspaceImportError) }
    }
}
