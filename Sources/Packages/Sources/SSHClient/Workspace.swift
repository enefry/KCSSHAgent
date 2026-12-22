import SwiftUI
import SecretKit
import GhosttyTerminal

public struct SSHWorkspace: View {
    @Environment(\.scenePhase) private var phase
    @State private var servers = [Server]()
    // Keep the baseline fixed even when a scene refreshes while the editor is open.
    private struct Edit: Identifiable {
        let id = UUID()
        let original: Server?
        let openSSH: Bool
    }
    @State private var editing: Edit?
    @State private var editorPresented = false
    @State private var checkingPassword = false
    @State private var managingBackups = false
    @State private var columns = NavigationSplitViewVisibility.all
    @State private var compact = NavigationSplitViewColumn.sidebar
    @State private var message: String?
    @State private var deletion: Server?

    #if os(macOS)
    let session: SSHWindowSession
    private var keys: KeyProvider { session.keys }
    private var prompts: Prompts { session.prompts }
    private var store: ClientStore { session.store }

    init(session: SSHWindowSession) { self.session = session }
    #else
    @State private var tabs = [TerminalTab]()
    @State private var selected: UUID?
    @State private var prompts = Prompts()
    @State private var keys: KeyProvider
    private let store = ClientStore()

    public init() { _keys = State(initialValue: KeyProvider()) }
    #endif

    public var body: some View {
        NavigationSplitView(columnVisibility: $columns, preferredCompactColumn: $compact) {
            List {
                ForEach(servers) { server in
                    HStack {
                        Button {
                            open(server)
                        } label: {
                            HStack {
                                Image(systemName: server.authentication == .key ? "key" : "lock")
                                    .foregroundStyle(.tint).frame(width: 22)
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(server.title).font(.headline)
                                    Text(server.address).font(.caption).foregroundStyle(.secondary)
                                }.lineLimit(1)
                                Spacer()
                            }.contentShape(Rectangle())
                        }.buttonStyle(.plain)
                        Menu {
                            Button(tr("Connect")) { open(server) }
                            Button(tr("Enter password manually")) { open(server, manual: true) }
                            Button(tr("Edit")) { edit(server) }
                            #if os(macOS)
                            Button(tr("OpenSSH configuration")) { edit(server, openSSH: true) }
                            #endif
                            Button(tr("Delete"), role: .destructive) { deletion = server }
                        } label: { Image(systemName: "ellipsis.circle").padding(5) }
                        #if os(macOS)
                        .menuStyle(.borderlessButton)
                        #endif
                        .fixedSize()
                    }.padding(.vertical, 5)
                }
            }
            .overlay {
                if servers.isEmpty {
                    ContentUnavailableView {
                        Label(tr("Servers"), systemImage: "server.rack")
                    } actions: { addButton }
                }
            }
            .navigationTitle(tr("Servers"))
            #if os(iOS)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        LanguagePicker()
                    } label: {
                        Label(tr("Language"), systemImage: "globe")
                    }
                }
            }
            #endif
            .toolbar {
                Button { refresh() } label: { Label(tr("Refresh"), systemImage: "arrow.clockwise") }
                addButton
                #if os(iOS)
                Button { managingBackups = true } label: {
                    Label(BatchBackupView.title, systemImage: "lock.icloud")
                }
                Button { checkingPassword = true } label: {
                    Label(VaultPasswordCheck.title, systemImage: "lock.shield")
                }
                if !tabs.isEmpty {
                    Button { compact = .detail } label: { Label("SSH", systemImage: "terminal") }
                }
                #endif
            }
            #if os(macOS)
            .navigationSplitViewColumnWidth(min: 230, ideal: 280, max: 400)
            #endif
        } detail: {
            #if os(macOS)
            Group {
                if let tab = session.tab {
                    surface(tab).id(tab.id)
                } else {
                    emptyTerminal
                }
            }
            .navigationTitle(session.tab?.server.title ?? "SSH")
            .toolbar {
                ToolbarItem(placement: .navigation) {
                    Button {
                        columns = columns == .detailOnly ? .all : .detailOnly
                    } label: { Label(tr("Servers"), systemImage: "sidebar.left") }
                }
            }
            #else
            VStack(spacing: 0) {
                if tabs.isEmpty {
                    emptyTerminal
                } else {
                    tabBar
                    Divider()
                    ZStack {
                        ForEach(tabs) { tab in
                            surface(tab).opacity(tab.id == selected ? 1 : 0)
                                .allowsHitTesting(tab.id == selected)
                                .accessibilityHidden(tab.id != selected)
                        }
                    }
                }
            }
            .navigationTitle(tabs.first { $0.id == selected }?.server.title ?? "SSH")
            .navigationBarTitleDisplayMode(.inline)
            #endif
        }
        .onAppear { refresh() }
        #if os(macOS)
        .onChange(of: AppLanguage.shared.identifier) { session.updateStatus() }
        .onReceive(NotificationCenter.default.publisher(for: NSWindow.didBecomeKeyNotification)) { event in
            if event.object as? NSWindow === session.window { refresh() }
        }
        #endif
        .onChange(of: phase) { _, value in
            if value == .active {
                refresh()
                #if os(macOS)
                if let tab = session.tab, tab.connected { tab.refreshConnection() }
                #else
                for tab in tabs where tab.connected { tab.refreshConnection() }
                #endif
            }
            #if os(iOS)
            if value == .background {
                managingBackups = false
                checkingPassword = false
                prompts.cancelSecrets()
                keys.vault.lock()
            }
            #endif
        }
        .task {
            while !Task.isCancelled {
                do { try await Task.sleep(for: .seconds(20)) } catch { break }
                if phase == .active && editing == nil && prompts.requests.isEmpty && deletion == nil {
                    refresh()
                }
            }
        }
        .sheet(item: $editing, onDismiss: { editorPresented = false }) { edit in
            editor(edit)
        }
        #if os(iOS)
        .sheet(isPresented: $managingBackups) {
            BatchBackupView(vault: keys.vault) { managingBackups = false }
        }
        .sheet(isPresented: $checkingPassword) {
            VaultPasswordCheck(vault: keys.vault) { checkingPassword = false }
        }
        #endif
        .sheet(isPresented: Binding(get: {
            !managingBackups && !checkingPassword && !editorPresented && deletion == nil && message == nil && !prompts.requests.isEmpty
        }, set: { presented in
            if !presented, !managingBackups, !checkingPassword, !editorPresented, deletion == nil, message == nil,
               let current = prompts.requests.first {
                prompts.finish(current.id, nil)
            }
        })) {
            if let request = prompts.requests.first {
                PromptView(request: request, prompts: prompts).id(request.id)
            }
        }
        .confirmationDialog(tr("Delete server on all devices?"), isPresented: Binding(
            get: { deletion != nil }, set: { if !$0 { deletion = nil } }
        ), titleVisibility: .visible, presenting: deletion) { server in
            Button(tr("Delete"), role: .destructive) {
                do { try store.delete(server); refresh() } catch { message = error.localizedDescription }
            }
        }
        .alert("KCSSH", isPresented: Binding(get: { message != nil }, set: { if !$0 { message = nil } })) {
        } message: { Text(message ?? "") }
        .overlay {
            #if os(iOS)
            if phase != .active { Color.black.ignoresSafeArea().overlay(Image(systemName: "lock.fill").foregroundStyle(.white)) }
            #endif
        }
        .environment(\.locale, AppLanguage.shared.locale)
    }

    private var emptyTerminal: some View {
        ContentUnavailableView {
            Label("KCSSH", systemImage: "terminal")
        } description: { Text(tr("Select a server to connect.")) }
    }

    private var addButton: some View {
        Button { edit(nil) } label: { Label(tr("Add server"), systemImage: "plus") }
    }

    @ViewBuilder private func editor(_ edit: Edit) -> some View {
        #if os(macOS)
        if edit.openSSH, let server = edit.original {
            OpenSSHEditor(server: server, keys: keys, store: store, servers: servers, saved: refresh)
        } else {
            serverEditor(edit)
        }
        #else
        serverEditor(edit)
        #endif
    }

    private func serverEditor(_ edit: Edit) -> some View {
        ServerEditor(server: edit.original ?? Server(), original: edit.original, keys: keys, store: store, servers: servers) {
            editing = nil
            refresh()
        }
    }

    private func edit(_ server: Server?, openSSH: Bool = false) {
        editorPresented = true
        editing = Edit(original: server, openSSH: openSSH)
    }

    private func refresh() {
        do { servers = try store.servers() }
        catch { message = error.localizedDescription }
    }

    private func open(_ server: Server, manual: Bool = false, replacing: Bool = false) {
        let route: SSHRoute
        do { route = try store.route(to: server) }
        catch { message = error.localizedDescription; refresh(); return }
        #if os(macOS)
        session.connect(route, manual: manual, replacing: replacing)
        #else
        let tab = TerminalTab(server, manual: manual)
        tab.onRequestClose = { [weak tab] in if let tab { close(tab) } }
        tabs.append(tab)
        select(tab.id)
        tab.start(keys, prompts: prompts, store: store, route: route)
        #endif
    }

    #if os(iOS)
    private func select(_ id: UUID?) {
        selected = id
        for tab in tabs { tab.view.isSurfaceVisible = tab.id == id }
        if let tab = tabs.first(where: { $0.id == id }), tab.connected { tab.view.requestFocus() }
        compact = id == nil ? .sidebar : .detail
    }

    private func close(_ tab: TerminalTab) {
        tab.close()
        tabs.removeAll { $0.id == tab.id }
        if tab.id == selected { select(tabs.last?.id) }
    }

    private var tabBar: some View {
        ScrollViewReader { proxy in
            ScrollView(.horizontal, showsIndicators: false) {
                HStack(spacing: 5) {
                    ForEach(tabs) { tab in
                        HStack(spacing: 8) {
                            Button { select(tab.id) } label: {
                                HStack {
                                    Circle().fill(tab.connected ? Color.green : Color.secondary).frame(width: 7, height: 7)
                                    Text(tab.server.title).lineLimit(1).frame(maxWidth: 165)
                                }
                            }
                            Button { close(tab) } label: { Image(systemName: "xmark").padding(4) }
                                .accessibilityLabel(tr("Close"))
                        }
                        .buttonStyle(.plain).padding(.horizontal, 10).padding(.vertical, 6)
                        .background(Color.accentColor.opacity(selected == tab.id ? 0.17 : 0), in: RoundedRectangle(cornerRadius: 8))
                        .id(tab.id)
                    }
                }.padding(5)
            }
            .onChange(of: selected) { _, id in if let id { proxy.scrollTo(id) } }
        }
    }

    #endif

    private func surface(_ tab: TerminalTab) -> some View {
        VStack(spacing: 0) {
            if let reason = tab.error {
                VStack(spacing: 8) {
                    // A split view probes the minimum width during layout. An
                    // unbounded fixed-height message can then size both columns
                    // to thousands of points. Keep long details scrollable.
                    let details = Text(verbatim: reason).font(.callout).textSelection(.enabled)
                    ViewThatFits(in: .vertical) {
                        details.fixedSize(horizontal: false, vertical: true)
                        ScrollView { details.frame(maxWidth: .infinity) }
                    }
                    .frame(maxHeight: 160)
                    .fixedSize(horizontal: false, vertical: true)
                    if let server = servers.first(where: { $0.id == tab.server.id }) {
                        HStack {
                            Button(tr("Reconnect")) {
                                #if os(iOS)
                                close(tab)
                                #endif
                                open(server, manual: tab.manual, replacing: true)
                            }
                            Button(tr("Edit")) { edit(server) }
                        }
                    }
                }.padding(10)
            } else if !tab.connected {
                ProgressView(tab.server.address).padding(8)
            }
            TerminalSurfaceView(context: tab.view)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .allowsHitTesting(tab.connected || tab.error != nil)
        }
    }
}

struct JumpPicker: View {
    let target: UUID
    let servers: [Server]
    @Binding var jumpID: UUID?
    let custom: Bool

    var body: some View {
        Picker(tr("Jump server"), selection: $jumpID) {
            Text(custom ? "ProxyCommand / ProxyJump" : tr("Direct")).tag(nil as UUID?)
            if let jumpID, !servers.contains(where: { $0.id == jumpID && $0.id != target }) {
                Text(tr("Unavailable")).tag(Optional(jumpID))
            }
            ForEach(servers.filter { $0.id != target }) { jump in
                Text(verbatim: jump.name.isEmpty ? jump.address : jump.name + " · " + jump.address)
                    .tag(Optional(jump.id))
            }
        }
    }
}

private struct ServerEditor: View {
    @Environment(\.dismiss) private var dismiss
    @State var server: Server
    let original: Server?
    let keys: KeyProvider
    let store: ClientStore
    let servers: [Server]
    let saved: () -> Void
    @State private var customProxy = false
    @State private var identities = [Identity]()
    @State private var keyError: String?
    @State private var keyRefresh = 0
    @State private var loadingKeys = false
    @State private var localKey: String?
    @State private var password = ""
    @State private var forget = false
    @State private var confirmMove = false
    @State private var stored = false
    @State private var reset = false
    @State private var message: String?
    @State private var loaded = false
    @State private var port = ""

    var body: some View {
        NavigationStack {
            Form {
                Section(tr("Server")) {
                    TextField(tr("Name"), text: $server.name)
                    TextField(tr("Host"), text: $server.host)
                    TextField(tr("Port"), text: $port)
                    TextField(tr("Username"), text: $server.user)
                    JumpPicker(target: server.id, servers: servers, jumpID: $server.jumpID, custom: customProxy)
                }
                Section(tr("Authentication")) {
                    Picker(tr("Authentication"), selection: $server.authentication) {
                        Text(tr("Key")).tag(Server.Authentication.key)
                        Text(tr("Password")).tag(Server.Authentication.password)
                    }.pickerStyle(.segmented)
                    if server.authentication == .key {
                        keyPicker("Default key", binding: $server.key)
                        keyPicker("This device only", binding: $localKey)
                        if let selected = server.chosenKey(local: localKey) {
                            Text(selected).font(.caption.monospaced()).textSelection(.enabled)
                        }
                        HStack {
                            if let keyError { Text(keyError).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
                            Spacer()
                            if loadingKeys { ProgressView().controlSize(.small) }
                            Button { keyRefresh += 1 } label: {
                                Label(tr("Refresh"), systemImage: "arrow.clockwise")
                            }.disabled(loadingKeys)
                        }
                    } else {
                        SecureField(tr("Save password in iCloud Keychain"), text: $password)
                        if !stored {
                            Text(tr("Leave blank to enter when connecting.")).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if stored && password.isEmpty {
                        Toggle(tr("Remove saved password"), isOn: $forget)
                    }
                }
                if let original {
                    Button(tr("Reset trusted host key"), role: .destructive) { reset = true }
                        .confirmationDialog(tr("Verify the new fingerprint before reconnecting."), isPresented: $reset, titleVisibility: .visible) {
                            Button(tr("Reset trusted host key"), role: .destructive) {
                                do { try store.trust(original, key: nil) } catch { message = error.localizedDescription }
                            }
                        }
                }
                if let message { Text(message).foregroundStyle(.red) }
            }
            .formStyle(.grouped)
            .autocorrectionDisabled()
            .task(id: server.authentication == .key ? keyRefresh : nil) {
                guard server.authentication == .key else { return }
                loadingKeys = true
                keyError = nil
                defer { loadingKeys = false }
                do {
                    identities = try await keys.list()
                } catch {
                    guard !Task.isCancelled else { return }
                    identities = []
                    keyError = error.localizedDescription
                }
            }
            .onChange(of: server.authentication) { _, auth in
                if auth == .key { password = "" }
            }
            #if os(iOS)
            .textInputAutocapitalization(.never)
            #endif
            .navigationTitle(tr(original == nil ? "Add server" : "Edit"))
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button(tr("Cancel")) { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button(tr("Save")) { save() }
                        .disabled(!loaded)
                        .confirmationDialog(tr("Changing the host, port or username removes the previous saved password."),
                                            isPresented: $confirmMove, titleVisibility: .visible) {
                            Button(tr("Save"), role: .destructive) { save(confirmedMove: true) }
                            Button(tr("Cancel"), role: .cancel) {}
                        }
                }
            }
            .task {
                guard !loaded else { return }
                port = String(server.port)
                do {
                    customProxy = server.localProxyDigest != nil
                    #if os(macOS)
                    if let original, try store.openSSHOptions(for: original).hasProxy { customProxy = true }
                    #endif
                    localKey = try store.local(server)
                    stored = try store.hasPassword(server)
                    loaded = true
                } catch { message = error.localizedDescription }
            }
        }
        #if os(macOS)
        .frame(width: 510, height: 540)
        #endif
    }

    private func keyPicker(_ title: String, binding: Binding<String?>) -> some View {
        Picker(tr(title), selection: binding) {
            Text(tr(title == "Default key" ? "Select key" : "Use default")).tag(nil as String?)
            if let key = binding.wrappedValue, !identities.contains(where: { $0.id == key }) {
                Text(tr("Unavailable") + " · " + String(key.suffix(8))).tag(Optional(key))
            }
            ForEach(identities) { key in
                Text(key.name + " · " + String(key.id.suffix(8))).tag(Optional(key.id))
            }
        }
    }

    private func save(confirmedMove: Bool = false) {
        do {
            server.port = Int(port) ?? 0
            server.host = Server.normalizeHost(server.host)
            server.user = server.user.trimmingCharacters(in: .whitespacesAndNewlines)
            if server.authentication == .key && server.chosenKey(local: localKey) == nil { throw ClientError.unavailable }
            _ = try server.checked()
            if !confirmedMove, let original, original.credentialID != server.credentialID,
               try store.hasPassword(original) {
                confirmMove = true
                return
            }
            let effectivePassword = server.authentication == .password ? password : nil
            try store.save(server, original: original, localKey: localKey,
                           password: effectivePassword, forget: forget && (effectivePassword?.isEmpty ?? true))
            password = ""
            saved()
        } catch { message = error.localizedDescription }
    }
}
