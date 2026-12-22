import AppKit
import SSHClient
import SwiftUI
import SecretKit
import SecureEnclaveSecretKit
import SecretAgentKit
import VaultKit
import Common
import CertificateKit
import SettingsKit
import LocalAuthentication

#if !DEBUG || !KCSSH_SIGNED_CHECKS
@main
#endif
struct KCSSH: App {
    @NSApplicationDelegateAdaptor(KCSSHLifecycle.self) private var lifecycle
    private var runtime: Runtime { lifecycle.runtime }
    @Environment(\.openWindow) private var openWindow

    var body: some Scene {
        Window("KCSSH", id: "vault") {
            VaultWindow(runtime: runtime)
                .environment(\.locale, AppLanguage.shared.locale)
                .onDisappear { runtime.workspaceClosed() }
        }
        .defaultSize(width: 1000, height: 690)
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        .onChange(of: runtime.handler.pendingGroupReviews, initial: true) {
            lifecycle.configureMenu(openWindow: openWindow, pending: runtime.handler.pendingGroupReviews)
        }
        .onChange(of: AppLanguage.shared.identifier) {
            lifecycle.configureMenu(openWindow: openWindow, pending: runtime.handler.pendingGroupReviews)
        }
        .commands {
            CommandGroup(replacing: .newItem) {
                Button(runtime.creationTitle) { runtime.createKey() }
                    .keyboardShortcut("n")
                    .disabled(!runtime.canCreateKey)
                Button("SSH", systemImage: "plus.square.on.square") {
                    runtime.showTerminal(newTabInKeyWindow: true)
                }.keyboardShortcut("t")
            }
            CommandGroup(replacing: .appInfo) {
                Button(String(appLocalized: .aboutMenuBarTitle)) { runtime.showVault(.about) }.disabled(!runtime.canNavigate)
            }
            CommandGroup(replacing: .appSettings) {
                Button(String(appLocalized: .menuSettings)) { runtime.showVault(.settings) }
                    .keyboardShortcut(",").disabled(!runtime.canNavigate)
                Button(String(appLocalized: .workspaceIntegrations)) { runtime.showVault(.integrations) }.disabled(!runtime.canNavigate)
            }
            CommandGroup(replacing: .help) {
                Link(String(appLocalized: .menuHelp), destination: URL(string: "https://github.com/enefry/KCSSHAgent#readme")!)
            }
            CommandGroup(replacing: .appTermination) {
                Button(String(appLocalized: .menuClose)) { NSApp.keyWindow?.performClose(nil) }.keyboardShortcut("q")
                Button(String(appLocalized: .menuQuit)) { runtime.quit() }
            }
            SidebarCommands()
        }
    }
}

struct KCSSHMenu: View {
    let runtime: Runtime

    var body: some View {
        Button(.menuOpen) { runtime.showVault() }
        Button("SSH") { runtime.showTerminal() }
        if runtime.handler.pendingGroupReviews > 0 {
            Button(String(appLocalized: .manageChanges) + " (\(runtime.handler.pendingGroupReviews))") {
                runtime.navigation.authorizationTab = .changes
                runtime.showVault(.authorization)
            }.disabled(!runtime.canNavigate)
        }
        Button(.menuLock) { runtime.lock() }
        Divider()
        ForEach(runtime.handler.activeGrants) { grant in
            Button(.menuRevoke(app: grant.rule.app, key: grant.rule.key)) { runtime.handler.revoke(grant.rule.scope) }
        }
        Text(runtime.handler.policyUnavailable ? String(appLocalized: .menuSetup) : String(appLocalized: .menuGrants(count: runtime.handler.activeGrants.count)))
        Divider()
        Button(.menuQuit) { runtime.quit() }
    }
}

extension EnvironmentValues {
    @MainActor fileprivate static let _settingsStore = SettingsStore()
    @MainActor var settingsStore: SettingsStore { EnvironmentValues._settingsStore }
}

/// One runtime owns the vault, terminal and SSH Agent for the lifetime of KCSSH.
@MainActor @Observable final class Runtime {
    let navigation = WorkspaceNavigation()
    private let approvalWindow = ApprovalWindowController()
    private(set) var managementVisible = false
    var reviewing: Bool { prompt.reason != nil || !handler.approvals.panels.isEmpty }
    var canNavigate: Bool { navigation.editor == nil && navigation.activityEvent == nil }
    let vault: VaultStore
    let handler: AuthenticationHandler
    let prompt = PasswordPrompt()
    let notifier = Notifier()
    let stores = SecretStoreList()
    var hardwareStores: [AnySecretStore] {
        // Only show the local Secure Enclave store in management and connection setup.
        guard let local = stores.modifiableStore, local.isAvailable else { return [] }
        return [local]
    }
    let certificates: CertificateStore
    let publicFiles = PublicKeyFileStoreController(publicKeysURL: .publicKeyDirectory, certificatesURL: .certificatesDirectory)
    private var socket: SocketController?
    @ObservationIgnored private lazy var terminalWindows = SSHWindows(identities: { [weak self] in
        guard let self else { throw CancellationError() }
        return try await self.terminalIdentities()
    }, onLastClose: { [weak self] in self?.terminalClosed() })
    private var terminalVisible = false
    private var open: OpenWindowAction?
    private(set) var startupError: String?
    private(set) var publicationError: String?
    private var sleeping = false
    private var lockedScreen = false
    private var inactive = false
    private var recoveryID: UUID?

    init(vault: VaultStore = VaultStore(),
         handler: AuthenticationHandler = AuthenticationHandler(settingsStore: EnvironmentValues._settingsStore),
         certificates: CertificateStore = CertificateStore()) {
        self.vault = vault
        self.handler = handler
        self.certificates = certificates
        vault.onGroupSync = { [weak handler] changes in handler?.receiveGroups(changes) ?? false }
        vault.prepareVaultRetirement = { [weak handler] id in
            guard let handler else { throw VaultError.locked }
            return try handler.prepareVaultRetirement(id)
        }
        handler.onLock = { [weak self] in
            self?.vault.lock()
            self?.navigation.invalidateVaultEditor()
            self?.prompt.finish(nil)
            self?.notifier.lock()
        }
    }

    var creationTitle: String {
        if navigation.page == .hardware { return String(appLocalized: .menuHardwareKey) }
        if !vault.snapshot.hasHeader && vault.lastError == nil { return String(appLocalized: .workspaceSetup) }
        return String(appLocalized: .menuNewKey)
    }

    var canCreateKey: Bool {
        guard canNavigate else { return false }
        if navigation.page == .hardware { return stores.modifiableStore?.isAvailable == true }
        return vault.lastError == nil
    }

    func createKey() {
        guard canCreateKey else { return }
        if navigation.page == .hardware, let store = stores.modifiableStore {
            navigation.editor = .hardware(.create(store))
        } else {
            navigation.create(in: vault)
        }
    }

    func showVault(_ page: WorkspacePage? = nil) {
        reconcileSession()
        guard sessionActive else { return }
        if let page, canNavigate { navigation.page = page }
        managementVisible = true
        presentWorkspace()
    }

    private func presentWorkspace() {
        guard sessionActive else { return }
        if managementVisible || EnvironmentValues._settingsStore.showDockItemWithPendingRequestsScreen {
            NSApp.setActivationPolicy(.regular)
        }
        open?(id: "vault")
        NSApp.activate(ignoringOtherApps: true)
    }

    func showTerminal(newTabInKeyWindow: Bool = false) {
        reconcileSession()
        guard sessionActive else { return }
        terminalVisible = true
        updateActivation()
        terminalWindows.show(newTabInKeyWindow: newTabInKeyWindow)
        NSApp.activate(ignoringOtherApps: true)
    }

    func terminalClosed() {
        terminalVisible = false
        updateActivation()
    }

    func terminalIdentities() async throws -> Data {
        reconcileSession()
        guard sessionActive else { throw CancellationError() }
        let generation = handler.generation
        await vault.reloadSecrets()
        let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: handler)
        let keys = await agent.terminalIdentities()
        try Task.checkCancellation()
        guard generation == handler.generation, sessionActive else { throw CancellationError() }
        return keys
    }

    func workspaceClosed() {
        navigation.reset()
        managementVisible = false
        updateActivation()
    }

    private func updateActivation() {
        guard open != nil else { return }
        let showDock = terminalVisible || managementVisible || (approvalWindow.visible && EnvironmentValues._settingsStore.showDockItemWithPendingRequestsScreen)
        NSApp.setActivationPolicy(showDock ? .regular : .accessory)
    }

    private func updateApprovalWindow() {
        let queue = handler.approvals
        if let owner = prompt.owner, owner != queue.panels.first?.id { prompt.finish(nil) }
        let wasVisible = approvalWindow.visible
        approvalWindow.update(queue: queue, prompt: prompt, active: sessionActive) { [weak self] id in
            guard let self, let group = self.handler.catalog.groups.first(where: { $0.id == id }) else { return nil }
            return self.vault.groupNames[group.head]
        }
        if approvalWindow.visible != wasVisible {
            updateActivation()
            if approvalWindow.visible { NSApp.activate(ignoringOtherApps: true) }
        }
    }

    func lock() {
        navigation.abandonEdit()
        handler.lock()
    }

    func quit() {
        lock()
        NSApp.terminate(nil)
    }

    private enum Console { case active, locked, away, unknown }

    private var console: Console {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any],
              let onConsole = info[kCGSessionOnConsoleKey as String] as? Bool else { return .unknown }
        guard onConsole else { return .away }
        guard info[kCGSessionLoginDoneKey as String] as? Bool == true else { return .unknown }
        return info["CGSSessionScreenIsLocked"] as? Bool == true ? .locked : .active
    }

    private var consoleActive: Bool { !inactive && !lockedScreen && !sleeping && console == .active }
    private var sessionActive: Bool { consoleActive && !handler.isPaused }

    func start(_ open: OpenWindowAction, openedAtLogin: Bool) {
        guard self.open == nil else { return }
        // An upgrade can leave the previous login item running. Never unlink its live socket.
        if let id = Bundle.main.bundleIdentifier,
           NSRunningApplication.runningApplications(withBundleIdentifier: id).contains(where: {
               !$0.isTerminated && $0.processIdentifier != ProcessInfo.processInfo.processIdentifier
           }) {
            let alert = NSAlert()
            alert.messageText = String(appLocalized: .loginConflict)
            NSApp.activate(ignoringOtherApps: true)
            alert.runModal()
            NSApp.terminate(nil)
            return
        }
        self.open = open
        stores.add(store: vault)
        let enclave = SecureEnclave.Store()
        enclave.onUnavailable = { [weak handler] missing in
            for key in missing { handler?.revokeKey(AnySecret(key)) }
        }
        enclave.onRemoved = { [weak handler] removed in
            for key in removed { handler?.revokeKey(AnySecret(key), removedHardware: true) }
        }
        stores.add(store: enclave)
        handler.sessionActive = { [weak self] in
            guard let self else { return false }
            switch self.console {
            case .locked, .unknown: self.handler.pause(.screen); return false
            case .away: self.leaveConsole(); return false
            case .active: return !self.inactive && !self.lockedScreen && !self.sleeping
            }
        }
        handler.requiresSaveAuthentication = { [weak vault] key in
            key.base is VaultSecret && vault?.snapshot.mode == .password
        }
        vault.onKeysRevoked = { [weak handler] removed in
            for key in removed { handler?.revokeKey(AnySecret(key)) }
        }
        handler.onInvalidate = { [weak vault] in vault?.invalidate($0) }
        handler.onSuccess = { [weak notifier] rule, reused in notifier?.notify(rule, reused: reused) }
        vault.onInvalidated = { [weak handler] in handler?.lock() }
        vault.requestPassword = { [weak self] reason in
            guard let self else { throw CancellationError() }
            guard let batch = handler.approvals.panels.first, batch.authenticating else { throw CancellationError() }
            return try await prompt.ask(reason: reason, owner: batch.id) { [weak self] in self?.updateApprovalWindow() }
        }
        handler.challenge = { [weak vault] secret, context, reason in
            guard let key = secret.base as? VaultSecret, let vault else { return nil }
            switch vault.snapshot.mode {
            case .password: return try await vault.preparePassword(for: key, context: context, reason: reason)
            case .currentBiometrics:
                return try await context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason)
            case .userPresence: return nil
            }
        }
        handler.approvals.onChange = { [weak self] in self?.updateApprovalWindow() }
        observeSession()
        Task { await notifier.refreshPermission() }
        Task {
            for await _ in NotificationCenter.default.notifications(named: .secretStoreReloaded) {
                refreshFiles()
            }
        }
        Task {
            for await _ in NotificationCenter.default.notifications(named: .certificateStoreReloaded) {
                try? publicFiles.generateCertificates(for: certificates.certificates, clear: true)
            }
        }
        Task {
            await refresh()
            try? publicFiles.generateCertificates(for: certificates.certificates, clear: true)
            do { try listen(at: URL.socketPath) }
            catch { startupError = String(appLocalized: .agentSocketFailure) }
            if !openedAtLogin { showVault() }
        }
        Task {
            var tick = 0
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                reconcileSession()
                handler.expire()
                guard sessionActive else { continue }
                tick += 1
                if tick % 15 == 0 { await vault.reloadSecrets() }
            }
        }
    }

    func refresh() async {
        await vault.reloadSecrets()
        refreshFiles()
    }

    private func refreshFiles() {
        guard vault.lastError == nil else { return }
        do {
            try publicFiles.generatePublicKeys(for: stores.allSecrets, clear: true)
            publicationError = nil
        } catch {
            publicationError = String(appLocalized: .agentPublishFailure)
        }
    }

    private func listen(at path: String) throws {
        let controller = try SocketController(path: path)
        socket = controller
        Task {
            for await session in controller.sessions {
                let task = Task { await self.run(session) }
                session.onClose = { task.cancel() }
            }
        }
    }

    private func run(_ session: SocketController.Session) async {
        defer { session.close() }
        let agent = Agent(storeList: stores, certificateStore: certificates, authenticationHandler: handler)
        do {
            let parser = try await XPCAgentInputParser()
            let hosts = try? await XPCHostsfileReader().read()
            for await frame in session.frames {
                let received = frame.received
                reconcileSession()
                guard sessionActive else { return }
                let generation = handler.generation
                let request = try await parser.parse(data: frame.data)
                guard generation == handler.generation, sessionActive else { return }
                switch request {
                case .signRequest, .requestIdentities: await vault.reloadSecrets()
                default: break
                }
                guard generation == handler.generation, sessionActive else { return }
                await agent.handle(request: request, session: session, hosts: hosts, received: received)
            }
        } catch { return }
    }

    private func leaveConsole() {
        recoveryID = nil
        guard !inactive else { return }
        inactive = true
        lock()
    }

    private func reconcileSession() {
        let state = console
        if state == .away { leaveConsole(); return }
        if sleeping { handler.pause(.sleep) }
        let screen = lockedScreen || state == .locked || state == .unknown
        if screen { handler.pause(.screen) }
        if !sleeping && screen { handler.resume(.sleep) }
        if sleeping && !screen { handler.resume(.screen) }
        guard consoleActive else { recoveryID = nil; return }
        guard handler.isPaused, recoveryID == nil else { return }
        let ticket = UUID()
        recoveryID = ticket
        Task {
            defer { if recoveryID == ticket { recoveryID = nil } }
            guard await vault.refreshForResume(), recoveryID == ticket, consoleActive else { return }
            await stores.modifiableStore?.reloadSecrets()
            guard recoveryID == ticket, consoleActive else { return }
            handler.resume(.sleep)
            handler.resume(.screen)
            await notifier.refreshPermission()
        }
    }

    private func observeSession() {
        let workspace = NSWorkspace.shared.notificationCenter
        let system = DistributedNotificationCenter.default()
        _ = workspace.addObserver(forName: NSWorkspace.willSleepNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.sleeping = true; self?.reconcileSession() }
        }
        _ = workspace.addObserver(forName: NSWorkspace.didWakeNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.sleeping = false; self?.reconcileSession() }
        }
        _ = workspace.addObserver(forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.leaveConsole() }
        }
        _ = workspace.addObserver(forName: NSWorkspace.sessionDidBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated {
                guard let self else { return }
                self.inactive = false
                self.lockedScreen = self.console == .locked
                self.handler.pause(.screen)
                self.reconcileSession()
            }
        }
        _ = system.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockedScreen = true; self?.reconcileSession() }
        }
        _ = system.addObserver(forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.lockedScreen = false; self?.reconcileSession() }
        }
        _ = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.reconcileSession() }
        }
    }
}

@MainActor @Observable final class PasswordPrompt {
    private(set) var reason: String?
    private var continuation: CheckedContinuation<String, any Error>?
    private(set) var id = UUID()

    private(set) var owner: UUID?

    func ask(reason: String, owner: UUID? = nil, present: () -> Void) async throws -> String {
        // Independent scopes wait their turn for the password window, without sharing approvals.
        while continuation != nil { try await Task.sleep(for: .milliseconds(100)) }
        try Task.checkCancellation()
        let ticket = UUID()
        id = ticket
        self.owner = owner
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                self.continuation = continuation
                self.reason = reason
                present()
            }
        } onCancel: {
            Task { @MainActor in if ticket == self.id { self.finish(nil) } }
        }
    }

    func finish(_ password: String?) {
        let pending = continuation
        continuation = nil
        reason = nil
        owner = nil
        if let password { pending?.resume(returning: password) }
        else { pending?.resume(throwing: CancellationError()) }
    }
}

struct PasswordPanel: View {
    let prompt: PasswordPrompt
    let ticket: UUID
    @State private var password = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(String(appLocalized: .promptTitle), systemImage: "signature").font(.title2)
            Text(prompt.reason ?? "").fixedSize(horizontal: false, vertical: true)
            MasterPasswordField(String(appLocalized: .vaultMasterPassword), text: $password, autofocus: true).textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button(.editCancelButton) { if prompt.id == ticket { prompt.finish(nil) } }.keyboardShortcut(.cancelAction)
                Button(.promptApprove) { if prompt.id == ticket { prompt.finish(password) } }.keyboardShortcut(.defaultAction).disabled(password.isEmpty)
            }
        }
        .padding(.vertical, 8).privacySensitive()
        .onDisappear { password = "" }
    }
}
