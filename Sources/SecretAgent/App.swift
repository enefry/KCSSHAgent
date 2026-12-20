import AppKit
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
struct SecretAgent: App {
    @State private var runtime = Runtime()
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismissWindow) private var dismissWindow

    var body: some Scene {
        MenuBarExtra {
            Button(.menuOpen) { runtime.showVault() }
            if runtime.handler.pendingGroupReviews > 0 {
                Button(String(localized: .manageChanges) + " (\(runtime.handler.pendingGroupReviews))") {
                    runtime.navigation.authorizationTab = .changes
                    runtime.showVault(.authorization)
                }.disabled(!runtime.canNavigate)
            }
            Button(.menuLock) { runtime.lock() }
            Divider()
            ForEach(runtime.handler.activeGrants) { grant in
                Button(.menuRevoke(app: grant.rule.app, key: grant.rule.key)) { runtime.handler.revoke(grant.rule.scope) }
            }
            Text(runtime.handler.policyUnavailable ? String(localized: .menuSetup) : String(localized: .menuGrants(count: runtime.handler.activeGrants.count)))
            Divider()
            Button(.menuQuit) { runtime.quit() }
        } label: {
            let count = runtime.handler.pendingGroupReviews
            Label {
                Text(count > 0 ? String(count) : "")
            } icon: {
                Image("MenuShield").renderingMode(.template)
            }
                .labelStyle(.titleAndIcon)
                .accessibilityLabel(count > 0 ? "KCSSH · " + String(localized: .manageChanges) + " \(count)" : "KCSSH")
                .task { runtime.start(openWindow) }
        }
        Window("KCSSH", id: "vault") {
            VaultWindow(runtime: runtime)
                .onDisappear { runtime.workspaceClosed() }
        }
        .defaultSize(width: 1000, height: 690)
        .defaultLaunchBehavior(.suppressed)
        .restorationBehavior(.disabled)
        .commands {
            CommandGroup(replacing: .newItem) {
                Button(runtime.creationTitle) { runtime.createKey() }
                    .keyboardShortcut("n")
                    .disabled(!runtime.canCreateKey)
            }
            CommandGroup(replacing: .appInfo) {
                Button(.aboutMenuBarTitle) { runtime.showVault(.about) }.disabled(!runtime.canNavigate)
            }
            CommandGroup(replacing: .appSettings) {
                Button(.menuSettings) { runtime.showVault(.settings) }
                    .keyboardShortcut(",").disabled(!runtime.canNavigate)
                Button(.workspaceIntegrations) { runtime.showVault(.integrations) }.disabled(!runtime.canNavigate)
            }
            CommandGroup(replacing: .help) {
                Link(String(localized: .menuHelp), destination: URL(string: "https://github.com/enefry/KCSSHAgent#readme")!)
            }
            CommandGroup(replacing: .appTermination) {
                Button(.menuClose) { dismissWindow(id: "vault") }.keyboardShortcut("q")
                Button(.menuQuit) { runtime.quit() }
            }
            SidebarCommands()
        }
    }
}

extension EnvironmentValues {
    @MainActor fileprivate static let _settingsStore = SettingsStore()
    @MainActor var settingsStore: SettingsStore { EnvironmentValues._settingsStore }
}

/// All management is local to this login item. A host activation carries no commands or secrets.
@MainActor @Observable final class Runtime {
    let navigation = WorkspaceNavigation()
    private let approvalWindow = ApprovalWindowController()
    private(set) var managementVisible = false
    var reviewing: Bool { prompt.reason != nil || !handler.approvals.panels.isEmpty }
    var canNavigate: Bool { navigation.editor == nil }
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
        handler.onLock = { [weak self] in
            self?.vault.lock()
            self?.navigation.invalidateVaultEditor()
            self?.prompt.finish(nil)
            self?.notifier.lock()
        }
    }

    var creationTitle: String {
        if navigation.page == .hardware { return String(localized: .menuHardwareKey) }
        if !vault.snapshot.hasHeader && vault.lastError == nil { return String(localized: .workspaceSetup) }
        return String(localized: .menuNewKey)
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

    func workspaceClosed() {
        navigation.reset()
        managementVisible = false
        updateActivation()
    }

    private func updateActivation() {
        guard open != nil else { return }
        let showDock = managementVisible || (approvalWindow.visible && EnvironmentValues._settingsStore.showDockItemWithPendingRequestsScreen)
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

    func start(_ open: OpenWindowAction) {
        guard self.open == nil else { return }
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
            DistributedNotificationCenter.default().postNotificationName(
                .init(Bundle.agentBundleID + ".workspaceReady"),
                object: String(ProcessInfo.processInfo.processIdentifier), userInfo: nil, deliverImmediately: true)
            if CommandLine.arguments.contains("--show-vault") { showVault() }
            do {
                let controller = try SocketController(path: URL.socketPath)
                socket = controller
                for await session in controller.sessions {
                    let task = Task { await self.run(session) }
                    session.onClose = { task.cancel() }
                }
            } catch {
                startupError = String(localized: .agentSocketFailure)
            }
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
            publicationError = String(localized: .agentPublishFailure)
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
                await agent.handle(request: request, provenance: session.provenance, hosts: hosts,
                                   received: received, connected: session.connected, deliver: session.write)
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
        _ = system.addObserver(forName: .init(Bundle.agentBundleID + ".showVault"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.showVault() }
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
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(String(localized: .promptTitle), systemImage: "signature").font(.title2)
            Text(prompt.reason ?? "").fixedSize(horizontal: false, vertical: true)
            SecureField(String(localized: .vaultMasterPassword), text: $password).focused($focused).textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button(.editCancelButton) { if prompt.id == ticket { prompt.finish(nil) } }.keyboardShortcut(.cancelAction)
                Button(.promptApprove) { if prompt.id == ticket { prompt.finish(password) } }.keyboardShortcut(.defaultAction).disabled(password.isEmpty)
            }
        }
        .padding(.vertical, 8).privacySensitive()
        .onAppear { focused = true }
        .onDisappear { password = "" }
    }
}
