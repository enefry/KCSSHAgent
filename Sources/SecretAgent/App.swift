import AppKit
import SwiftUI
import SecretKit
import SecureEnclaveSecretKit
import SmartCardSecretKit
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
            Button(.menuLock) { runtime.lock() }
            Divider()
            ForEach(Array(runtime.handler.grants.values)) { grant in
                Button(.menuRevoke(app: grant.rule.app, key: grant.rule.key)) { runtime.handler.revoke(grant.rule.scope) }
            }
            Text(runtime.handler.policyUnavailable ? String(localized: .menuSetup) : String(localized: .menuGrants(count: runtime.handler.grants.count)))
            Divider()
            Button(.menuQuit) { runtime.quit() }
        } label: {
            Image("MenuShield")
                .renderingMode(.template)
                .accessibilityLabel("KCSSH")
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
    private(set) var reviewingBatch = false
    private(set) var managementVisible = false
    var reviewing: Bool { prompt.reason != nil || (reviewingBatch && !handler.batchableRequests.isEmpty) }
    var canNavigate: Bool { !reviewing && navigation.editor == nil }
    let vault: VaultStore
    let handler: AuthenticationHandler
    let prompt = PasswordPrompt()
    let notifier = Notifier()
    let stores = SecretStoreList()
    var hardwareStores: [AnySecretStore] {
        // Only show the local Secure Enclave store in management and connection setup.
        // Smart cards remain registered with the signing agent.
        guard let local = stores.modifiableStore, local.isAvailable else { return [] }
        return [local]
    }
    let certificates: CertificateStore
    let publicFiles = PublicKeyFileStoreController(publicKeysURL: .publicKeyDirectory, certificatesURL: .certificatesDirectory)
    private var socket: SocketController?
    private var open: OpenWindowAction?
    private(set) var startupError: String?
    private(set) var publicationError: String?
    private var suspended = false

    init(vault: VaultStore = VaultStore(),
         handler: AuthenticationHandler = AuthenticationHandler(settingsStore: EnvironmentValues._settingsStore),
         certificates: CertificateStore = CertificateStore()) {
        self.vault = vault
        self.handler = handler
        self.certificates = certificates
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
        if suspended { resume() }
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

    func finishReview() {
        if handler.batchableRequests.isEmpty { reviewingBatch = false }
    }

    func workspaceClosed() {
        navigation.reset()
        if reviewingBatch && !handler.batchableRequests.isEmpty { handler.cancelPending() }
        reviewingBatch = false
        prompt.finish(nil)
        managementVisible = false
        NSApp.setActivationPolicy(.accessory)
    }

    func lock() {
        navigation.abandonEdit()
        handler.lock()
    }

    func quit() {
        lock()
        NSApp.terminate(nil)
    }

    private var consoleActive: Bool {
        guard let info = CGSessionCopyCurrentDictionary() as? [String: Any],
              info[kCGSessionOnConsoleKey as String] as? Bool == true,
              info[kCGSessionLoginDoneKey as String] as? Bool == true else { return false }
        return info["CGSSessionScreenIsLocked"] as? Bool != true
    }

    private var sessionActive: Bool { !suspended && consoleActive }

    func start(_ open: OpenWindowAction) {
        guard self.open == nil else { return }
        self.open = open
        stores.add(store: vault)
        stores.add(store: SecureEnclave.Store())
        stores.add(store: SmartCard.Store())
        handler.sessionActive = { [weak self] in self?.sessionActive == true }
        handler.onInvalidate = { [weak vault] in vault?.invalidate($0) }
        handler.onSuccess = { [weak notifier] rule, reused in notifier?.notify(rule, reused: reused) }
        vault.onInvalidated = { [weak handler] in handler?.lock() }
        vault.requestPassword = { [weak self] reason in
            guard let self else { throw CancellationError() }
            return try await prompt.ask(reason: reason) { [weak self] in self?.presentWorkspace() }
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
        handler.setPendingRequestHandler { [weak self] in
            guard let self, self.sessionActive else { throw CancellationError() }
            self.reviewingBatch = true
            self.presentWorkspace()
            if EnvironmentValues._settingsStore.showDockItemWithPendingRequestsScreen {
                NSApp.requestUserAttention(.criticalRequest)
            }
        }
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
                if !sessionActive {
                    if !suspended { suspend() }
                    continue
                }
                handler.expire()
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
            for await frame in session.messages {
                let request = try await parser.parse(data: frame)
                switch request {
                case .signRequest, .requestIdentities: await vault.reloadSecrets()
                default: break
                }
                await agent.handle(request: request, provenance: session.provenance, hosts: hosts,
                                   connected: session.connected, deliver: session.write)
            }
        } catch { return }
    }

    private func suspend() {
        suspended = true
        lock()
    }

    private func resume() {
        guard consoleActive else { return }
        let wasSuspended = suspended
        suspended = false
        if wasSuspended && handler.policyUnavailable { handler.retryPolicy() }
        Task {
            await vault.reloadSecrets()
            await notifier.refreshPermission()
        }
    }

    private func observeSession() {
        let workspace = NSWorkspace.shared.notificationCenter
        let system = DistributedNotificationCenter.default()
        for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
            _ = workspace.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.suspend() }
            }
        }
        for name in [NSWorkspace.didWakeNotification, NSWorkspace.sessionDidBecomeActiveNotification] {
            _ = workspace.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                MainActor.assumeIsolated { self?.resume() }
            }
        }
        _ = system.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.suspend() }
        }
        _ = system.addObserver(forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.resume() }
        }
        _ = system.addObserver(forName: .init(Bundle.agentBundleID + ".showVault"), object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.showVault() }
        }
        _ = NotificationCenter.default.addObserver(forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.resume() }
        }
    }
}

@MainActor @Observable final class PasswordPrompt {
    private(set) var reason: String?
    private var continuation: CheckedContinuation<String, any Error>?
    private(set) var id = UUID()

    func ask(reason: String, present: () -> Void) async throws -> String {
        // Independent scopes wait their turn for the password window, without sharing approvals.
        while continuation != nil { try await Task.sleep(for: .milliseconds(100)) }
        try Task.checkCancellation()
        let ticket = UUID()
        id = ticket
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
        if let password { pending?.resume(returning: password) }
        else { pending?.resume(throwing: CancellationError()) }
    }
}

struct PasswordPanel: View {
    let prompt: PasswordPrompt
    @State private var password = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(String(localized: .promptTitle), systemImage: "signature").font(.title2)
            Text(prompt.reason ?? "").fixedSize(horizontal: false, vertical: true)
            SecureField(String(localized: .vaultMasterPassword), text: $password).focused($focused).textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button(.editCancelButton) { prompt.finish(nil) }.keyboardShortcut(.cancelAction)
                Button(.promptApprove) { prompt.finish(password) }.keyboardShortcut(.defaultAction).disabled(password.isEmpty)
            }
        }
        .padding(24).frame(width: 460)
        .onAppear { focused = true }
        .onDisappear { password = "" }
    }
}
