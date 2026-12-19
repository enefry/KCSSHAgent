import AppKit
import Common
import ServiceManagement

/// The host owns login-item registration. The Agent owns the single workspace,
/// even when opened from Finder. No vault data crosses the launch boundary.
@main @MainActor
final class Secretive: NSObject, NSApplicationDelegate {
    static func main() {
        let app = NSApplication.shared
        let delegate = Secretive()
        app.delegate = delegate
        withExtendedLifetime(delegate) { app.run() }
    }

    private var agent: NSRunningApplication?
    private var opening = false
    private var confirming = false

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        // Keep the sandboxed launcher alive for the lifetime of the embedded
        // helper. Quitting during launch can terminate the helper on cold start.
        NSWorkspace.shared.notificationCenter.addObserver(
            self, selector: #selector(applicationEnded), name: NSWorkspace.didTerminateApplicationNotification, object: nil)
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(showLoginItemConfirmation), name: .init(Bundle.hostBundleID + ".showLoginItemConfirmation"),
            object: nil, suspensionBehavior: .deliverImmediately)
        DistributedNotificationCenter.default().addObserver(
            self, selector: #selector(agentReady), name: .init(Bundle.agentBundleID + ".workspaceReady"),
            object: nil, suspensionBehavior: .deliverImmediately)
        openWorkspace()
    }

    @objc private func agentReady(_ note: Notification) {
        // Sandboxed launches can omit arguments. Honor this readiness signal
        // only for the embedded process that the user just requested.
        guard let agent, !agent.isTerminated, note.object as? String == String(agent.processIdentifier) else { return }
        VaultLauncher.reveal()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag && !confirming { openWorkspace() }
        return false
    }

    private func openWorkspace() {
        guard !opening else { return }
        opening = true
        Task {
            defer { opening = false }
            do {
                agent = try await VaultLauncher.open()
                NSApp.setActivationPolicy(.accessory)
                VaultLauncher.reveal()
            } catch {
                NSApp.activate(ignoringOtherApps: true)
                NSAlert(error: error).runModal()
                NSApp.terminate(nil)
            }
        }
    }

    @objc private func applicationEnded(_ note: Notification) {
        guard let process = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication,
              process == agent else { return }
        NSApp.terminate(nil)
    }

    @objc private func showLoginItemConfirmation(_ note: Notification) {
        guard !confirming else { return }
        confirming = true
        Task {
            await manageLoginItem()
            confirming = false
        }
    }

    // A presentation notification can only show this confirmation.
    // The caller cannot select an action or bypass the local click.
    private func manageLoginItem() async {
        NSApp.activate(ignoringOtherApps: true)
        let service = SMAppService.loginItem(identifier: Bundle.agentBundleID)
        let status = service.status
        let alert = NSAlert()
        alert.messageText = String(localized: .loginTitle)
        let enabled = status == .enabled
        if status == .requiresApproval {
            alert.informativeText = String(localized: .loginApproval)
            alert.addButton(withTitle: String(localized: .loginOpen))
        } else {
            alert.informativeText = enabled
                ? String(localized: .loginEnabled)
                : String(localized: .loginQuestion)
            alert.addButton(withTitle: enabled ? String(localized: .loginDisable) : String(localized: .loginEnable))
        }
        alert.addButton(withTitle: String(localized: .editCancelButton))
        alert.buttons[0].keyEquivalent = ""
        alert.buttons[1].keyEquivalent = "\r"
        guard alert.runModal() == .alertFirstButtonReturn else { return }
        do {
            if status == .requiresApproval {
                SMAppService.openSystemSettingsLoginItems()
            } else if enabled {
                try await service.unregister()
            } else {
                try service.register()
                if service.status == .requiresApproval { SMAppService.openSystemSettingsLoginItems() }
            }
        } catch {
            NSAlert(error: error).runModal()
        }
    }
}
