import AppKit
import SecretKit
import Carbon.HIToolbox
import ServiceManagement
import SwiftUI

@MainActor final class KCSSHLifecycle: NSObject, NSApplicationDelegate {
    let runtime = Runtime()
    private var openedAtLogin: Bool?
    private var openWindow: OpenWindowAction?
    private lazy var statusItem = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)

    func applicationDidFinishLaunching(_ notification: Notification) {
        let event = NSAppleEventManager.shared().currentAppleEvent
        openedAtLogin = event?.eventID == kAEOpenApplication &&
            event?.paramDescriptor(forKeyword: keyAEPropData)?.enumCodeValue == keyAELaunchedAsLogInItem
        startIfReady()
    }

    // SwiftUI can supply the scene action before AppKit delivers the launch event.
    private func startIfReady() {
        guard let openWindow, let openedAtLogin else { return }
        runtime.start(openWindow, openedAtLogin: openedAtLogin)
    }

    func configureMenu(openWindow: OpenWindowAction, pending: Int) {
        if self.openWindow == nil {
            self.openWindow = openWindow
            startIfReady()
        }
        guard let button = statusItem.button else { return }
        button.image = NSImage(named: "MenuShield")
        button.imagePosition = pending > 0 ? .imageLeading : .imageOnly
        button.title = pending > 0 ? String(pending) : ""
        button.setAccessibilityLabel(pending > 0 ? "KCSSH · " + String(appLocalized: .manageChanges) + " \(pending)" : "KCSSH")
        button.target = self
        button.action = #selector(showStatusMenu(_:))
        button.sendAction(on: [.leftMouseDown, .rightMouseDown])
    }

    @objc private func showStatusMenu(_ button: NSStatusBarButton) {
        let menu = NSHostingMenu(rootView: KCSSHMenu(runtime: runtime).environment(\.locale, AppLanguage.shared.locale))
        guard let window = unsafe button.window else { return }
        let frame = window.convertToScreen(button.convert(button.bounds, to: nil))
        var anchor = frame.origin
        // A mirrored menu bar can deliver the click to a button on another display.
        if let event = NSApp.currentEvent, event.type == .leftMouseDown || event.type == .rightMouseDown {
            let pointer = NSEvent.mouseLocation
            if !frame.contains(pointer), let screen = NSScreen.screens.first(where: { $0.frame.contains(pointer) }) {
                anchor.x = pointer.x - frame.width / 2
                anchor.y = screen.frame.maxY - max(screen.safeAreaInsets.top, NSStatusBar.system.thickness)
            }
        }
        button.highlight(true)
        defer { button.highlight(false) }
        menu.popUp(positioning: nil, at: anchor, in: nil)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { runtime.showVault() }
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    static func manageLoginItem() async {
        NSApp.activate(ignoringOtherApps: true)
        let service = SMAppService.mainApp
        let status = service.status
        let alert = NSAlert()
        alert.messageText = String(appLocalized: .loginTitle)
        let enabled = status == .enabled
        if status == .requiresApproval {
            alert.informativeText = String(appLocalized: .loginApproval)
            alert.addButton(withTitle: String(appLocalized: .loginOpen))
        } else {
            alert.informativeText = enabled
                ? String(appLocalized: .loginEnabled)
                : String(appLocalized: .loginQuestion)
            alert.addButton(withTitle: enabled ? String(appLocalized: .loginDisable) : String(appLocalized: .loginEnable))
        }
        alert.addButton(withTitle: String(appLocalized: .editCancelButton))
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
