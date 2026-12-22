#if os(macOS)
import AppKit
import GhosttyTerminal
import SwiftUI

/// Ghostty has bindings for its standalone app's tabs. Leave those commands
/// to the host's File and Window menus when the terminal has keyboard focus.
final class SSHMacTerminalView: TerminalView {
    override func performKeyEquivalent(with event: NSEvent) -> Bool {
        let modifiers = event.modifierFlags.intersection([.command, .control, .option, .shift])
        let key = event.charactersIgnoringModifiers?.lowercased()
        if modifiers == .command, key == "t" || key == "w" || key == "q" { return false }
        if modifiers == [.command, .shift], ["[", "]", "{", "}"].contains(key ?? "") { return false }
        if modifiers == .control || modifiers == [.control, .shift], key == "\t" || key == "\u{19}" { return false }
        return super.performKeyEquivalent(with: event)
    }
}

/// Each terminal has its own window. AppKit owns grouping, tab order and selection.
@MainActor public final class SSHWindows {
    private let keys: KeyProvider
    private let store: ClientStore
    private let onLastClose: () -> Void
    private(set) var windows: [NSWindow] = []
    private weak var lastActive: NSWindow?

    public convenience init(identities: @escaping @MainActor () async throws -> Data,
                            onLastClose: @escaping () -> Void) {
        self.init(keys: KeyProvider(identities: identities), store: ClientStore(), onLastClose: onLastClose)
    }

    init(keys: KeyProvider, store: ClientStore, onLastClose: @escaping () -> Void) {
        self.keys = keys
        self.store = store
        self.onLastClose = onLastClose
    }

    public func show(newTabInKeyWindow: Bool = false) {
        if newTabInKeyWindow, let source = NSApp.keyWindow, windows.contains(source) {
            newTab(after: source)
        } else if let window = lastActive ?? windows.last {
            (window.tabGroup?.selectedWindow ?? window).makeKeyAndOrderFront(nil)
        } else {
            newTab()
        }
    }

    @discardableResult
    func newTab(after source: NSWindow? = nil) -> SSHWindowSession {
        let session = SSHWindowSession(owner: self, keys: keys, store: store)
        let view = SSHWorkspace(session: session).frame(minWidth: 680, minHeight: 420)
        let window = NSWindow(contentViewController: NSHostingController(rootView: view))
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.title = "SSH"
        window.tabbingIdentifier = "KCSSH.Terminal"
        window.tabbingMode = .automatic
        window.delegate = session
        session.window = window
        windows.append(window)
        if let source {
            source.addTabbedWindow(window, ordered: .above)
        } else {
            window.setContentSize(NSSize(width: 1080, height: 680))
            window.center()
        }
        window.makeKeyAndOrderFront(nil)
        return session
    }

    fileprivate func activated(_ window: NSWindow) {
        lastActive = window
    }

    fileprivate func closed(_ window: NSWindow) {
        windows.removeAll { $0 === window }
        if lastActive === window { lastActive = nil }
        if windows.isEmpty { onLastClose() }
    }
}

/// Retained by the window's SwiftUI root even while its tab is in the background.
@MainActor @Observable final class SSHWindowSession: NSObject, NSWindowDelegate {
    private weak var owner: SSHWindows?
    weak var window: NSWindow?
    let keys: KeyProvider
    let store: ClientStore
    let prompts = Prompts()
    private(set) var tab: TerminalTab?

    init(owner: SSHWindows, keys: KeyProvider, store: ClientStore) {
        self.owner = owner
        self.keys = keys
        self.store = store
    }

    @IBAction func newWindowForTab(_ sender: Any?) {
        guard let window else { return }
        owner?.newTab(after: window)
    }

    // A background tab may not have an active SwiftUI detail view.
    func updateStatus() {
        guard let window, let tab else { return }
        let (title, symbol, color): (String, String, NSColor)
        switch tab.status {
        case .connecting: (title, symbol, color) = (tr("Connecting…"), "clock", .systemOrange)
        case .connected: (title, symbol, color) = (tr("Connected"), "circle.fill", .systemGreen)
        case .failed: (title, symbol, color) = (tr("Connection failed"), "exclamationmark.circle.fill", .systemRed)
        case .disconnected: (title, symbol, color) = (tr("Disconnected"), "minus.circle", .secondaryLabelColor)
        }
        let tooltip = [tab.server.address, title, tab.error == title ? nil : tab.error]
            .compactMap { $0 }.joined(separator: "\n")
        window.tab.title = tab.connected ? tab.server.title : tab.server.title + " · " + title
        window.tab.toolTip = tooltip
        guard let image = NSImage(systemSymbolName: symbol, accessibilityDescription: title) else { return }
        let indicator = NSImageView(image: image)
        indicator.symbolConfiguration = .init(pointSize: tab.connected ? 7 : 11, weight: .regular)
        indicator.contentTintColor = color
        indicator.toolTip = tooltip
        window.tab.accessoryView = indicator
    }

    func connect(_ route: SSHRoute, manual: Bool, replacing: Bool = false) {
        let next = TerminalTab(route.target, manual: manual)
        guard let destination = open(next, replacing: replacing) else { return }
        next.start(keys, prompts: destination.prompts, store: store, route: route)
    }

    @discardableResult
    func open(_ next: TerminalTab, replacing: Bool = false) -> SSHWindowSession? {
        guard let window else { return nil }
        if tab != nil && !replacing {
            return owner?.newTab(after: window).open(next)
        }
        tab?.onRequestClose = nil
        tab?.onStatusChange = nil
        tab?.close()
        next.onRequestClose = { [weak window] in window?.performClose(nil) }
        next.onStatusChange = { [weak self] in self?.updateStatus() }
        tab = next
        window.title = next.server.title
        updateStatus()
        return self
    }

    func windowDidBecomeKey(_ notification: Notification) {
        guard let window else { return }
        owner?.activated(window)
        if window.attachedSheet == nil { tab?.view.requestFocus() }
    }

    func windowDidChangeOcclusionState(_ notification: Notification) {
        guard let window else { return }
        let visible = window.occlusionState.contains(.visible)
        tab?.view.isSurfaceVisible = visible
        if visible { window.contentView?.needsDisplay = true }
    }

    func windowWillClose(_ notification: Notification) {
        guard let window else { return }
        self.window = nil
        tab?.onRequestClose = nil
        tab?.onStatusChange = nil
        tab?.close()
        tab = nil
        prompts.cancelAll()
        owner?.closed(window)
    }
}
#endif
