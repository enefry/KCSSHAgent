import Foundation
import SwiftUI
import GhosttyTerminal
import Synchronization

@MainActor @Observable
final class Prompts {
    struct Request: Identifiable {
        enum Kind { case trust, password, vault }
        let id: UUID
        let kind: Kind
        let text: String
        let answer: CheckedContinuation<String, Error>
    }
    private(set) var requests: [Request] = []

    func ask(_ kind: Request.Kind, _ text: String) async throws -> String {
        try Task.checkCancellation()
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                requests.append(Request(id: id, kind: kind, text: text, answer: continuation))
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.finish(id, nil) }
        }
    }

    func finish(_ id: UUID, _ value: String?) {
        guard let index = requests.firstIndex(where: { $0.id == id }) else { return }
        let request = requests.remove(at: index)
        if let value { request.answer.resume(returning: value) }
        else { request.answer.resume(throwing: CancellationError()) }
    }

    func cancelSecrets() {
        let secretIDs = requests.filter { $0.kind != .trust }.map(\.id)
        for id in secretIDs { finish(id, nil) }
    }

    func cancelAll() {
        let allIDs = requests.map(\.id)
        for id in allIDs { finish(id, nil) }
    }
}

@MainActor @Observable
final class TerminalTab: Identifiable {
    let id = UUID()
    let server: Server
    let manual: Bool
    let view = TerminalViewState(controller: .shared)
    enum Status: Equatable {
        case connecting, connected, failed(String), disconnected(String)
    }
    var status = Status.connecting {
        didSet { onStatusChange?() }
    }
    @ObservationIgnored var onStatusChange: (() -> Void)?
    var connected: Bool { status == .connected }
    var error: String? {
        switch status {
        case .failed(let reason), .disconnected(let reason): reason
        case .connecting, .connected: nil
        }
    }
    var onRequestClose: (() -> Void)?
    private var transport: Transport?
    private var io: InMemoryTerminalSession?

    func refreshConnection() { transport?.requestProbe() }

    init(_ server: Server, manual: Bool) {
        self.server = server
        self.manual = manual
        // A compact split view can dismantle and later recreate the detail.
        // Ghostty owns scrollback on its platform view, not TerminalViewState.
        #if os(macOS)
        let surface = SSHMacTerminalView(frame: .zero)
        #else
        let surface = TerminalView(frame: .zero)
        #endif
        view.makePlatformView = { surface }
    }

    func start(_ keys: KeyProvider, prompts: Prompts, store: ClientStore, route: SSHRoute) {
        let manualTarget = manual ? server.id : nil
        // Ghostty callbacks already have an order. Forward directly without
        // scheduling an independent main-actor task for every input fragment.
        let input = Mutex<Transport?>(nil)
        let backend = InMemoryTerminalSession(write: { data in
            input.withLock { $0 }?.send(data)
        }, resize: { size in
            input.withLock { $0 }?.resize(columns: size.columns, rows: size.rows)
        }, suppressesPixelOnlyResizes: true)
        let channel = Transport(route: route, output: { [weak backend] data in
            backend?.receive(data)
        }, outputPaused: { [weak backend] in
            (backend?.pendingOutputByteCount ?? 0) >= 512 * 1024
        }) { server, hostKey in
            let manual = server.id == manualTarget
            try store.requireCurrent(server)
            if try !store.trusted(server, key: hostKey) {
                _ = try await prompts.ask(.trust, server.address + "\n\n" + fingerprint(hostKey))
                try Task.checkCancellation()
                try store.requireCurrent(server)
                try store.trust(server, key: hostKey)
            }
            try Task.checkCancellation()
            if manual || server.authentication == .password {
                if !manual, try store.hasPassword(server) {
                    return .password(try await store.password(server, hostKey: hostKey))
                }
                let password = try await prompts.ask(.password, server.address)
                try Task.checkCancellation()
                try store.requireCurrent(server)
                guard try store.trusted(server, key: hostKey) else { throw ClientError.conflict }
                return .password(Data(password.utf8))
            }
            guard let chosen = server.chosenKey(local: try store.local(server)) else { throw ClientError.unavailable }
            let matching = try await keys.list().filter { $0.id == chosen }
            guard matching.count == 1, let identity = matching.first else { throw ClientError.unavailable }
            let credential = try await keys.credential(identity, server: server) { reason in
                #if os(iOS)
                if let digest = keys.vault.snapshot.headerDigest {
                    return try await prompts.ask(.vault, reason + "\n" + VaultPasswordCheck.versionLabel(digest))
                }
                #endif
                return try await prompts.ask(.vault, reason)
            }
            try Task.checkCancellation()
            try store.requireCurrent(server)
            guard try store.trusted(server, key: hostKey),
                  server.chosenKey(local: try store.local(server)) == chosen else { throw ClientError.conflict }
            if case .key(let blob, let sign) = credential {
                return .key(blob) { message, proof in
                    let signature = try await sign(message, proof)
                    try Task.checkCancellation()
                    try store.requireCurrent(server)
                    guard try store.trusted(server, key: hostKey),
                          server.chosenKey(local: try store.local(server)) == chosen else { throw ClientError.conflict }
                    return signature
                }
            }
            return credential
        }
        input.withLock { $0 = channel }
        transport = channel
        io = backend
        view.configuration = TerminalSurfaceOptions(backend: .inMemory(backend))
        // Allow user-initiated pastes (including multi-line), deny remote OSC 52 clipboard reads/writes.
        view.onClipboardConfirmationRequest = { $0.respond(allow: $0.kind == .paste) }
        view.onOpenURL = { _, _ in true }
        view.onClose = { [weak self] _ in self?.onRequestClose?() }
        channel.start { [weak self] in
            self?.status = .connected
            if self?.view.isSurfaceVisible == true { self?.view.requestFocus() }
        } ended: { [weak self] message in
            guard let self else { return }
            status = connected ? .disconnected(message) : .failed(message)
        }
    }

    func close() { transport?.stop() }
    isolated deinit { transport?.stop() }
}

struct PromptView: View {
    @Environment(\.scenePhase) private var phase
    let request: Prompts.Request
    let prompts: Prompts
    @State private var value = ""
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(tr(request.kind == .trust ? "Verify server fingerprint" :
                        request.kind == .vault ? "Vault password" : "SSH password"),
                  systemImage: request.kind == .trust ? "checkmark.shield" : "lock")
                .font(.headline)
            Text(request.text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
            if request.kind == .vault {
                MasterPasswordField(tr("Vault password"), text: $value, autofocus: true)
                    .textFieldStyle(.roundedBorder)
            } else if request.kind == .password {
                SecureField(tr("Password"), text: $value)
                    .textFieldStyle(.roundedBorder).focused($focused)
                    .onAppear { focused = true }
            }
            HStack {
                Spacer()
                Button(tr("Cancel"), role: .cancel) {
                    value = ""
                    prompts.finish(request.id, nil)
                }.keyboardShortcut(.cancelAction)
                Button(tr(request.kind == .trust ? "Trust" : "Continue")) {
                    let submitted = value
                    value = ""
                    prompts.finish(request.id, submitted)
                }.buttonStyle(.borderedProminent).disabled(request.kind != .trust && value.isEmpty)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(24)
        .privacySensitive()
        .onDisappear { value = "" }
        #if os(iOS)
        .onChange(of: phase) { _, next in if next == .background { value = "" } }
        #endif
        #if os(macOS)
        .frame(width: 440)
        #else
        .presentationDetents([.medium, .large])
        #endif
        .interactiveDismissDisabled()
    }
}
