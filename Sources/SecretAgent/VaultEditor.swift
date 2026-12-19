import SwiftUI
import VaultKit
import CryptoKit

extension DeviceMode {
    var title: String {
        switch self {
        case .password: String(localized: .unlockPassword)
        case .userPresence: String(localized: .unlockPresence)
        case .currentBiometrics: String(localized: .unlockBiometrics)
        }
    }
}

enum VaultAction: Identifiable {
    case initialize, remember, forget, change, create, retryDeletions
    case backup(VaultEntry), restore(KeyBackup)
    case edit(VaultEntry), enable([VaultEntry]), disable(VaultEntry), reveal(VaultEntry), delete(VaultEntry)

    var id: String { title }
    var title: String {
        switch self {
        case .backup: String(localized: .backupCreate)
        case .restore: String(localized: .backupRestore)
        case .retryDeletions: String(localized: .vaultCleanup)
        case .initialize: String(localized: .vaultCreateIcloud)
        case .remember: String(localized: .vaultRemember)
        case .forget: String(localized: .vaultForget)
        case .change: String(localized: .vaultChangePassword)
        case .create: String(localized: .vaultNewKey)
        case .enable: String(localized: .vaultEnable)
        case .disable: String(localized: .keyDisable)
        case .edit: String(localized: .vaultEditKey)
        case .reveal: String(localized: .vaultReveal)
        case .delete: String(localized: .vaultDelete)
        }
    }
}

struct VaultEditor: View {
    let action: VaultAction
    let vault: VaultStore
    let finished: (String, String?) -> Void
    let dismiss: () -> Void
    @State private var name = ""
    @State private var note = ""
    @State private var secretNote = ""
    @State private var replaceNote = false
    @State private var password = ""
    @State private var newPassword = ""
    @State private var confirm = ""
    @State private var algorithm = VaultAlgorithm.p384
    @State private var mode = DeviceMode.userPresence
    @State private var error: String?
    @State private var revealed: String?
    @State private var usePassword = false
    @State private var selectedIDs: Set<String> = []
    @State private var remember = false
    @State private var verifiedFingerprint: String?
    @State private var confirmedFingerprint = false

    private var submitLabel: String {
        if case .restore = action, verifiedFingerprint == nil { return String(localized: .backupVerify) }
        if case .edit = action { return String(localized: .verifySave) }
        return action.title
    }

    private var canRestore: Bool { vault.lastError == nil && vault.snapshot.hasHeader }

    private var canOfferEnrollment: Bool {
        guard SecureEnclave.isAvailable, vault.snapshot.mode == .password else { return false }
        switch action {
        case .initialize, .enable: return true
        default: return false
        }
    }

    private var requiresSelection: Bool {
        if case .enable = action { return selectedIDs.isEmpty }
        if case .restore = action { return verifiedFingerprint == nil ? newPassword.isEmpty : !canRestore || !confirmedFingerprint }
        return false
    }
    @State private var task: Task<Void, Never>?

    private var needsPassword: Bool {
        switch action {
        case .initialize, .disable, .forget: false
        case .change, .remember, .backup: true
        case .restore: verifiedFingerprint != nil && canRestore
        default: vault.snapshot.mode == .password || usePassword
        }
    }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "key.fill", title: action.title, subtitle: String(localized: .vaultSubtitle))
            if let revealed {
                Text(revealed).privacySensitive().frame(maxWidth: .infinity, alignment: .leading)
                Text(.vaultClearNote).foregroundStyle(.secondary)
            } else {
                Section {
                    inputs
                }.disabled(task != nil)
                Section {
                    authentication
                }.disabled(task != nil)
                if let error { Text(error).foregroundStyle(.red) }
            }
        }
        .safeAreaInset(edge: .bottom) {
            controls
        }
        .onAppear {
            if case .edit(let entry) = action { name = entry.secret.name; note = entry.note }
            if case .enable(let entries) = action, entries.count == 1, let first = entries.first {
                selectedIDs = [first.id]
            }
        }
        .onDisappear {
            task?.cancel()
            password = ""
            newPassword = ""
            confirm = ""
            revealed = nil
            secretNote = ""
        }
    }

    @ViewBuilder private var authentication: some View {
        if needsPassword {
            SecureField(String(localized: .vaultMasterPassword), text: $password)
        } else {
            switch action {
            case .create, .enable, .delete, .reveal, .edit, .retryDeletions:
                Button(.vaultUsePassword) { usePassword = true }
            default: EmptyView()
            }
        }
        if canOfferEnrollment {
            Toggle(.vaultQuickUnlock, isOn: $remember)
            if remember {
                modePicker
                Text(.vaultEnrollHelp)
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
    }

    private var controls: some View {
        HStack {
            if task != nil { ProgressView().controlSize(.small) }
            Spacer()
            Button(revealed == nil ? String(localized: .editCancelButton) : String(localized: .vaultClose)) { task?.cancel(); dismiss() }
                .keyboardShortcut(.cancelAction)
            if revealed == nil {
                Button(submitLabel, role: isDeletion ? .destructive : nil) { task = Task { await submit() } }
                    .buttonStyle(.borderedProminent)
                    .disabled(task != nil || requiresSelection || (needsPassword && password.isEmpty))
            }
        }
        .padding(.horizontal, 28).padding(.vertical, 16)
        .background(.bar)
    }

    private var modePicker: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(.vaultLocalAuth)
            Picker(.vaultLocalAuth, selection: $mode) {
                Text(DeviceMode.userPresence.title).tag(DeviceMode.userPresence)
                Text(DeviceMode.currentBiometrics.title).tag(DeviceMode.currentBiometrics)
            }
            .pickerStyle(.radioGroup)
            .labelsHidden()
        }
    }

    @ViewBuilder private var inputs: some View {
        switch action {
        case .backup(let entry):
            Text(entry.secret.name).font(.headline)
            Text(entry.secret.fingerprint).font(.system(.callout, design: .monospaced))
            Text(.backupWarning)
            SecureField(String(localized: .backupPassword), text: $newPassword)
            SecureField(String(localized: .backupConfirm), text: $confirm)
        case .restore:
            if let verifiedFingerprint {
                Text(.backupVerified).font(.headline)
                Text(verifiedFingerprint).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                if canRestore {
                    Text(.backupRestoreHelp)
                    Toggle(.backupConfirmFingerprint, isOn: $confirmedFingerprint)
                } else {
                    Text(.backupVerifyOnly)
                }
            } else {
                Text(.backupVerifyHelp)
                SecureField(String(localized: .backupFilePassword), text: $newPassword)
            }
        case .retryDeletions:
            Text(.vaultCleanupHelp)
        case .initialize, .change:
            if case .initialize = action {
                Text(.vaultSyncWarning).foregroundStyle(.orange)
            }
            if case .change = action {
                Text(.vaultChangeWarning)
            }
            Text(.vaultPasswordHelp)
            SecureField(String(localized: .vaultPasswordNew), text: $newPassword)
            SecureField(String(localized: .vaultPasswordRepeat), text: $confirm)
        case .remember:
            modePicker
            Text(.vaultRememberHelp)
        case .forget:
            Text(.vaultForgetHelp)
        case .create, .edit:
            if case .create = action {
                Picker(.keyAlgorithm, selection: $algorithm) {
                    ForEach(VaultAlgorithm.allCases, id: \.self) { Text($0.name).tag($0) }
                }
            }
            TextField(String(localized: .createSecretNameLabel), text: $name, prompt: Text(.keyNameExample))
            TextField(String(localized: .keyNoteOptional), text: $note, axis: .vertical).lineLimit(2...5)
            Text(.keyNoteHelp)
                .font(.callout).foregroundStyle(.secondary)
            if case .edit = action {
                Toggle(.keyNoteReplace, isOn: $replaceNote)
            }
            if replaceNote || isCreation {
                TextField(String(localized: .keySecretOptional), text: $secretNote, prompt: Text(.keyNoteSeparate), axis: .vertical)
                    .lineLimit(2...5).privacySensitive().autocorrectionDisabled().writingToolsBehavior(.disabled)
            }
        case .enable(let entries):
            Text(.keyEnableHelp)
            VStack(alignment: .leading, spacing: 12) {
                ForEach(entries) { entry in
                    Toggle(isOn: Binding(get: { selectedIDs.contains(entry.id) }, set: { checked in
                        if checked { selectedIDs.insert(entry.id) } else { selectedIDs.remove(entry.id) }
                    })) {
                        VStack(alignment: .leading) {
                            Text(entry.secret.name + " · " + entry.algorithm.name).font(.headline)
                            Text(entry.secret.fingerprint).font(.system(.callout, design: .monospaced))
                        }
                    }.toggleStyle(.checkbox)
                }
            }.frame(maxWidth: .infinity, alignment: .leading)
        case .disable(let entry), .reveal(let entry), .delete(let entry):
            Text(entry.secret.name).font(.headline)
            Text(entry.secret.fingerprint).font(.system(.body, design: .monospaced))
            if case .delete = action {
                Text(.keyDeleteWarning).foregroundStyle(.red)
            }
        }
    }

    private var isDeletion: Bool { if case .delete = action { true } else { false } }

    private var isCreation: Bool { if case .create = action { true } else { false } }

    private func submit() async {
        defer { task = nil; password = "" }
        error = nil
        let command: VaultStore.Command
        switch action {
        case .backup(let item):
            guard newPassword.count >= 12, newPassword.utf8.elementsEqual(confirm.utf8), newPassword != password else {
                error = String(localized: .backupPasswordInvalid)
                return
            }
            command = .backup(item.secret, password: newPassword)
        case .restore(let backup):
            guard let fingerprint = verifiedFingerprint else {
                do {
                    let result = try await backup.verifiedFingerprint(password: newPassword)
                    guard !Task.isCancelled else { return }
                    verifiedFingerprint = result
                } catch { self.error = error.localizedDescription }
                return
            }
            guard canRestore && confirmedFingerprint else { return }
            command = .restore(backup, password: newPassword, confirmedFingerprint: fingerprint)
        case .initialize, .change:
            guard newPassword.count >= 12, newPassword.utf8.elementsEqual(confirm.utf8) else {
                error = String(localized: .vaultPasswordInvalid)
                return
            }
            if case .initialize = action { command = .initialize(newPassword) }
            else { command = .changePassword(password, newPassword) }
        case .retryDeletions: command = .retryDeletions
        case .remember: command = .remember(mode, password)
        case .forget: command = .forget
        case .create: command = .create(name, note, secretNote, algorithm)
        case .edit(let item): command = .edit(item.secret, name, note, replaceNote ? secretNote : nil)
        case .enable(let entries): command = .enable(entries.filter { selectedIDs.contains($0.id) }.map(\.secret))
        case .disable(let item): command = .disable(item.secret)
        case .delete(let item): command = .delete(item.secret)
        case .reveal(let item): command = .reveal(item.secret)
        }
        do {
            let previous = Set(vault.snapshot.entries.map(\.id))
            let result = try await vault.perform(command, password: needsPassword ? password : nil,
                                                 rememberOnSuccess: canOfferEnrollment && remember ? mode : nil)
            switch result {
            case .note(let text):
                guard !Task.isCancelled else { return }
                revealed = text
            case .backup(let encrypted):
                guard !Task.isCancelled else { return }
                password = ""
                newPassword = ""
                confirm = ""
                let panel = NSSavePanel()
                panel.nameFieldStringValue = "SSH-Key.kcsshbackup"
                panel.canCreateDirectories = true
                guard await panel.begin() == .OK, let url = panel.url, !Task.isCancelled else { return }
                try encrypted.bytes.write(to: url, options: .atomic)
                finished(String(localized: .backupSaved), nil)
            case nil:
                let created: String?
                switch action {
                case .create, .restore:
                    // Avoid picking a different key if other devices also synced new entries.
                    let added = vault.snapshot.entries.filter { !previous.contains($0.id) }
                    created = added.count == 1 ? added.first?.id : nil
                default: created = nil
                }
                if case .restore = action { finished(String(localized: .backupRestored), created) }
                else { finished(String(localized: .vaultSaved), created) }
            }
        } catch {
            switch action {
            case .disable, .forget:
                finished(String(localized: .vaultDisableFailed), nil)
            default:
                self.error = error.localizedDescription
            }
        }
    }
}
