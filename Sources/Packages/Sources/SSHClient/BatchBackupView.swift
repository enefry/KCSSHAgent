import SwiftUI
import UniformTypeIdentifiers
import VaultKit

public struct BatchBackupView: View {
    public static var title: String { tr("Back up or restore iCloud keys") }
    private let vault: VaultStore
    private let close: () -> Void
    @State private var loading = true
    @State private var restoring = false
    @State private var entries = [VaultSecret]()
    @State private var selection = Set<String>()
    @State private var password = ""
    @State private var differentPassword = false
    @State private var currentPassword = ""
    @State private var choosing = false
    @State private var saving = false
    @State private var encrypted: Data?
    @State private var archive: KeyBatchBackup?
    @State private var filename = ""
    @State private var preview = [VaultSecret]()
    @State private var failure: String?
    @State private var success: String?
    @State private var task: Task<Void, Never>?

    public init(vault: VaultStore, close: @escaping () -> Void) {
        self.vault = vault
        self.close = close
    }

    private var canSubmit: Bool {
        guard vault.lastError == nil, vault.snapshot.hasHeader, !password.isEmpty else { return false }
        if !restoring { return !selection.isEmpty }
        return archive != nil && (preview.isEmpty || !differentPassword || !currentPassword.isEmpty)
    }

    private var actionTitle: String {
        if !restoring { return tr("Export") + " (\(selection.count))" }
        return preview.isEmpty ? tr("Verify backup") : tr("Restore") + " (\(preview.count))"
    }

    public var body: some View {
        VStack(spacing: 0) {
            Label(Self.title, systemImage: "lock.icloud").font(.headline).padding()
            if loading {
                ProgressView().frame(maxHeight: .infinity)
            } else if let success {
                Label(success, systemImage: "checkmark.circle").padding().frame(maxHeight: .infinity)
            } else if !vault.snapshot.hasHeader || vault.lastError != nil {
                Text(vault.lastError ?? tr("Create a vault on Mac or wait for iCloud sync."))
                    .padding().frame(maxHeight: .infinity)
            } else {
                Form {
                    Picker(Self.title, selection: $restoring) {
                        Text(tr("Export")).tag(false)
                        Text(tr("Restore")).tag(true)
                    }
                    .labelsHidden().pickerStyle(.segmented)
                    .onChange(of: restoring) { clear() }
                    if restoring { restoreForm } else { exportForm }
                }
                .formStyle(.grouped)
                .disabled(task != nil || saving || choosing)
            }
            if let failure {
                Text(failure).font(.callout).foregroundStyle(.red).padding(.horizontal)
            }
            HStack {
                if task != nil { ProgressView().controlSize(.small) }
                Button(tr("Close"), action: close).keyboardShortcut(.cancelAction)
                Spacer()
                if success == nil && !loading && vault.snapshot.hasHeader && vault.lastError == nil {
                    Button(actionTitle) { submit() }
                        .buttonStyle(.borderedProminent)
                        .disabled(!canSubmit || task != nil || saving || choosing)
                }
            }.padding()
        }
        .privacySensitive()
        .task {
            await vault.reloadSecrets()
            entries = vault.snapshot.entries.map(\.secret).sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
            selection = Set(entries.map(\.id))
            restoring = entries.isEmpty
            loading = false
        }
        .onDisappear { task?.cancel(); clear() }
        .fileImporter(isPresented: $choosing, allowedContentTypes: [.data]) { result in
            clear()
            task = Task {
                defer { task = nil }
                do {
                    let url = try result.get()
                    let file = try await Self.read(url)
                    try Task.checkCancellation()
                    archive = file
                    filename = url.lastPathComponent
                } catch { if !Task.isCancelled { failure = error.localizedDescription } }
            }
        }
        .fileExporter(isPresented: $saving, item: encrypted, contentTypes: [.data],
                      defaultFilename: "KCSSH-\(Date.now.ISO8601Format(.iso8601.year().month().day())).kcsshkeys") { result in
            encrypted = nil
            switch result {
            case .success: success = tr("Encrypted backup saved.")
            case .failure(let error): failure = error.localizedDescription
            }
        } onCancellation: { encrypted = nil }
    }

    @concurrent private static func read(_ url: URL) async throws -> KeyBatchBackup {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        // Coordinate the bounded read with iCloud Drive and other document providers.
        var error: NSError?
        var result: Result<KeyBatchBackup, any Error>?
        unsafe NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &error) { localURL in
            result = Result { try KeyBatchBackup(reading: localURL) }
        }
        if let error { throw error }
        guard let result else { throw VaultError.backup }
        return try result.get()
    }

    @ViewBuilder private var exportForm: some View {
        Section {
            Text(tr("AES-256-GCM protects private keys and notes. Keep the master password used for this backup."))
            MasterPasswordField(tr("Vault password"), text: $password)
        }
        Section {
            Toggle(tr("Select all") + " (\(selection.count)/\(entries.count))", isOn: Binding(
                get: { !entries.isEmpty && selection.count == entries.count },
                set: { selection = $0 ? Set(entries.map(\.id)) : [] }
            )).disabled(entries.isEmpty)
            ForEach(entries, id: \.id) { key in
                Toggle(isOn: Binding(
                    get: { selection.contains(key.id) },
                    set: { if $0 { selection.insert(key.id) } else { selection.remove(key.id) } }
                )) { identity(key) }
            }
        }
    }

    @ViewBuilder private var restoreForm: some View {
        Section {
            Button(tr("Choose backup") + " (.kcsshkeys)") { choosing = true }
            if archive != nil {
                Text(verbatim: filename).font(.caption).foregroundStyle(.secondary)
                if preview.isEmpty {
                    MasterPasswordField(tr("Master password at export"), text: $password)
                } else {
                    Toggle(tr("The current master password is different"), isOn: $differentPassword)
                        .onChange(of: differentPassword) { currentPassword = "" }
                    if differentPassword {
                        MasterPasswordField(tr("Vault password"), text: $currentPassword)
                    }
                }
            }
        }
        if !preview.isEmpty {
            Section {
                Text(tr("Check the fingerprints. Existing keys are skipped. Restored keys start disabled."))
                ForEach(preview, id: \.fingerprint) { key in identity(key) }
            }
        }
    }

    private func identity(_ key: VaultSecret) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(verbatim: key.name).font(.headline)
            Text(verbatim: key.fingerprint).font(.caption.monospaced()).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    private func clear() {
        password = ""
        currentPassword = ""
        differentPassword = false
        preview = []
        archive = nil
        encrypted = nil
        filename = ""
        failure = nil
    }

    private func submit() {
        guard canSubmit, task == nil else { return }
        failure = nil
        task = Task {
            defer { task = nil }
            do {
                if restoring, let archive {
                    if preview.isEmpty {
                        let verified = try await archive.preview(password: password)
                        try Task.checkCancellation()
                        preview = verified
                        return
                    }
                    let command = VaultStore.Command.restoreBatch(archive, sourcePassword: password,
                                                                   confirmedFingerprints: preview.map(\.fingerprint))
                    let result = try await vault.perform(command, password: differentPassword ? currentPassword : password)
                    try Task.checkCancellation()
                    guard case .restoredCount(let count) = result else { throw VaultError.invalid }
                    success = tr("Restored") + " \(count) · " + tr("Skipped") + " \(preview.count - count)"
                    clear()
                } else {
                    let keys = entries.filter { selection.contains($0.id) }
                    let result = try await vault.perform(.backupBatch(keys), password: password)
                    try Task.checkCancellation()
                    guard case .batchBackup(let file) = result else { throw VaultError.invalid }
                    password = ""
                    encrypted = file.bytes
                    saving = true
                }
            } catch {
                guard !Task.isCancelled else { return }
                if preview.isEmpty { password = "" }
                currentPassword = ""
                failure = error.localizedDescription
            }
        }
    }
}
