import SwiftUI
import SecretAgentKit
import Common
import SecretKit
import VaultKit

struct KeyDetailView: View {
    let runtime: Runtime
    let entry: VaultEntry
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var key: VaultSecret { entry.secret }
    private var publicPath: String { URL.publicKeyPath(for: key, in: .publicKeyDirectory) }
    private var pending: [VaultEntry] { runtime.vault.snapshot.entries.filter { !$0.enabled } }

    var body: some View {
        WorkspaceForm {
            ViewThatFits(in: .horizontal) {
                HStack(spacing: 10) { heading.fixedSize(horizontal: true, vertical: false); Spacer(); actions }
                VStack(alignment: .leading, spacing: 14) { heading; actions }
            }
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(top: 2, leading: 0, bottom: 6, trailing: 0))
            if !entry.enabled {
                Section {
                    Text(.keyUnverified)
                        .foregroundStyle(.orange)
                    ViewThatFits(in: .horizontal) {
                        HStack { enableActions }
                        VStack(alignment: .leading, spacing: 8) { enableActions }
                    }
                }
            }
            Section(.keyDetails) {
                value(String(appLocalized: .keyFingerprint), text: key.fingerprint)
                if entry.enabled && runtime.publicationError == nil {
                    value(String(appLocalized: .secretDetailPublicKeyPathLabel), text: publicPath, truncate: true)
                }
                DisclosureGroup(String(appLocalized: .keyOpenssh)) {
                    Text(key.openSSH).font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
            if entry.enabled, let reference = PolicyKey(secret: AnySecret(key)) {
                KeyAuthorizationLink(runtime: runtime, key: reference)
            }
            Section(.keyNotes) {
                HStack(alignment: .firstTextBaseline) {
                    fieldLabel(String(appLocalized: .keyPlainNote))
                    Text(entry.note.isEmpty ? String(appLocalized: .keyNone) : entry.note).textSelection(.enabled)
                }
                HStack {
                    fieldLabel(String(appLocalized: .keySecretNote))
                    Text(entry.hasSecretNote ? String(appLocalized: .keyEncrypted) : String(appLocalized: .keyNone)).foregroundStyle(.secondary)
                    Spacer()
                    if entry.hasSecretNote {
                        Button(.keyVerifyView, systemImage: "lock") { edit(.reveal(entry)) }
                    }
                }
            }
            if entry.enabled, runtime.publicationError == nil, runtime.startupError == nil,
               let config = ClientConfiguration(socket: URL.socketPath, publicKey: publicPath) {
                ClientInstructions(configuration: config)
            }
        }
    }

    private var heading: some View {
        WorkspaceHeading(icon: "key.fill", title: key.name, subtitle: entry.algorithm.name, enabled: entry.enabled)
    }

    private var actions: some View {
        HStack(spacing: 10) {
            if entry.enabled {
                Button(.keyCopyPublic, systemImage: "doc.on.doc") { navigation.copy(key.openSSH, label: String(appLocalized: .secretDetailPublicKeyLabel)) }
                    .buttonStyle(.borderedProminent)
            }
            Button(.secretListEditButton) { edit(.edit(entry)) }
            Menu {
                if entry.enabled { Button(.backupCreate) { edit(.backup(entry)) } }
                Button(.backupRestoreMenu) { navigation.choosingBackup = true }
                if !pending.isEmpty { enablePending }
                Divider()
                if entry.enabled { Button(.keyDisable) { edit(.disable(entry)) } }
                Button(.keyDelete, role: .destructive) { edit(.delete(entry)) }
            } label: {
                Label(String(appLocalized: .keyMore), systemImage: "ellipsis").labelStyle(.iconOnly)
            }.menuIndicator(.hidden).fixedSize().help(String(appLocalized: .keyMoreHelp))
        }.controlSize(.large).fixedSize()
    }

    @ViewBuilder private var enableActions: some View {
        Button(.keyVerifyEnable) { edit(.enable([entry])) }.buttonStyle(.borderedProminent)
        if pending.count > 1 { enablePending }
    }

    private var enablePending: some View {
        Button(.keySelectEnable(count: pending.count)) { edit(.enable(pending)) }
    }

    private func fieldLabel(_ label: String) -> some View {
        Text(label).fixedSize(horizontal: false, vertical: true)
            .frame(minWidth: 88, idealWidth: 120, maxWidth: 175, alignment: .leading)
    }

    private func value(_ label: String, text: String, truncate: Bool = false) -> some View {
        HStack {
            fieldLabel(label)
            Text(text).font(.system(.callout, design: .monospaced)).foregroundStyle(.secondary)
                .lineLimit(truncate ? 1 : nil).truncationMode(.middle).help(text).textSelection(.enabled)
            Spacer()
            if entry.enabled {
                Button(.keyCopy(field: label), systemImage: "doc.on.doc") { navigation.copy(text, label: label) }
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help(String(appLocalized: .keyCopy(field: label)))
            }
        }
    }

    private func edit(_ action: VaultAction) { navigation.editor = .vault(action) }
}

extension WorkspaceNavigation {
    func copy(_ value: String, label: String) {
        NSPasteboard.general.clearContents()
        status = NSPasteboard.general.setString(value, forType: .string) ? String(appLocalized: .keyCopied(field: label)) : String(appLocalized: .keyCopyFailure)
    }
}
