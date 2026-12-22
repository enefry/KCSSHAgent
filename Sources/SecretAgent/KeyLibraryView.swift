import SwiftUI
import SecretKit
import VaultKit
import SSHClient

struct KeyLibraryView: View {
    @Bindable var navigation: WorkspaceNavigation
    let entries: [VaultEntry]

    static func results(in entries: [VaultEntry], search: String) -> [VaultEntry] {
        let query = search.trimmingCharacters(in: .whitespacesAndNewlines)
        return entries.filter {
            query.isEmpty || $0.secret.name.localizedCaseInsensitiveContains(query) ||
                $0.secret.fingerprint.localizedCaseInsensitiveContains(query)
        }.sorted {
            let order = $0.secret.name.localizedStandardCompare($1.secret.name)
            return order == .orderedSame ? $0.id < $1.id : order == .orderedAscending
        }
    }

    var body: some View {
        let results = Self.results(in: entries, search: navigation.search)
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                searchField(results: results)
                Button(BatchBackupView.title, systemImage: "lock.icloud") { navigation.editor = .batchBackup }
                    .labelStyle(.titleAndIcon)
            }
            .padding(.horizontal, 20).padding(.vertical, 14)

            if results.isEmpty {
                ContentUnavailableView(String(appLocalized: .sidebarEmpty), systemImage: "magnifyingglass")
            } else {
                ScrollViewReader { proxy in
                    List(results, selection: $navigation.librarySelection) { entry in
                        row(entry)
                    }
                    .listStyle(.inset)
                    .onAppear {
                        if let id = navigation.librarySelection { proxy.scrollTo(id) }
                    }
                    .onKeyPress(.return) {
                        guard let id = navigation.librarySelection, results.contains(where: { $0.id == id }) else {
                            return .ignored
                        }
                        navigation.page = .key(id)
                        return .handled
                    }
                }
            }
        }
        .privacySensitive()
    }

    private func searchField(results: [VaultEntry]) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "magnifyingglass").foregroundStyle(.secondary)
            TextField(String(appLocalized: .sidebarSearch), text: $navigation.search)
                .textFieldStyle(.plain)
                .onSubmit { if let first = results.first { navigation.page = .key(first.id) } }
            if !navigation.search.isEmpty {
                Button(.sidebarClear, systemImage: "xmark.circle.fill") { navigation.search = "" }
                    .buttonStyle(.plain).foregroundStyle(.secondary).labelStyle(.iconOnly)
            }
        }
        .padding(9)
        .background(.quaternary.opacity(0.6), in: RoundedRectangle(cornerRadius: 9))
    }

    private func row(_ entry: VaultEntry) -> some View {
        let key = entry.secret
        let status = entry.enabled ? String(appLocalized: .keyEnabled) : String(appLocalized: .keyDisabled)
        return HStack(spacing: 14) {
            Button { navigation.page = .key(entry.id) } label: {
                HStack(spacing: 12) {
                    Image(systemName: entry.enabled ? "key.fill" : "key.slash")
                        .font(.title3)
                        .foregroundStyle(entry.enabled ? Color.accentColor : .orange)
                        .frame(width: 26)
                    VStack(alignment: .leading, spacing: 5) {
                        Text(verbatim: key.name).font(.headline).help(key.name)
                        Text(verbatim: key.fingerprint).font(.caption.monospaced())
                            .foregroundStyle(.secondary).help(key.fingerprint)
                    }
                    .lineLimit(1).truncationMode(.middle)
                    Spacer(minLength: 0)
                    VStack(alignment: .trailing, spacing: 5) {
                        Text(verbatim: entry.algorithm.name)
                        Text(status).font(.caption).foregroundStyle(.secondary)
                    }
                    .fixedSize(horizontal: true, vertical: false)
                    .layoutPriority(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            Color.clear.frame(width: 22, height: 22).overlay {
                if entry.enabled {
                    Button(.keyCopyPublic, systemImage: "doc.on.doc") {
                        navigation.copy(key.openSSH, label: String(appLocalized: .secretDetailPublicKeyLabel))
                    }
                    .labelStyle(.iconOnly).help(String(appLocalized: .keyCopyPublic))
                }
            }
            Button(.secretListEditButton, systemImage: "pencil") {
                navigation.librarySelection = entry.id
                navigation.editor = .vault(.edit(entry))
            }
            .labelStyle(.iconOnly).help(String(appLocalized: .secretListEditButton))
            Button(.keyDetails, systemImage: "chevron.forward") { navigation.page = .key(entry.id) }
                .labelStyle(.iconOnly).help(String(appLocalized: .keyDetails))
        }
        .buttonStyle(.borderless)
        .padding(.vertical, 8)
    }
}
