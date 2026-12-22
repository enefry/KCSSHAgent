import SSHClient
import SwiftUI
import SecretKit
import VaultKit
import SecretAgentKit

struct ReviewSection: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    @State private var selected: Set<UUID> = []
    @State private var saving = false
    @State private var failure: String?

    var body: some View {
        Section(String(appLocalized: .manageChanges) + " · \(catalog.pending.count)") {
            if catalog.pending.isEmpty {
                Text(.manageNoChanges).foregroundStyle(.secondary)
            } else {
                Text(.manageChangeHelp).foregroundStyle(.secondary)
                GroupUnlock(runtime: runtime, catalog: catalog)
                ForEach(catalog.pending) { item in
                    Toggle(isOn: $selected.contains(item.id)) {
                        details(item)
                    }.toggleStyle(.checkbox)
                }
                HStack {
                    Button(.manageSelectAll) { selected = Set(catalog.pending.map(\.id)) }
                    Spacer()
                    Button(.manageKeep) { review(false) }.disabled(selected.isEmpty)
                    Button(.manageApproveChanges) { review(true) }.disabled(selected.isEmpty)
                        .buttonStyle(.borderedProminent)
                }
            }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .onChange(of: catalog.pending.map(\.id)) { _, new in
            if !selected.isSubset(of: new) && !saving { failure = String(appLocalized: .manageStale) }
            selected.formIntersection(new)
        }
        .disabled(saving)
    }

    private func details(_ item: GroupReview) -> some View {
        let scope = item.scope
        let changes = catalog.membershipChanges(item)
        return VStack(alignment: .leading, spacing: 5) {
            Text(catalog.name(scope.application) + " · " + scope.operation.title).font(.headline)
            Text(verbatim: scope.application.title).font(.caption).foregroundStyle(.secondary)
            Text(verbatim: runtime.keyTitle(scope.key))
            Text(verbatim: scope.key.fingerprint).font(.caption.monospaced())
            Text(item.current.title + "  →  " + item.proposed.title).fontWeight(.medium).foregroundStyle(.orange)
            ForEach(changes.joined.union(changes.left).union(item.groups).sorted(by: { $0.uuidString < $1.uuidString }), id: \.self) { id in
                let label = changes.left.contains(id) ? String(appLocalized: .manageLeft) :
                    changes.joined.contains(id) ? String(appLocalized: .manageJoined) : String(appLocalized: .approvalGroup)
                Text(verbatim: label + " · " + runtime.groupTitle(id)).font(.callout)
                Text(verbatim: id.uuidString).font(.caption.monospaced()).foregroundStyle(.secondary)
            }
            if !item.exceptions.isEmpty {
                Text(String(appLocalized: .manageExcept) + " · " + item.exceptions.map(\.title).sorted().joined(separator: ", "))
                    .font(.caption)
            }
        }.textSelection(.enabled)
    }

    private func review(_ allow: Bool) {
        let ids = selected
        saving = true
        failure = nil
        Task {
            defer { saving = false }
            do {
                try await runtime.handler.reviewChanges(ids, allow: allow)
                selected.subtract(ids)
            } catch { failure = error.localizedDescription }
        }
    }
}

private extension Binding where Value: SetAlgebra & Sendable, Value.Element: Sendable {
    func contains(_ item: Value.Element) -> Binding<Bool> {
        Binding<Bool>(get: { wrappedValue.contains(item) }, set: { include in
            if include { wrappedValue.insert(item) } else { wrappedValue.remove(item) }
        })
    }
}

private struct GroupUnlock: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    @State private var password = ""
    @State private var loading = false
    @State private var failure: String?
    private var vault: VaultStore { runtime.vault }

    var body: some View {
        let revisions = catalog.groups.flatMap { [$0.head, $0.fork].compactMap { $0 } }
        if vault.groupSyncError != nil || revisions.contains(where: { !$0.deleted && vault.groupNames[$0] == nil }) {
            HStack {
                if vault.snapshot.mode == .password {
                    MasterPasswordField(String(appLocalized: .vaultMasterPassword), text: $password)
                        .disabled(loading)
                }
                Button(.manageGroupUnlock) {
                    loading = true
                    failure = nil
                    Task {
                        defer { loading = false; password = "" }
                        do { try await vault.perform(.revealGroups(revisions), password: password.isEmpty ? nil : password) }
                        catch { failure = error.localizedDescription }
                    }
                }.disabled(loading || (vault.snapshot.mode == .password && password.isEmpty))
            }
            .onDisappear { password = "" }
            .onChange(of: runtime.handler.generation) { password = "" }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
    }
}

struct GroupsSection: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog

    var body: some View {
        Section(.manageGroups) {
            Text(.manageGroupHelp).foregroundStyle(.secondary)
            if let failure = runtime.vault.groupSyncError { Text(failure).foregroundStyle(.orange) }
            GroupUnlock(runtime: runtime, catalog: catalog)
            Button(.manageGroupNew, systemImage: "plus") { edit(nil) }
                .disabled(!runtime.vault.snapshot.hasHeader)
        }
        ForEach(catalog.groups) { group in
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text(runtime.groupTitle(group.id)).font(.headline)
                    Text(verbatim: group.id.uuidString).font(.caption.monospaced()).textSelection(.enabled)
                }
                if group.fork != nil { Text(.manageGroupConflict).foregroundStyle(.orange) }
                DisclosureGroup(String(appLocalized: .manageImpact) + " · \(group.members.count)") {
                    MemberNames(runtime: runtime, keys: group.members)
                }
                HStack {
                    Button(.secretListEditButton) { edit(group) }
                        .disabled(!group.head.deleted && runtime.vault.groupNames[group.head] == nil)
                    Button(.manageLocalMembers) { edit(group, local: true) }.disabled(group.fork != nil)
                }
            }
        }
    }

    private func edit(_ group: ManagedGroup?, local: Bool = false) {
        runtime.navigation.editor = .group(GroupEdit(catalog: catalog, group: group, local: local))
    }
}

struct MemberNames: View {
    let runtime: Runtime
    let keys: Set<PolicyKey>
    var body: some View {
        ForEach(keys.sorted { $0.storageKey < $1.storageKey }, id: \.self) { key in
            Text(verbatim: (key.isHardware ? "Secure Enclave · " : "") + runtime.keyTitle(key))
                .font(.callout).textSelection(.enabled)
        }
    }
}

struct GroupEdit {
    let catalog: AuthorizationCatalog
    let group: ManagedGroup?
    let local: Bool
}

struct GroupEditor: View {
    let runtime: Runtime
    let edit: GroupEdit
    let dismiss: () -> Void
    @State private var name: String
    @State private var members: Set<PolicyKey>
    @State private var password = ""
    @State private var deleting = false
    @State private var saving = false
    @State private var failure: String?

    init(runtime: Runtime, edit: GroupEdit, dismiss: @escaping () -> Void) {
        self.runtime = runtime
        self.edit = edit
        self.dismiss = dismiss
        _name = State(initialValue: edit.group.flatMap { runtime.vault.groupNames[$0.head] } ?? "")
        _members = State(initialValue: edit.local ? edit.group?.hardware ?? [] : edit.group?.head.members ?? [])
    }

    private var vault: VaultStore { runtime.vault }
    private var group: ManagedGroup? { edit.group }
    private var available: [ManagedSecret] {
        if edit.local { return runtime.managedKeys.filter(\.id.isHardware) }
        return vault.snapshot.entries.compactMap { ManagedSecret(AnySecret($0.secret)) }
    }
    private var originalMembers: Set<PolicyKey> {
        guard let group else { return [] }
        return edit.local ? group.hardware : group.head.members.union(group.fork?.members ?? [])
    }

    private var unavailable: Set<PolicyKey> {
        originalMembers.union(members).subtracting(available.map(\.id))
    }

    private var missing: Bool {
        let selected = members.intersection(unavailable)
        return edit.local ? !selected.isEmpty : !selected.isSubset(of: originalMembers)
    }

    private var canDeleteOnly: Bool { group?.head.deleted == true || group?.fork?.deleted == true }
    private var needsPassword: Bool { !edit.local && vault.snapshot.mode == .password }
    private var stale: Bool { group.map { !runtime.handler.catalog.groups.contains($0) } ?? false }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "folder.badge.gearshape", title: title,
                             subtitle: edit.local ? String(appLocalized: .manageLocalHelp) : String(appLocalized: .manageGroupHelp))
            if let group {
                Text(verbatim: group.id.uuidString).textSelection(.enabled)
                if let fork = group.fork {
                    Text(.manageGroupConflict).foregroundStyle(.orange)
                    branch(group.head)
                    branch(fork)
                }
            }
            if !canDeleteOnly {
                Section(edit.local ? String(appLocalized: .manageLocalMembers) : String(appLocalized: .workspaceIcloud)) {
                    if !edit.local { TextField(String(appLocalized: .manageGroupName), text: $name) }
                    ForEach(available) { item in
                        Toggle(item.label, isOn: $members.contains(item.id)).toggleStyle(.checkbox)
                        if item.id.isHardware { HardwareRequirementLabel(secret: item.secret) }
                    }
                    if !unavailable.isEmpty {
                        Text(.manageGroupMissing).foregroundStyle(.orange)
                        ForEach(unavailable.sorted { $0.storageKey < $1.storageKey }, id: \.self) { key in
                            Toggle(isOn: $members.contains(key)) {
                                VStack(alignment: .leading) {
                                    Text(verbatim: key.fingerprint).font(.callout.monospaced())
                                    Text(verbatim: key.storageKey).font(.caption).foregroundStyle(.secondary)
                                }.textSelection(.enabled)
                            }.toggleStyle(.checkbox)
                        }
                    }
                }
            }
            if let group {
                let all = edit.local ? group.head.members.union(members) : group.hardware.union(members)
                impacts(group, members: canDeleteOnly ? [] : all)
                if !edit.local && !group.members.isEmpty && !canDeleteOnly {
                    DisclosureGroup(String(appLocalized: .manageGroupDelete) + " · " + String(appLocalized: .manageImpact)) {
                        MemberNames(runtime: runtime, keys: group.members)
                        impactRows(edit.catalog.impacts(group: group.id, members: []))
                    }
                }
            }
            if needsPassword {
                MasterPasswordField(String(appLocalized: .vaultMasterPassword), text: $password)
            }
            if stale { Text(.manageStale).foregroundStyle(.orange) }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                if group != nil && !edit.local {
                    Button(.manageGroupDelete, role: .destructive) { deleting = true }
                        .disabled(stale || (needsPassword && password.isEmpty))
                }
                Spacer()
                Button(.editCancelButton) { dismiss() }.keyboardShortcut(.cancelAction)
                if !canDeleteOnly {
                    Button(group?.fork == nil ? String(appLocalized: .verifySave) : String(appLocalized: .manageGroupPublish)) {
                        save(delete: false)
                    }.buttonStyle(.borderedProminent)
                        .disabled(missing || stale || (!edit.local && name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                                  || (needsPassword && password.isEmpty))
                }
            }.padding().background(.bar)
        }
        .confirmationDialog(String(appLocalized: .manageGroupDeleteHelp), isPresented: $deleting) {
            Button(.manageGroupDelete, role: .destructive) { save(delete: true) }
        }
        .disabled(saving)
        .onDisappear { password = "" }
    }

    private var title: String {
        if edit.local { return String(appLocalized: .manageLocalMembers) }
        return group.map { runtime.groupTitle($0.id) } ?? String(appLocalized: .manageGroupNew)
    }

    private func branch(_ revision: GroupRevision) -> some View {
        let label = revision.deleted ? String(appLocalized: .manageGroupDeleted) :
            vault.groupNames[revision] ?? String(appLocalized: .manageGroupLocked)
        return Section("v\(revision.revision) · " + label) {
            MemberNames(runtime: runtime, keys: revision.members)
        }
    }

    @ViewBuilder private func impacts(_ group: ManagedGroup, members: Set<PolicyKey>) -> some View {
        let rows = edit.catalog.impacts(group: group.id, members: members)
        if !rows.isEmpty {
            Section(.manageAffected) { impactRows(rows) }
        }
    }

    private func impactRows(_ rows: [PolicyImpact]) -> some View {
        ForEach(rows, id: \.self) { change in
            VStack(alignment: .leading) {
                Text(edit.catalog.name(change.subject.application) + " · " + change.subject.operation.title)
                Text(verbatim: change.subject.application.title).font(.caption).foregroundStyle(.secondary)
                Text(runtime.keyTitle(change.subject.key) + " · " + change.before.title + " → " + change.after.title)
                    .font(.callout)
            }
        }
    }

    private func save(delete: Bool) {
        saving = true
        failure = nil
        Task {
            defer { saving = false; password = "" }
            do {
                guard !stale else { failure = String(appLocalized: .manageStale); return }
                if edit.local, let group {
                    try await runtime.handler.setLocalMembers(members, group: group, in: edit.catalog) {
                        Set(available.map(\.id))
                    }
                } else {
                    let keys = delete ? [] : vault.snapshot.entries.compactMap { entry -> VaultSecret? in
                        guard let id = PolicyKey(secret: AnySecret(entry.secret)), members.contains(id) else { return nil }
                        return entry.secret
                    }
                    let preserved = delete ? [] : members.intersection(unavailable).intersection(originalMembers)
                    guard delete || keys.count + preserved.count == members.count else {
                        failure = String(appLocalized: .manageStale)
                        return
                    }
                    let command: VaultStore.Command
                    if let group, let fork = group.fork {
                        command = .resolveGroup(group.head, fork, name: delete ? nil : name, members: keys,
                                                preserving: preserved)
                    } else {
                        command = .saveGroup(name: delete ? nil : name, members: keys, replacing: group?.head,
                                             preserving: preserved)
                    }
                    try await vault.perform(command, password: needsPassword ? password : nil)
                }
                dismiss()
            } catch { failure = error.localizedDescription }
        }
    }
}
