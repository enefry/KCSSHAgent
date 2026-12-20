import SwiftUI
import SecretAgentKit
import SecretKit
import VaultKit
import UniformTypeIdentifiers

enum AuthorizationTab: Hashable { case application, key, global, groups, changes }

struct ManagedSecret: Identifiable {
    let id: PolicyKey
    let secret: AnySecret
    var label: String { secret.name + " · …" + id.fingerprint.suffix(10) }

    init?(_ secret: AnySecret) {
        guard let key = PolicyKey(secret: secret) else { return nil }
        id = key
        self.secret = secret
    }
}

extension Runtime {
    var managedKeys: [ManagedSecret] {
        let library = vault.secrets.map { AnySecret($0) }
        return (library + hardwareStores.flatMap(\.secrets)).compactMap(ManagedSecret.init)
            .sorted { $0.label.localizedStandardCompare($1.label) == .orderedAscending }
    }

    func keyTitle(_ key: PolicyKey) -> String {
        managedKeys.first { $0.id == key }?.label ?? key.fingerprint
    }

    func groupTitle(_ id: UUID) -> String {
        let group = handler.catalog.groups.first { $0.id == id }
        let label = group.map { vault.groupNames[$0.head] ?? String(localized: .manageGroupLocked) }
        return (label ?? String(localized: .manageGroupDeleted)) + " · " + id.uuidString.prefix(8)
    }

    func scopeTitle(_ scope: PolicyScope) -> String {
        switch scope {
        case .all: String(localized: .approvalAll)
        case .group(let id, _): groupTitle(id)
        case .key(let key, _): keyTitle(key)
        case .exact(let key, let target): keyTitle(key) + " · " + target.title
        }
    }
}

extension SigningIdentity {
    var title: String { authority + ":" + identifier }
}

extension PolicyTarget {
    var title: String {
        switch self {
        case .login(let user, let host): "\(user) @ \(host)"
        case .signature(let namespace): "SSHSIG · " + namespace
        }
    }
}

extension PolicyOperation {
    var title: String { self == .login ? String(localized: .approvalLogin) : String(localized: .approvalSignature) }
}

extension PolicyDecision {
    var title: String {
        switch self {
        case .deny: String(localized: .policyDeny)
        case .ask: String(localized: .policyAsk)
        default: String(localized: .policyMinutes(minutes: rawValue))
        }
    }
}

extension ResolvedPolicy {
    var title: String {
        switch self {
        case .matched(let decision): decision.title
        case .chooseUpTo(let limit): String(localized: .approvalFirst) + " ≤ " + limit.title
        case .unmatched: String(localized: .manageNoRule)
        case .singleRequest: String(localized: .approvalOnceDuration)
        case .unavailable: String(localized: .policyUnavailableTitle)
        }
    }
}

struct HardwareRequirementLabel: View {
    let secret: AnySecret
    var title: String {
        switch secret.authenticationRequirement {
        case .biometryCurrent: String(localized: .manageTouch)
        case .presenceRequired: String(localized: .managePresence)
        case .notRequiredAfterFirstUnlock, .notRequiredWhileUnlocked: String(localized: .manageNoPresence)
        case .unknown: String(localized: .manageUnknown)
        }
    }
    var body: some View {
        Label(String(localized: .manageHardware) + " · " + title, systemImage: "cpu")
            .font(.callout).foregroundStyle(.secondary)
    }
}

struct KeyAuthorizationLink: View {
    let runtime: Runtime
    let key: PolicyKey
    var body: some View {
        Section {
            Button(.manageDetail, systemImage: "checkmark.shield") { runtime.navigation.showAuthorizations(key) }
        }
    }
}

struct AuthorizationBrowser: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    @State private var selecting = false
    @State private var failure: String?
    private var navigation: WorkspaceNavigation { runtime.navigation }
    private var keys: [ManagedSecret] { runtime.managedKeys }
    private var grants: [AuthenticationHandler.Grant] { runtime.handler.activeGrants }
    private var apps: [SigningIdentity] {
        let active = grants.compactMap { $0.rule.applicationRule?.application }
        return catalog.applications.union(active).sorted { $0.title < $1.title }
    }

    var body: some View {
        @Bindable var navigation = navigation
        Section {
            Picker(.manageLabel, selection: $navigation.authorizationTab) {
                Text(.manageByApp).tag(AuthorizationTab.application)
                Text(.manageByKey).tag(AuthorizationTab.key)
                Text(.manageGlobal).tag(AuthorizationTab.global)
                Text(.manageGroups).tag(AuthorizationTab.groups)
                Text(String(localized: .managePending) + " \(catalog.pending.count)").tag(AuthorizationTab.changes)
            }.labelsHidden().pickerStyle(.segmented)
            if navigation.authorizationTab != .changes {
                HStack {
                    Button(.manageAdd, systemImage: "plus.app") { selecting = true }
                    Spacer()
                    Button(String(localized: .manageChanges) + " (\(catalog.pending.count))") {
                        navigation.authorizationTab = .changes
                    }.disabled(catalog.pending.isEmpty)
                }
            }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .fileImporter(isPresented: $selecting, allowedContentTypes: [.applicationBundle]) { result in
            if case .success(let url) = result { add(url) }
        }
        switch navigation.authorizationTab {
        case .application: applicationSection
        case .key: keySection
        case .global: active(grants)
        case .groups: GroupsSection(runtime: runtime, catalog: catalog)
        case .changes: ReviewSection(runtime: runtime, catalog: catalog)
        }
    }

    private func add(_ url: URL) {
        failure = nil
        let ticket = navigation.editID
        Task {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                let identity = try await Task.detached(priority: .userInitiated) {
                    try SigningIdentity.validatedApplication(at: url)
                }.value
                guard navigation.page == .authorization, navigation.editID == ticket, runtime.canNavigate else { return }
                let name = url.deletingPathExtension().lastPathComponent
                navigation.editor = .rule(PolicyDraft(runtime.handler.catalog, app: identity, name: name,
                    url: url, key: navigation.authorizationTab == .key ? navigation.authorizationKey : nil))
            } catch { failure = error.localizedDescription }
        }
    }

    @ViewBuilder private var applicationSection: some View {
        @Bindable var navigation = navigation
        if apps.isEmpty { Text(.manageEmpty).foregroundStyle(.secondary) }
        else {
            Section {
                Picker(.policyApp, selection: $navigation.authorizationApp) {
                    ForEach(apps, id: \.self) { app in
                        Text(catalog.name(app) + " · " + app.title).tag(Optional(app))
                    }
                }
                .onChange(of: apps, initial: true) { _, values in
                    if !values.contains(where: { $0 == navigation.authorizationApp }) { navigation.authorizationApp = values.first }
                }
                if let app = navigation.authorizationApp, apps.contains(app) {
                    Button(.managePreset) {
                        navigation.editor = .rule(PolicyDraft(catalog, app: app, name: catalog.name(app)))
                    }
                }
            }
            if let app = navigation.authorizationApp {
                ForEach([PolicyOperation.login, .signature], id: \.self) { op in
                    let rules = catalog.rules.filter { $0.application == app && $0.scope.operation == op }
                    if !rules.isEmpty {
                        Section(op.title) {
                            ForEach(rules, id: \.scope) { rule in
                                PolicyRow(runtime: runtime, catalog: catalog, rule: rule, key: nil)
                            }
                        }
                    }
                }
                ForEach(keys) { item in
                    EffectiveKeySection(runtime: runtime, catalog: catalog, key: item.id, app: app, byApp: true)
                }
                active(grants.filter { $0.rule.applicationRule?.application == app })
            }
        }
    }

    @ViewBuilder private var keySection: some View {
        @Bindable var navigation = navigation
        if keys.isEmpty { Text(.manageEmpty).foregroundStyle(.secondary) }
        else {
            Section {
                Picker(.manageKey, selection: $navigation.authorizationKey) {
                    ForEach(keys) { item in Text(item.label).tag(Optional(item.id)) }
                }
                .onChange(of: keys.map(\.id), initial: true) { _, values in
                    if !values.contains(where: { $0 == navigation.authorizationKey }) { navigation.authorizationKey = values.first }
                }
                if let item = keys.first(where: { $0.id == navigation.authorizationKey }) {
                    Text(verbatim: item.id.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                    if item.id.isHardware { HardwareRequirementLabel(secret: item.secret) }
                }
            }
            if let key = navigation.authorizationKey {
                ForEach(apps, id: \.self) { app in
                    EffectiveKeySection(runtime: runtime, catalog: catalog, key: key, app: app, byApp: false)
                }
                active(grants.filter { $0.rule.applicationRule?.scope.key == key })
            }
        }
    }

    private func active(_ list: [AuthenticationHandler.Grant]) -> some View {
        Section(.policyActive) {
            if list.isEmpty { Text(.policyEmpty).foregroundStyle(.secondary) }
            ForEach(list.sorted { $0.remaining < $1.remaining }) { grant in
                HStack {
                    RuleLabel(rule: grant.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        TimelineView(.periodic(from: .now, by: 1)) { _ in
                            Text(.grantUsage(seconds: grant.remaining, uses: grant.uses)).monospacedDigit()
                        }
                        if grant.needsUnlock { Text(.approvalRestoring).font(.caption) }
                        if let last = grant.lastUse { Text(last, style: .time).foregroundStyle(.secondary) }
                    }
                    Button(.grantRevoke) { runtime.handler.revoke(grant.rule.scope) }
                }
                DisclosureGroup(String(localized: .approvalSource)) {
                    ForEach(Array(grant.rule.scope.executableChain.enumerated()), id: \.offset) { _, path in
                        Text(verbatim: path).font(.caption).textSelection(.enabled)
                    }
                }
            }
        }
    }
}

private struct EffectiveKeySection: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    let key: PolicyKey
    let app: SigningIdentity
    let byApp: Bool

    var body: some View {
        ForEach([PolicyOperation.login, .signature], id: \.self) { op in
            let applicable = catalog.applicable(to: key, application: app, operation: op)
            let result = catalog.effective(app, key: key, operation: op)
            if !applicable.isEmpty || result.limited || result.policy == .unavailable {
                let title = byApp ? runtime.keyTitle(key) : catalog.name(app) + " · " + app.title
                Section(title + " · " + op.title) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(String(localized: .manageEffective) + " · " + result.policy.title).font(.headline)
                            if result.limited { Text(.approvalRetained).foregroundStyle(.orange) }
                            Text(verbatim: result.sources.map { runtime.scopeTitle($0.scope) }.sorted().joined(separator: " · "))
                                .foregroundStyle(.secondary)
                            if let notices = result.notices { Text(notices.title).font(.caption) }
                        }
                        Spacer()
                        if byApp {
                            Button(.manageByKey) { runtime.navigation.showAuthorizations(key) }
                        } else {
                            Button(.manageByApp) {
                                runtime.navigation.authorizationApp = app
                                runtime.navigation.authorizationTab = .application
                            }
                        }
                    }
                    if !byApp {
                        ForEach(applicable, id: \.scope) { rule in
                            PolicyRow(runtime: runtime, catalog: catalog, rule: rule, key: key)
                        }
                    }
                }
            }
        }
    }
}

private struct PolicyRow: View {
    let runtime: Runtime
    let catalog: AuthorizationCatalog
    let rule: ApplicationRule
    let key: PolicyKey?

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            if case .exact(let reference, let target) = rule.scope {
                let actual = catalog.exact(rule.application, key: reference, target: target)
                Text(String(localized: .manageExact) + " · " + actual.policy.title).font(.headline)
            } else if key != nil {
                Text(rule.scope.key == nil ? String(localized: .manageInherited) : String(localized: .manageDirect))
                    .font(.caption).foregroundStyle(.secondary)
            }
            Text(verbatim: runtime.scopeTitle(rule.scope)).textSelection(.enabled)
            HStack {
                Text(rule.decision.title + (rule.decision == .deny ? "" : " · " + rule.notices.title))
                    .foregroundStyle(.secondary)
                Spacer()
                if let key, rule.scope.key == nil {
                    if catalog.rule(rule.application, .key(key, rule.scope.operation)) == nil {
                        Button(.manageException) {
                            edit(rule.exception(for: key, name: runtime.keyTitle(key)))
                        }
                    }
                    Button(.manageOriginal) { edit(rule) }
                } else {
                    Button(.secretListEditButton) { edit(rule) }
                }
            }
        }
    }

    private func edit(_ item: ApplicationRule) {
        runtime.navigation.editor = .rule(PolicyDraft(catalog, rule: item))
    }
}

struct PolicyDraft {
    let catalog: AuthorizationCatalog
    let app: SigningIdentity
    let name: String
    let url: URL?
    let fixed: PolicyScope?
    var operation: PolicyOperation = .login
    var range: ApprovalRange = .key
    var key: PolicyKey?
    var username = ""
    var host = ""
    var namespace = "git"
    var decision = PolicyDecision.ask
    var notices = NoticeMode.summary

    init(_ catalog: AuthorizationCatalog, app: SigningIdentity, name: String, url: URL? = nil, key: PolicyKey? = nil) {
        self.catalog = catalog
        self.app = app
        self.name = name
        self.url = url
        self.key = key
        fixed = nil
    }

    init(_ catalog: AuthorizationCatalog, rule: ApplicationRule) {
        self.catalog = catalog
        app = rule.application
        name = rule.labels?.app ?? app.identifier
        url = nil
        fixed = rule.scope
        operation = rule.scope.operation
        decision = rule.decision
        notices = rule.notices
        key = rule.scope.key
    }

    var exactTarget: PolicyTarget {
        operation == .login ? .login(user: username, hostFingerprint: host) : .signature(namespace: namespace)
    }

    var invalidTarget: Bool {
        if case .exact(_, let target) = fixed { return !target.isValid }
        return fixed == nil && range == .exact && !exactTarget.isValid
    }

    var scope: PolicyScope? {
        if let fixed { return fixed }
        switch range {
        case .all: return .all(operation)
        case .group(let id): return .group(id, operation)
        case .key: return key.map { .key($0, operation) }
        case .exact:
            guard let key, exactTarget.isValid else { return nil }
            return .exact(key, exactTarget)
        }
    }
}

struct ManagedRuleEditor: View {
    let runtime: Runtime
    @State var draft: PolicyDraft
    let dismiss: () -> Void
    @State private var saving = false
    @State private var failure: String?
    @State private var deleting = false
    private var existing: ApplicationRule? { draft.scope.flatMap { draft.catalog.rule(draft.app, $0) } }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "checkmark.shield", title: String(localized: .policyEdit), subtitle: draft.name)
            Section(.policyScope) {
                LabeledContent(String(localized: .policyApp), value: draft.app.title).textSelection(.enabled)
                if draft.fixed == nil {
                    controls
                } else if let scope = draft.scope {
                    LabeledContent(String(localized: .manageOperation), value: draft.operation.title)
                    Text(verbatim: runtime.scopeTitle(scope)).textSelection(.enabled)
                }
                if let existing {
                    LabeledContent(String(localized: .policyOriginal), value: existing.decision.title + " · " + existing.notices.title)
                }
            }
            Section(.policyTitle) {
                Picker(.policyDuration, selection: $draft.decision) {
                    ForEach(PolicyDecision.allCases, id: \.self) { value in Text(value.title).tag(value) }
                }
                if draft.decision != .deny {
                    Picker(.noticeSuccess, selection: $draft.notices) {
                        ForEach(NoticeMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                }
                Text(.manageSaveHelp).foregroundStyle(.secondary)
            }
            if let scope = draft.scope { impact(scope) }
            if draft.invalidTarget {
                Text(draft.operation == .login ? String(localized: .manageLoginFormat) : String(localized: .manageNamespaceFormat))
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .onAppear {
            if draft.key == nil { draft.key = runtime.managedKeys.first?.id }
            if draft.fixed == nil, let existing {
                draft.decision = existing.decision
                draft.notices = existing.notices
            }
        }
        .onChange(of: draft.scope) { _, _ in
            guard draft.fixed == nil else { return }
            draft.decision = existing?.decision ?? .ask
            draft.notices = existing?.notices ?? .summary
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                if existing != nil { Button(.policyRemoveReset, role: .destructive) { deleting = true } }
                Spacer()
                Button(.editCancelButton) { dismiss() }.keyboardShortcut(.cancelAction)
                Button(.verifySave) { save(false) }.buttonStyle(.borderedProminent).disabled(draft.scope == nil || draft.invalidTarget)
            }.padding().background(.bar)
        }
        .confirmationDialog(String(localized: .manageConfirmDelete), isPresented: $deleting) {
            Button(.policyRemoveReset, role: .destructive) { save(true) }
        }
        .disabled(saving)
    }

    @ViewBuilder private var controls: some View {
        Picker(.manageOperation, selection: $draft.operation) {
            Text(.approvalLogin).tag(PolicyOperation.login)
            Text(.approvalSignature).tag(PolicyOperation.signature)
        }
        Picker(.approvalRange, selection: $draft.range) {
            Text(.approvalExact).tag(ApprovalRange.exact)
            Text(.approvalKey).tag(ApprovalRange.key)
            ForEach(draft.catalog.groups.filter { $0.fork == nil }) { group in
                Text(runtime.groupTitle(group.id)).tag(ApprovalRange.group(group.id))
            }
            Text(.approvalAll).tag(ApprovalRange.all)
        }
        if draft.range == .key || draft.range == .exact {
            if runtime.managedKeys.isEmpty { Text(.manageEmpty) }
            else {
                Picker(.manageKey, selection: $draft.key) {
                    ForEach(runtime.managedKeys) { item in Text(item.label).tag(Optional(item.id)) }
                }
            }
        }
        if draft.range == .exact {
            if draft.operation == .login {
                TextField(String(localized: .manageUser), text: $draft.username)
                TextField(String(localized: .manageHost), text: $draft.host, prompt: Text("SHA256:…"))
            } else { TextField(String(localized: .manageNamespace), text: $draft.namespace) }
        }
    }

    private func impact(_ scope: PolicyScope) -> some View {
        Section(.manageImpact) {
            if case .all = scope { Text(.approvalAllHelp) }
            if case .group(let id, _) = scope {
                Text(.approvalGroupHelp)
                Text(verbatim: id.uuidString).textSelection(.enabled)
            }
            if let key = scope.key {
                Text(verbatim: key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
            }
            if case .group(let id, _) = scope, let group = draft.catalog.groups.first(where: { $0.id == id }) {
                let other = group.members.subtracting(runtime.managedKeys.map(\.id))
                MemberNames(runtime: runtime, keys: other)
            }
            ForEach(runtime.managedKeys.filter { draft.catalog.applies(scope, to: $0.id) }) { item in
                Text(verbatim: item.label)
                if item.id.isHardware { HardwareRequirementLabel(secret: item.secret) }
            }
        }
    }

    private func save(_ remove: Bool) {
        guard let scope = draft.scope else { return }
        let rule = ApplicationRule(application: draft.app, name: draft.name, scope: scope,
            keyName: runtime.managedKeys.first(where: { $0.id == scope.key })?.secret.name ?? scope.key?.storageKey ?? "",
            decision: draft.decision, notices: draft.notices)
        saving = true
        Task {
            let access = draft.url?.startAccessingSecurityScopedResource() == true
            defer {
                if access { draft.url?.stopAccessingSecurityScopedResource() }
                saving = false
            }
            do {
                try await runtime.handler.editRule(rule, in: draft.catalog, remove: remove, selectedApp: draft.url)
                if runtime.navigation.authorizationTab == .application { runtime.navigation.authorizationApp = draft.app }
                dismiss()
            } catch { failure = error.localizedDescription }
        }
    }
}
