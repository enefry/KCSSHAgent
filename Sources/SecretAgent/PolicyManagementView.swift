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
        let label = group.map { vault.groupNames[$0.head] ?? String(appLocalized: .manageGroupLocked) }
        return (label ?? String(appLocalized: .manageGroupDeleted)) + " · " + id.uuidString.prefix(8)
    }

    func scopeTitle(_ scope: PolicyScope) -> String {
        switch scope {
        case .all: String(appLocalized: .approvalAll)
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
    var title: String { self == .login ? String(appLocalized: .approvalLogin) : String(appLocalized: .approvalSignature) }
}

private struct GrantUsage: View {
    let grant: AuthenticationHandler.Grant

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            if let seconds = grant.remaining {
                if seconds >= 3600 {
                    let end = timeline.date.addingTimeInterval(Double(seconds))
                    let until = String(appLocalized: .policyUntil(time: end.formatted(date: .abbreviated, time: .shortened)))
                    Text(until + " · " + String(appLocalized: .grantUses(uses: grant.uses)))
                } else {
                    Text(.grantUsage(seconds: seconds, uses: grant.uses))
                }
            } else {
                Text(PolicyDecision.forever.title + " · " + String(appLocalized: .grantUses(uses: grant.uses)))
            }
        }.monospacedDigit()
    }
}

extension ResolvedPolicy {
    var title: String {
        switch self {
        case .matched(let decision): decision.title
        case .chooseUpTo(let limit): String(appLocalized: .approvalFirst) + " ≤ " + limit.title
        case .unmatched: String(appLocalized: .manageNoRule)
        case .singleRequest: String(appLocalized: .approvalOnceDuration)
        case .unavailable: String(appLocalized: .policyUnavailableTitle)
        }
    }
}

struct HardwareRequirementLabel: View {
    let secret: AnySecret
    var title: String {
        switch secret.authenticationRequirement {
        case .biometryCurrent: String(appLocalized: .manageTouch)
        case .presenceRequired: String(appLocalized: .managePresence)
        case .notRequiredAfterFirstUnlock, .notRequiredWhileUnlocked: String(appLocalized: .manageNoPresence)
        case .unknown: String(appLocalized: .manageUnknown)
        }
    }
    var body: some View {
        Label(String(appLocalized: .manageHardware) + " · " + title, systemImage: "cpu")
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
                Text(String(appLocalized: .managePending) + " \(catalog.pending.count)").tag(AuthorizationTab.changes)
            }.labelsHidden().pickerStyle(.segmented)
            if navigation.authorizationTab != .changes {
                HStack {
                    Button(.manageAdd, systemImage: "plus.app") { selecting = true }
                    Spacer()
                    Button(String(appLocalized: .manageChanges) + " (\(catalog.pending.count))") {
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
                // A request may have taken the user directly to this key.
                let ordered = apps.filter { $0 == navigation.authorizationApp } + apps.filter { $0 != navigation.authorizationApp }
                ForEach(ordered, id: \.self) { app in
                    EffectiveKeySection(runtime: runtime, catalog: catalog, key: key, app: app, byApp: false)
                }
                active(grants.filter { $0.rule.applicationRule?.scope.key == key })
            }
        }
    }

    private func active(_ list: [AuthenticationHandler.Grant]) -> some View {
        Section(.policyActive) {
            if list.isEmpty { Text(.policyEmpty).foregroundStyle(.secondary) }
            ForEach(list.sorted { ($0.remaining ?? .max) < ($1.remaining ?? .max) }) { grant in
                HStack {
                    RuleLabel(rule: grant.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        GrantUsage(grant: grant)
                        if grant.needsUnlock { Text(.approvalRestoring).font(.caption) }
                        if let last = grant.lastUse { Text(last, style: .time).foregroundStyle(.secondary) }
                    }
                    Button(.grantRevoke) { runtime.handler.revoke(grant.rule.scope) }
                }
                DisclosureGroup(String(appLocalized: .approvalSource)) {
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
                            Text(String(appLocalized: .manageEffective) + " · " + result.policy.title).font(.headline)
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
                Text(String(appLocalized: .manageExact) + " · " + actual.policy.title).font(.headline)
            } else if key != nil {
                Text(rule.scope.key == nil ? String(appLocalized: .manageInherited) : String(appLocalized: .manageDirect))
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
    private(set) var activity: AuthorizationRule?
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

    init?(_ catalog: AuthorizationCatalog, activity: AuthorizationRule) {
        guard activity.canSave, let rule = activity.applicationRule,
              case .exact(let key, let target) = rule.scope, target.isValid else { return nil }
        self.init(catalog, app: rule.application, name: activity.app, key: key)
        self.activity = activity
        operation = target.operation
        range = .exact
        switch target {
        case .login(let user, let fingerprint):
            username = user
            host = fingerprint
        case .signature(let value): namespace = value
        }
        selectPolicy()
    }

    // Start from the current policy, never a decision recorded at signing time.
    mutating func selectPolicy() {
        if let scope, let saved = catalog.rule(app, scope) {
            decision = saved.decision
            notices = saved.notices
        } else if activity != nil, range == .exact, let key {
            let current = catalog.exact(app, key: key, target: exactTarget)
            if case .matched(let value) = current.policy { decision = value }
            else { decision = .ask }
            notices = current.notices ?? .summary
        } else {
            decision = .ask
            notices = .summary
        }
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
    private var removeTitle: LocalizedStringResource { draft.activity == nil ? .policyRemoveReset : .policyRemove }
    private var rangeTitle: String {
        if case .group(let id) = draft.range { return runtime.groupTitle(id) }
        return draft.range.displayName
    }

    var body: some View {
        WorkspaceForm {
            if let activity = draft.activity, let key = draft.key {
                activitySummary(activity, key: key)
            } else {
                WorkspaceHeading(icon: "checkmark.shield", title: String(appLocalized: .policyEdit), subtitle: draft.name)
                ruleDetails
            }
            policyControls
            if let scope = draft.scope, draft.activity == nil || draft.range != .exact { impact(scope) }
            if draft.invalidTarget {
                Text(draft.operation == .login ? String(appLocalized: .manageLoginFormat) : String(appLocalized: .manageNamespaceFormat))
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            if let failure { Text(failure).foregroundStyle(.red) }
        }
        .onAppear {
            if draft.key == nil { draft.key = runtime.managedKeys.first?.id }
            if draft.fixed == nil, existing != nil { draft.selectPolicy() }
        }
        .onChange(of: draft.scope) { _, _ in
            guard draft.fixed == nil else { return }
            draft.selectPolicy()
        }
        .safeAreaInset(edge: .bottom) { actions }
        .confirmationDialog(String(appLocalized: .manageConfirmDelete), isPresented: $deleting) {
            Button(removeTitle, role: .destructive) { save(true) }
        }
        .interactiveDismissDisabled(saving)
        .disabled(saving)
    }

    @ViewBuilder private func activitySummary(_ activity: AuthorizationRule, key: PolicyKey) -> some View {
        let effective = runtime.handler.catalog.exact(draft.app, key: key, target: draft.exactTarget)
        Section(.policyEdit) {
            RuleLabel(rule: activity)
            LabeledContent(String(appLocalized: .manageEffective), value: effective.policy.title)
            if effective.limited { Text(.approvalRetained).foregroundStyle(.orange) }
            if let grant = runtime.handler.grants[activity.scope], grant.uses > 0 {
                HStack {
                    GrantUsage(grant: grant)
                    Spacer()
                    Button(.grantRevoke, role: .destructive) { runtime.handler.revoke(activity.scope) }
                }
            }
        }
    }

    private var ruleDetails: some View {
        Section(.policyScope) {
            LabeledContent(String(appLocalized: .policyApp), value: draft.app.title).textSelection(.enabled)
            if draft.fixed == nil {
                controls
            } else if let scope = draft.scope {
                LabeledContent(String(appLocalized: .manageOperation), value: draft.operation.title)
                Text(verbatim: runtime.scopeTitle(scope)).textSelection(.enabled)
            }
            if let existing {
                LabeledContent(String(appLocalized: .policyOriginal), value: existing.decision.title + " · " + existing.notices.title)
            }
        }
    }

    private var policyControls: some View {
        Section(.policyTitle) {
            Picker(.policyDuration, selection: $draft.decision) {
                ForEach(PolicyDecision.allCases, id: \.self) { value in Text(value.title).tag(value) }
            }
            if draft.activity != nil {
                DisclosureGroup {
                    rangePicker
                    noticesPicker
                } label: {
                    LabeledContent(String(appLocalized: .createSecretAdvancedLabel), value: rangeTitle)
                }
                if draft.range != .exact, existing != nil {
                    Text(.approvalOverride).foregroundStyle(.orange)
                }
            } else {
                noticesPicker
            }
            if draft.decision == .forever {
                Text(.policyForeverHelp).foregroundStyle(.secondary)
            }
            Text(.manageSaveHelp).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder private var noticesPicker: some View {
        if draft.decision != .deny {
            Picker(.noticeSuccess, selection: $draft.notices) {
                ForEach(NoticeMode.allCases, id: \.self) { Text($0.title).tag($0) }
            }
        }
    }

    private var actions: some View {
        HStack {
            if existing != nil { Button(removeTitle, role: .destructive) { deleting = true } }
            Spacer()
            Button(.editCancelButton) { dismiss() }.keyboardShortcut(.cancelAction)
            Button(.verifySave) { save(false) }.buttonStyle(.borderedProminent).disabled(draft.scope == nil || draft.invalidTarget)
        }.padding().background(.bar)
    }

    private var rangePicker: some View {
        Picker(.approvalRange, selection: $draft.range) {
            Text(.approvalExact).tag(ApprovalRange.exact)
            Text(.approvalKey).tag(ApprovalRange.key)
            ForEach(draft.catalog.groups.filter { group in
                group.fork == nil && (draft.activity == nil || draft.key.map(group.members.contains) == true)
            }) { group in
                Text(runtime.groupTitle(group.id)).tag(ApprovalRange.group(group.id))
            }
            Text(.approvalAll).tag(ApprovalRange.all)
        }
    }

    @ViewBuilder private var controls: some View {
        Picker(.manageOperation, selection: $draft.operation) {
            Text(.approvalLogin).tag(PolicyOperation.login)
            Text(.approvalSignature).tag(PolicyOperation.signature)
        }
        rangePicker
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
                TextField(String(appLocalized: .manageUser), text: $draft.username)
                TextField(String(appLocalized: .manageHost), text: $draft.host, prompt: Text("SHA256:…"))
            } else { TextField(String(appLocalized: .manageNamespace), text: $draft.namespace) }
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
