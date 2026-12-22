import SwiftUI
import SecretAgentKit
import SecretKit

struct AuthorizationView: View {
    let runtime: Runtime
    let activity: Bool
    @State private var rebuilding = false
    @State private var failure: String?
    private var handler: AuthenticationHandler { runtime.handler }

    var body: some View {
        @Bindable var navigation = runtime.navigation
        WorkspaceForm {
            if activity {
                activitySection
            } else {
                WorkspaceHeading(icon: "checkmark.shield", title: String(appLocalized: .workspaceAuthorization), subtitle: String(appLocalized: .manageHelp))
                policySections
            }
        }
        .sheet(item: $navigation.activityEvent) { event in
            ActivityAuthorization(runtime: runtime, rule: event.rule)
        }
        .confirmationDialog(String(appLocalized: .policyResetQuestion), isPresented: $rebuilding) {
            Button(.policyInitialize, role: .destructive) {
                Task {
                    do { try await handler.update(nil) }
                    catch { failure = String(appLocalized: .policySaveFailure) }
                }
            }
        }
        .task {
            while !Task.isCancelled {
                handler.expire()
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    @ViewBuilder private var policySections: some View {
        if handler.policyUnavailable {
            Section(.policyUnavailableTitle) {
                if let reason = handler.policyError { Text(reason).foregroundStyle(.orange) }
                Text(.policyResetWarning)
                HStack {
                    Button(.policyReload) { handler.retryPolicy() }
                    Button(.policyRebuild) { rebuilding = true }
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
        }
        if !handler.policyUnavailable {
            AuthorizationBrowser(runtime: runtime, catalog: handler.catalog)
        }
        Button(.activityShow, systemImage: "clock.arrow.circlepath") {
            runtime.navigation.page = .activity
        }
    }

    @ViewBuilder private var activitySection: some View {
        WorkspaceHeading(icon: "clock.arrow.circlepath", title: String(appLocalized: .workspaceActivity), subtitle: String(appLocalized: .activitySubtitle))
        Section(.activityStatistics) {
            Text(.activityCounts(signed: handler.uses, prompts: handler.confirmations, reused: handler.reuses, sent: runtime.notifier.submitted))
                .monospacedDigit()
        }
        Section(.activityRequests) {
            if handler.activity.isEmpty { Text(.activityEmpty).foregroundStyle(.secondary) }
            ForEach(handler.activity) { event in
                Button {
                    runtime.navigation.activityEvent = event
                } label: {
                    HStack {
                        RuleLabel(rule: event.rule, selectable: false)
                        Spacer()
                        VStack(alignment: .trailing) {
                            Text(event.result)
                            Text(event.date, style: .time).foregroundStyle(.secondary)
                        }
                        Image(systemName: "chevron.right").foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help(event.rule.canSave ? String(appLocalized: .activitySetRule) : String(appLocalized: .manageDetail))
            }
        }
    }
}

struct ActivityAuthorization: View {
    let runtime: Runtime
    let rule: AuthorizationRule
    private var navigation: WorkspaceNavigation { runtime.navigation }

    var body: some View {
        content.frame(width: 560, height: rule.canSave ? 500 : 340)
    }

    @ViewBuilder private var content: some View {
        if !runtime.handler.policyUnavailable,
           let draft = PolicyDraft(runtime.handler.catalog, activity: rule) {
            ManagedRuleEditor(runtime: runtime, draft: draft) { navigation.activityEvent = nil }
        } else {
            WorkspaceForm {
                Section {
                    RuleLabel(rule: rule)
                    if runtime.handler.policyUnavailable {
                        Text(.policyUnavailableTitle).foregroundStyle(.orange)
                    } else if !rule.canSave {
                        LabeledContent(String(appLocalized: .policyTitle),
                                       value: rule.denied ? String(appLocalized: .policyDeny) : String(appLocalized: .approvalOnceDuration))
                    }
                }
                if let key = rule.managementKey {
                    Section(.certificateDetailSha256PublicKeyFingerprintLabel) {
                        Text(verbatim: key.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                    }
                }
            }
            .safeAreaInset(edge: .bottom) {
                HStack {
                    Button(.manageDetail, systemImage: "checkmark.shield") {
                        navigation.activityEvent = nil
                        navigation.authorizationApp = rule.application
                        if let key = rule.managementKey, runtime.managedKeys.contains(where: { $0.id == key }) {
                            navigation.showAuthorizations(key)
                        } else {
                            navigation.authorizationTab = .application
                            navigation.page = .authorization
                        }
                    }
                    Spacer()
                    Button(.approvalDismiss) { navigation.activityEvent = nil }.keyboardShortcut(.cancelAction)
                }.padding().background(.bar)
            }
        }
    }
}

extension NoticeMode {
    var title: String {
        switch self {
        case .silent: String(appLocalized: .noticeSilent)
        case .every: String(appLocalized: .noticeEvery)
        case .first: String(appLocalized: .noticeFirst)
        case .summary: String(appLocalized: .noticeSummary)
        }
    }
}

struct RuleLabel: View {
    let rule: AuthorizationRule
    var selectable = true

    // A signed process path points at the executable. Use the enclosing app only
    // for the icon, never for matching the stored authorization.
    private var iconPath: String? {
        guard let path = rule.scope.executableChain.last, path.hasPrefix("/") else { return nil }
        if let suffix = path.range(of: ".app/Contents/", options: .backwards) {
            return String(path[..<suffix.lowerBound]) + ".app"
        }
        return path
    }

    var body: some View {
        HStack {
            if let iconPath {
                Image(nsImage: NSWorkspace.shared.icon(forFile: iconPath)).resizable().frame(width: 30, height: 30)
            }
            VStack(alignment: .leading, spacing: 3) {
                Text("\(rule.app) · \(rule.key) …\(rule.scope.fingerprint.suffix(10))").font(.headline)
                if selectable {
                    Text(rule.scope.operationTitle).font(.callout).textSelection(.enabled)
                } else {
                    Text(rule.scope.operationTitle).font(.callout)
                }
                Text(rule.scope.identity.last ?? "").font(.caption).foregroundStyle(.secondary)
                if let reason = rule.scope.restrictionReason {
                    Text(reason).font(.callout).foregroundStyle(.orange)
                }
            }
        }
    }
}
