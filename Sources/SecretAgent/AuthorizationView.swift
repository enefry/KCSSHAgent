import SwiftUI
import SecretAgentKit

struct AuthorizationView: View {
    let runtime: Runtime
    @State private var currentTime = Date()
    let activity: Bool
    @State private var rebuilding = false
    @State private var failure: String?
    private var handler: AuthenticationHandler { runtime.handler }

    var body: some View {
        WorkspaceForm {
            if activity {
                activitySection
            } else {
                WorkspaceHeading(icon: "checkmark.shield", title: String(localized: .workspaceAuthorization), subtitle: String(localized: .policySubtitle))
                policySections
            }
        }
        .confirmationDialog(String(localized: .policyResetQuestion), isPresented: $rebuilding) {
            Button(.policyInitialize, role: .destructive) {
                Task {
                    do { try await handler.update(nil) }
                    catch { failure = String(localized: .policySaveFailure) }
                }
            }
        }
        .task {
            while !Task.isCancelled {
                handler.expire()
                currentTime = .now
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
        Section(.policyActive) {
            if handler.grants.isEmpty { Text(.policyEmpty).foregroundStyle(.secondary) }
            ForEach(Array(handler.grants.values)) { grant in
                HStack {
                    RuleLabel(rule: grant.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text(.grantUsage(seconds: grant.remaining, uses: grant.uses)).id(currentTime)
                        if let last = grant.lastUse { Text(last, style: .time).foregroundStyle(.secondary) }
                    }
                    Button(.grantRevoke) { handler.revoke(grant.rule.scope) }
                }
            }
        }
        Section(.policyRules) {
            Text(.policyRulesHelp)
            ForEach(handler.rules) { rule in
                HStack {
                    RuleLabel(rule: rule)
                    Spacer()
                    Text(rule.summary)
                    Button(.secretListEditButton) { runtime.navigation.editor = .rule(rule) }
                }
            }
        }
        Button(.activityShow, systemImage: "clock.arrow.circlepath") {
            runtime.navigation.page = .activity
        }
    }

    @ViewBuilder private var activitySection: some View {
        WorkspaceHeading(icon: "clock.arrow.circlepath", title: String(localized: .workspaceActivity), subtitle: String(localized: .activitySubtitle))
        Section(.activityStatistics) {
            Text(.activityCounts(signed: handler.uses, prompts: handler.confirmations, reused: handler.reuses, sent: runtime.notifier.submitted))
                .monospacedDigit()
        }
        Section(.activityRequests) {
            if handler.activity.isEmpty { Text(.activityEmpty).foregroundStyle(.secondary) }
            ForEach(handler.activity) { event in
                HStack {
                    RuleLabel(rule: event.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text(event.result)
                        Text(event.date, style: .time).foregroundStyle(.secondary)
                    }
                    if event.rule.scope.reusable {
                        Button(.activitySetRule) {
                            let rule = handler.rules.first { $0.id == event.rule.id } ?? event.rule
                            runtime.navigation.editor = .rule(rule)
                        }.disabled(handler.policyUnavailable)
                    }
                }
            }
        }
    }
}

private extension AuthorizationRule {
    var summary: String {
        if denied { return String(localized: .policyDeny) }
        let duration = minutes == 0 ? String(localized: .policyAsk) : String(localized: .policyMinutes(minutes: minutes))
        return duration + " · " + notices.title
    }
}

private extension NoticeMode {
    var title: String {
        switch self {
        case .silent: String(localized: .noticeSilent)
        case .every: String(localized: .noticeEvery)
        case .first: String(localized: .noticeFirst)
        case .summary: String(localized: .noticeSummary)
        }
    }
}

private struct RuleLabel: View {
    let rule: AuthorizationRule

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
                Text(rule.scope.operationTitle).font(.callout).textSelection(.enabled)
                Text(rule.scope.identity.last ?? "").font(.caption).foregroundStyle(.secondary)
                if let reason = rule.scope.restrictionReason {
                    Text(reason).font(.callout).foregroundStyle(.orange)
                }
            }
        }
    }
}

struct RuleEditor: View {
    let handler: AuthenticationHandler
    @State var rule: AuthorizationRule
    let dismiss: () -> Void
    @State private var error: String?
    @State private var saving = false
    private var existing: AuthorizationRule? { handler.rules.first { $0.id == rule.id } }

    var body: some View {
        WorkspaceForm {
            WorkspaceHeading(icon: "checkmark.shield", title: String(localized: .policyEdit), subtitle: rule.app + " · " + rule.key)
            Section(.policyScope) {
                LabeledContent(String(localized: .policyTarget), value: rule.scope.operationTitle)
                LabeledContent(String(localized: .keyFingerprint)) {
                    Text(rule.scope.fingerprint).font(.system(.callout, design: .monospaced))
                }
                LabeledContent(String(localized: .policyApp), value: rule.scope.identity.joined(separator: " → "))
                LabeledContent(String(localized: .policyOriginal), value: existing?.summary ?? String(localized: .policyDefault))
            }.textSelection(.enabled)
            Section(.policyTitle) {
                Toggle(.policyAlwaysDeny, isOn: $rule.denied)
                if !rule.denied {
                    Picker(.policyDuration, selection: $rule.minutes) {
                        ForEach(AuthorizationRule.durations, id: \.self) { duration in
                            Text(duration == 0 ? String(localized: .policyAsk) : String(localized: .policyMinutes(minutes: duration))).tag(duration)
                        }
                    }
                    Picker(.noticeSuccess, selection: $rule.notices) {
                        ForEach(NoticeMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    Text(.policyDurationHelp)
                        .foregroundStyle(.secondary)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .safeAreaInset(edge: .bottom) {
            ViewThatFits(in: .horizontal) {
                HStack { removeButton; Spacer(); saveButtons }
                VStack(alignment: .leading, spacing: 12) {
                    removeButton
                    HStack { Spacer(); saveButtons }
                }
            }
            .padding(.horizontal, 28).padding(.vertical, 16).background(.bar)
        }
        .disabled(saving)
    }

    @ViewBuilder private var removeButton: some View {
        if existing != nil { Button(.policyRemoveReset, role: .destructive) { save(true) } }
    }

    @ViewBuilder private var saveButtons: some View {
        Button(.editCancelButton) { dismiss() }.keyboardShortcut(.cancelAction)
        Button(.verifySave) { save(false) }.buttonStyle(.borderedProminent)
    }

    private func save(_ remove: Bool) {
        saving = true
        Task {
            defer { saving = false }
            do { try await handler.update(rule, remove: remove); dismiss() }
            catch { self.error = String(localized: .policyEditFailure) }
        }
    }
}
