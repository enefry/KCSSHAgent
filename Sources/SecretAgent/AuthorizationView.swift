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
        WorkspaceForm {
            if activity {
                activitySection
            } else {
                WorkspaceHeading(icon: "checkmark.shield", title: String(localized: .workspaceAuthorization), subtitle: String(localized: .manageHelp))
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
                    if event.rule.canSave, let verified = event.rule.applicationRule {
                        Button(.activitySetRule) {
                            let state = handler.catalog
                            let saved = state.rule(verified.application, verified.scope)
                            runtime.navigation.editor = .rule(PolicyDraft(state, rule: saved ?? verified))
                        }.disabled(handler.policyUnavailable)
                    }
                }
            }
        }
    }
}

extension NoticeMode {
    var title: String {
        switch self {
        case .silent: String(localized: .noticeSilent)
        case .every: String(localized: .noticeEvery)
        case .first: String(localized: .noticeFirst)
        case .summary: String(localized: .noticeSummary)
        }
    }
}

struct RuleLabel: View {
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
