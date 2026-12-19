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
                WorkspaceHeading(icon: "checkmark.shield", title: "应用授权", subtitle: "仅对这台 Mac 生效，默认每次确认。")
                policySections
            }
        }
        .confirmationDialog("将本机授权重置为逐次确认？", isPresented: $rebuilding) {
            Button("重新认证并初始化", role: .destructive) {
                Task {
                    do { try await handler.update(nil) }
                    catch { failure = "未能提交策略，请检查本机认证和钥匙串权限。" }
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
            Section("本机授权不可用") {
                if let reason = handler.policyError { Text(reason).foregroundStyle(.orange) }
                Text("首次使用需确认初始化。如果已有策略，请先重试读取。重建将丢弃旧规则，包括拒绝项，所有受保护密钥恢复逐次确认。")
                HStack {
                    Button("重试读取") { handler.retryPolicy() }
                    Button("初始化或重建…") { rebuilding = true }
                }
                if let failure { Text(failure).foregroundStyle(.red) }
            }
        }
        Section("当前授权") {
            if handler.grants.isEmpty { Text("暂无计时授权").foregroundStyle(.secondary) }
            ForEach(Array(handler.grants.values)) { grant in
                HStack {
                    RuleLabel(rule: grant.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text("剩余 \(grant.remaining) 秒 · 已用 \(grant.uses) 次").id(currentTime)
                        if let last = grant.lastUse { Text(last, style: .time).foregroundStyle(.secondary) }
                    }
                    Button("撤销") { handler.revoke(grant.rule.scope) }
                }
            }
        }
        Section("本机规则") {
            Text("首次使用默认逐次确认。请从最近活动中选择经过验证的来源。授权覆盖该应用经同一工具链访问同一目标的脚本和项目。")
            ForEach(handler.rules) { rule in
                HStack {
                    RuleLabel(rule: rule)
                    Spacer()
                    Text(rule.summary)
                    Button("编辑") { runtime.navigation.editor = .rule(rule) }
                }
            }
        }
        Button("查看最近活动", systemImage: "clock.arrow.circlepath") {
            runtime.navigation.page = .activity
        }
    }

    @ViewBuilder private var activitySection: some View {
        WorkspaceHeading(icon: "clock.arrow.circlepath", title: "最近活动", subtitle: "仅保留本次运行的记录，锁定后清除。")
        Section("签名统计") {
            Text("签名 \(handler.uses) 次    请求认证 \(handler.confirmations) 次    复用 \(handler.reuses) 次    已提交通知 \(runtime.notifier.submitted) 条")
                .monospacedDigit()
        }
        Section("最近请求") {
            if handler.activity.isEmpty { Text("当前没有签名记录").foregroundStyle(.secondary) }
            ForEach(handler.activity) { event in
                HStack {
                    RuleLabel(rule: event.rule)
                    Spacer()
                    VStack(alignment: .trailing) {
                        Text(event.result)
                        Text(event.date, style: .time).foregroundStyle(.secondary)
                    }
                    if event.rule.scope.reusable {
                        Button("设置规则") {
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
        if denied { return "拒绝" }
        let duration = minutes == 0 ? "逐次确认" : "\(minutes) 分钟"
        return duration + " · " + notices.title
    }
}

private extension NoticeMode {
    var title: String {
        switch self {
        case .silent: "不发送成功通知"
        case .every: "每次提示"
        case .first: "仅首次提示"
        case .summary: "汇总提示"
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
                Text(rule.scope.operation).font(.callout).textSelection(.enabled)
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
            WorkspaceHeading(icon: "checkmark.shield", title: "编辑应用授权", subtitle: rule.app + " · " + rule.key)
            Section("授权范围") {
                LabeledContent("目标", value: rule.scope.operation)
                LabeledContent("指纹") {
                    Text(rule.scope.fingerprint).font(.system(.callout, design: .monospaced))
                }
                LabeledContent("应用", value: rule.scope.identity.joined(separator: " → "))
                LabeledContent("原规则", value: existing?.summary ?? "逐次确认 · 汇总提示")
            }.textSelection(.enabled)
            Section("授权策略") {
                Toggle("始终拒绝此范围的请求", isOn: $rule.denied)
                if !rule.denied {
                    Picker("授权时间", selection: $rule.minutes) {
                        ForEach(AuthorizationRule.durations, id: \.self) { duration in
                            Text(duration == 0 ? "每次确认" : "\(duration) 分钟").tag(duration)
                        }
                    }
                    Picker("成功通知", selection: $rule.notices) {
                        ForEach(NoticeMode.allCases, id: \.self) { Text($0.title).tag($0) }
                    }
                    Text("从首次成功签名起计时，后续请求不会续期。授权期间该应用的其他脚本也可能使用此密钥。")
                        .foregroundStyle(.secondary)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .safeAreaInset(edge: .bottom) {
            HStack {
                if existing != nil { Button("移除并恢复逐次确认", role: .destructive) { save(true) } }
                Spacer()
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("验证并保存") { save(false) }.buttonStyle(.borderedProminent)
            }
            .padding(.horizontal, 28).padding(.vertical, 16).background(.bar)
        }
        .disabled(saving)
    }

    private func save(_ remove: Bool) {
        saving = true
        Task {
            defer { saving = false }
            do { try await handler.update(rule, remove: remove); dismiss() }
            catch { self.error = "本次修改未生效。请检查授权策略状态或重新验证。" }
        }
    }
}
