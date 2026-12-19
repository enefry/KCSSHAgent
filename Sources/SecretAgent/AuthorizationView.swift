import SwiftUI
import SecretAgentKit

struct AuthorizationView: View {
    let runtime: Runtime
    @State private var currentTime = Date()
    @State private var edit: AuthorizationRule?
    @State private var rebuilding = false
    @State private var failure: String?
    private var handler: AuthenticationHandler { runtime.handler }

    var body: some View {
        Form {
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
                        Button("编辑") { edit = rule }
                    }
                }
            }
            Section("最近活动 · 仅本次运行") {
                Text("签名 \(handler.uses) 次    请求认证 \(handler.confirmations) 次    复用 \(handler.reuses) 次    已提交通知 \(runtime.notifier.submitted) 条")
                    .monospacedDigit()
                ForEach(handler.activity) { event in
                    HStack {
                        RuleLabel(rule: event.rule)
                        Spacer()
                        VStack(alignment: .trailing) {
                            Text(event.result)
                            Text(event.date, style: .time).foregroundStyle(.secondary)
                        }
                        if event.rule.scope.reusable {
                            Button("设置规则") { edit = handler.rules.first { $0.id == event.rule.id } ?? event.rule }
                        }
                    }
                }
            }
        }
        .formStyle(.grouped)
        .sheet(item: $edit) { rule in
            RuleEditor(handler: handler, rule: rule)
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

private struct RuleEditor: View {
    let handler: AuthenticationHandler
    @State var rule: AuthorizationRule
    @Environment(\.dismiss) private var dismiss
    @State private var error: String?
    @State private var saving = false
    private var existing: AuthorizationRule? { handler.rules.first { $0.id == rule.id } }

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("本机应用授权").font(.title2)
            RuleLabel(rule: rule)
            Text(rule.scope.fingerprint).font(.system(.caption, design: .monospaced))
            Text(rule.scope.identity.joined(separator: " → ")).font(.callout)
            Text("原规则　" + (existing?.summary ?? "逐次确认 · 汇总提示"))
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
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                if existing != nil { Button("移除并恢复逐次确认", role: .destructive) { save(true) } }
                Spacer()
                Button("取消") { dismiss() }
                Button("验证并保存") { save(false) }.buttonStyle(.borderedProminent)
            }
        }.disabled(saving).padding(24).frame(width: 520)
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
