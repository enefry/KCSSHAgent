import AppKit
import SwiftUI
import SecretAgentKit
import SecretKit
import Common

/// Keep the signing surface alive independently of the management scene.
/// Intercept the close button before SwiftUI could discard a password field.
@MainActor final class ApprovalWindowController: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private weak var queue: ApprovalQueue?
    var visible: Bool { window?.isVisible == true }

    func update(queue: ApprovalQueue, prompt: PasswordPrompt, active: Bool, name: @escaping (UUID) -> String?) {
        self.queue = queue
        guard active, !queue.panels.isEmpty || queue.saveFailed else {
            if let sheet = window?.attachedSheet { window?.endSheet(sheet, returnCode: .cancel) }
            window?.orderOut(nil)
            window?.contentViewController = nil
            window = nil
            return
        }
        guard window == nil else { return }
        let controller = NSHostingController(rootView: PendingRequestsView(queue: queue, prompt: prompt, groupName: name))
        let window = NSWindow(contentViewController: controller)
        self.window = window
        window.styleMask = [.titled, .closable, .resizable]
        window.isReleasedWhenClosed = false
        window.isRestorable = false
        window.title = String(localized: .approvalWindow)
        window.delegate = self
        window.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        let bounds = (NSScreen.main ?? window.screen)?.visibleFrame.size ?? NSSize(width: 640, height: 720)
        window.setContentSize(.init(width: min(570, bounds.width - 40), height: min(650, bounds.height - 80)))
        window.center()
        window.makeKeyAndOrderFront(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        guard let queue, !queue.panels.isEmpty else {
            queue?.dismissFailure()
            return true
        }
        guard sender.attachedSheet == nil else { return false }
        let alert = NSAlert()
        alert.messageText = String(localized: .approvalClose)
        alert.informativeText = String(localized: .approvalCloseHelp)
        alert.addButton(withTitle: String(localized: .approvalKeep))
        alert.addButton(withTitle: String(localized: .approvalRejectAll)).hasDestructiveAction = true
        alert.beginSheetModal(for: sender) { [weak queue] response in
            if response == .alertSecondButtonReturn { queue?.rejectAll() }
        }
        return false
    }
}

struct PendingRequestsView: View {
    let queue: ApprovalQueue
    let prompt: PasswordPrompt
    var groupName: (UUID) -> String? = { _ in nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            if queue.saveFailed {
                HStack {
                    Label(String(localized: .approvalFailed), systemImage: "exclamationmark.triangle")
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer()
                    Button(.approvalDismiss) { queue.dismissFailure() }
                }
                .padding().background(.orange.opacity(0.12))
            }
            if let current = queue.panels.first {
                ApprovalDetail(panel: current, queue: queue, prompt: prompt, groupName: groupName).id(current.id)
            } else { Spacer() }
        }
        .frame(minWidth: 440, maxWidth: .infinity, minHeight: 350, maxHeight: .infinity)
        .privacySensitive()
    }
}

private struct ApprovalDetail: View {
    let panel: ApprovalPanel
    let queue: ApprovalQueue
    let prompt: PasswordPrompt
    @State private var minutes: Int
    @State private var edited = false
    @State private var remember = false
    @State private var range: ApprovalRange
    @State private var changed = false

    let groupName: (UUID) -> String?

    init(panel: ApprovalPanel, queue: ApprovalQueue, prompt: PasswordPrompt, groupName: @escaping (UUID) -> String?) {
        self.groupName = groupName
        self.panel = panel
        self.queue = queue
        self.prompt = prompt
        _minutes = State(initialValue: panel.minutes)
        _range = State(initialValue: panel.defaultRange)
    }

    private var scope: AuthorizationScope { AuthorizationScope(panel.request) }
    private var action: String {
        switch panel.request.target {
        case .connection: String(localized: .approvalLogin)
        case .signature: String(localized: .approvalSignature)
        case nil: String(localized: .approvalUnknown)
        }
    }

    private var title: String {
        switch panel.mode {
        case .save: String(localized: .approvalSaving)
        case .restore: String(localized: .approvalRestoring)
        case .restricted: String(localized: .approvalOnceDuration)
        case .simple: String(localized: .approvalSimple)
        case .full: String(localized: .approvalFull)
        case .first: String(localized: .approvalFirst)
        case .direct: String(localized: .approvalDirect)
        }
    }

    private func duration(_ value: Int) -> String {
        value == 0 ? String(localized: .approvalOnceDuration) : String(localized: .policyMinutes(minutes: value))
    }

    private var currentMinutes: Int { panel.authenticating ? panel.minutes : minutes }
    private var increasing: Bool { panel.mode == .full && minutes > panel.minutes && !remember }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 14) {
                Image(systemName: panel.mode == .restricted ? "exclamationmark.shield" : "signature")
                    .font(.system(size: 26)).foregroundStyle(panel.mode == .restricted ? Color.orange : Color.accentColor)
                    .frame(width: 48, height: 48).background(.quaternary, in: RoundedRectangle(cornerRadius: 12))
                VStack(alignment: .leading, spacing: 4) {
                    Text(verbatim: panel.request.provenance.origin.displayName).font(.title2.bold())
                    Text(verbatim: action + " · " + title).foregroundStyle(.secondary)
                }
                Spacer()
                VStack(alignment: .trailing, spacing: 4) {
                    Text(verbatim: "\(String(localized: .approvalRequests)) × \(panel.count)").fontWeight(.medium)
                    Countdown(panel: panel)
                }
            }
            .padding(20)
            Divider()
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    details
                    if panel.authenticating, prompt.owner == panel.id, prompt.reason != nil {
                        PasswordPanel(prompt: prompt, ticket: prompt.id).id(prompt.id)
                    } else if !panel.authenticating && panel.needsChoice {
                        choices
                    } else {
                        HStack {
                            ProgressView().controlSize(.small)
                            Text(panel.authenticating ? String(localized: .approvalWaiting) : String(localized: .approvalCollect))
                            Spacer()
                            if panel.mode != .restore { Text(duration(currentMinutes)) }
                        }
                    }
                    if queue.panels.count > 1 {
                        Divider()
                        Text(.approvalQueue).font(.headline)
                        ForEach(queue.panels.dropFirst()) { next in
                            HStack {
                                VStack(alignment: .leading) {
                                    Text(verbatim: "\(next.request.provenance.origin.displayName) · \(next.request.secret.name) × \(next.count)")
                                    Text(verbatim: AuthorizationScope(next.request).operationTitle).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Countdown(panel: next)
                            }.font(.callout)
                        }
                    }
                }
                .padding(20).frame(maxWidth: .infinity, alignment: .leading)
            }
            Divider()
            HStack {
                if queue.panels.count > 1 {
                    Button(.approvalRejectAll, role: .destructive) { queue.rejectAll() }
                }
                Spacer()
                if prompt.owner != panel.id {
                    Button(.approvalReject, role: .cancel) { queue.reject(panel.id) }.keyboardShortcut(.cancelAction)
                }
                if panel.needsChoice && !panel.authenticating {
                    Button {
                        if !queue.approve(panel, minutes: minutes, remember: remember ? range : nil, edited: edited) {
                            changed = true
                        }
                    } label: {
                        Text(panel.mode == .restricted ? String(localized: .approvalOnce) :
                                remember ? String(localized: .approvalSave) : String(localized: .approvalApprove))
                    }
                    .buttonStyle(.borderedProminent).disabled(increasing)
                }
            }.padding(16)
        }
        .onChange(of: panel.revision) { _, _ in changed = true }
    }

    private var details: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(verbatim: panel.request.secret.name).font(.headline)
            Text(verbatim: scope.fingerprint).font(.system(.caption, design: .monospaced))
            if PolicyKey(secret: panel.request.secret)?.isHardware == true {
                HardwareRequirementLabel(secret: panel.request.secret)
            }
            if case .connection(let login) = panel.request.target, let host = login.host {
                Text(verbatim: "\(login.username)@\(host)").fontWeight(.medium)
            }
            Text(verbatim: scope.operationTitle).fixedSize(horizontal: false, vertical: true)
            DisclosureGroup(String(localized: .approvalSource)) {
                VStack(alignment: .leading) {
                    ForEach(Array(panel.request.provenance.chain.enumerated()), id: \.offset) { _, process in
                        Text(verbatim: process.displayName + (process.signingIdentity.map { " · " + $0 } ?? ""))
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).font(.caption)
            }
            if panel.mode == .restricted {
                Label(scope.restrictionReason ?? String(localized: .approvalRestricted), systemImage: "exclamationmark.triangle")
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            } else if let saving = panel.saving {
                Divider()
                Text(.approvalRange).font(.caption).foregroundStyle(.secondary)
                Text(verbatim: saving.ruleTitle(minutes: panel.minutes))
            } else if !panel.sources.isEmpty {
                Divider()
                Text(panel.mode == .save ? String(localized: .approvalRange) : String(localized: .approvalMatched))
                    .font(.caption).foregroundStyle(.secondary)
                let source = panel.sources.map(\.displayName).joined(separator: " · ")
                let minutes = panel.matchedMinutes ?? panel.minutes
                Text(verbatim: source + " · " + (minutes == 0 ? String(localized: .approvalEvery) : duration(minutes)))
            }
            if panel.locallyLimited, let limit = PolicyDecision(rawValue: panel.maximum) {
                Text(String(localized: .approvalRetained) + " · " + limit.title)
                    .foregroundStyle(.orange)
            }
        }.textSelection(.enabled)
    }

    @ViewBuilder private var choices: some View {
        if changed {
            Text(.approvalChanged).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
        }
        if panel.mode != .restricted {
            Divider()
            Picker(.approvalDuration, selection: Binding(get: { minutes }, set: { minutes = $0; edited = true })) {
                ForEach(AuthorizationRule.durations.filter { $0 <= panel.maximum }, id: \.self) { value in
                    Text(duration(value)).tag(value)
                }
            }
            if panel.canSave {
                Toggle(.approvalRemember, isOn: $remember)
                if remember {
                    Picker(.approvalRange, selection: $range) {
                        Text(.approvalExact).tag(ApprovalRange.exact)
                        Text(.approvalKey).tag(ApprovalRange.key)
                        if panel.groups.isEmpty { Text(.approvalNoGroup).disabled(true) }
                        ForEach(panel.groups, id: \.self) { group in
                            Text((groupName(group) ?? String(localized: .manageGroupLocked)) + " · " + group.uuidString.prefix(8)).tag(ApprovalRange.group(group))
                        }
                        Text(.approvalAll).tag(ApprovalRange.all)
                    }
                    if case .group(let id) = range {
                        Text(verbatim: id.uuidString).font(.system(.caption, design: .monospaced)).textSelection(.enabled)
                        if groupName(id) == nil { Text(.approvalGroupIdentity) }
                        Text(.approvalGroupHelp)
                    }
                    if range == .all {
                        Text(.approvalAllHelp)
                        Text(.approvalDeviceHelp)
                    }
                    if minutes == 0 { Text(.approvalEvery).fontWeight(.medium) }
                    if panel.mode == .full { Text(.approvalOverride) }
                    if panel.separateAuthentication { Text(.approvalSeparate) }
                }
            }
            if increasing { Text(.approvalLimit).foregroundStyle(.orange) }
            Text(minutes == 0 ? String(localized: .approvalRepeat) : String(localized: .approvalNotice))
                .font(.callout).foregroundStyle(.secondary)
        }
    }
}

private struct Countdown: View {
    let panel: ApprovalPanel
    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            let seconds = max(0, Int(ContinuousClock.now.duration(to: panel.deadline).components.seconds))
            Text(verbatim: Duration.seconds(seconds).formatted(.time(pattern: .minuteSecond)))
                .monospacedDigit().foregroundStyle(seconds < 15 ? Color.orange : Color.secondary)
                .accessibilityLabel(String(localized: .approvalTime))
                .accessibilityValue("\(seconds)")
        }
    }
}
