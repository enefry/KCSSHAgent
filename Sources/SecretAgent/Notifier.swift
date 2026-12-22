import Foundation
import SecretKit
import UserNotifications
import SecretAgentKit
import Observation

/// No actionable notifications, key names, accounts, hostnames or app names.
@Observable @MainActor final class Notifier {
    private let center = UNUserNotificationCenter.current()
    private var notices = SigningNotices()
    private var timers: [AuthorizationScope: Task<Void, Never>] = [:]
    private var generation = UUID()
    private(set) var submitted = 0

    private(set) var permission: UNAuthorizationStatus?

    func refreshPermission() async {
        permission = await center.notificationSettings().authorizationStatus
    }

    func prompt() async {
        guard permission == .notDetermined else { return }
        _ = try? await center.requestAuthorization(options: [.alert])
        await refreshPermission()
    }

    func lock() {
        generation = UUID()
        for timer in timers.values { timer.cancel() }
        timers.removeAll()
        notices = SigningNotices()
        submitted = 0
    }

    func notify(_ rule: AuthorizationRule, reused: Bool) {
        switch notices.record(rule, reused: reused) {
        case .none: return
        case .send: send(1)
        case .startTimer:
            let scope = rule.scope
            timers[scope] = Task { [weak self] in
                do { try await Task.sleep(for: .seconds(3)) } catch { return }
                guard let self, let count = notices.flush(scope) else { return }
                timers[scope] = nil
                send(count)
            }
        }
    }

    private func send(_ count: Int) {
        let id = generation
        Task {
            let settings = await center.notificationSettings()
            guard settings.authorizationStatus == .authorized, generation == id else { return }
            let content = UNMutableNotificationContent()
            content.title = "KCSSH"
            content.body = String(appLocalized: .notificationCount(count: count))
            let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
            do {
                try await center.add(request)
                if generation == id { submitted += 1 }
            } catch { /* Notifications are optional and never affect signing. */ }
        }
    }
}
