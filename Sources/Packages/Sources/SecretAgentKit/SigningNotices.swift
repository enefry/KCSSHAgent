import Foundation

/// Separate notification delivery from authorization. No request content reaches Notification Center.
public struct SigningNotices {
    public enum Action: Equatable { case send, startTimer, none }
    private var counts: [AuthorizationScope: Int] = [:]

    public init() {}

    public mutating func record(_ rule: AuthorizationRule, reused: Bool) -> Action {
        switch rule.notices {
        case .silent: return .none
        case .every: return .send
        case .first: return reused ? .none : .send
        case .summary:
            counts[rule.scope, default: 0] += 1
            return counts[rule.scope] == 1 ? .startTimer : .none
        }
    }

    public mutating func flush(_ scope: AuthorizationScope) -> Int? {
        counts.removeValue(forKey: scope)
    }
}
