import Foundation
import SecretKit
import SSHProtocolKit

public enum PolicyOperation: Hashable, Sendable, Codable {
    case login, signature
}

public enum PolicyTarget: Hashable, Sendable, Codable {
    case login(user: String, hostFingerprint: String)
    case signature(namespace: String)

    public var isValid: Bool {
        switch self {
        case .login(let user, let host):
            SSHAgent.validUsername(user) && PolicyKey.validFingerprint(host)
        case .signature(let namespace):
            SSHAgent.validNamespace(namespace)
        }
    }

    public var operation: PolicyOperation {
        switch self {
        case .login: .login
        case .signature: .signature
        }
    }
}

/// The operation is part of every selector, including the broadest one.
public enum PolicyScope: Hashable, Sendable, Codable {
    case exact(PolicyKey, PolicyTarget)
    case key(PolicyKey, PolicyOperation)
    case group(UUID, PolicyOperation)
    case all(PolicyOperation)

    fileprivate var specificity: Int {
        switch self {
        case .exact: 4
        case .key: 3
        case .group: 2
        case .all: 1
        }
    }

    public var operation: PolicyOperation {
        switch self {
        case .exact(_, let target): target.operation
        case .key(_, let operation), .group(_, let operation), .all(let operation): operation
        }
    }

    public var key: PolicyKey? {
        switch self {
        case .exact(let key, _), .key(let key, _): key
        case .group, .all: nil
        }
    }
}

/// Persisted in increasing order of duration. Month and forever are selection
/// identifiers, not literal minute counts.
public enum PolicyDecision: Int, CaseIterable, Sendable, Codable {
    case deny = -1, ask = 0, oneMinute = 1, fiveMinutes = 5, fifteenMinutes = 15
    case thirtyMinutes = 30, oneHour = 60
    case oneDay = 1_440, oneWeek = 10_080, oneMonth = 43_200, forever = 2_147_483_647

    public var title: String {
        switch self {
        case .deny: String(appLocalized: .policyDeny)
        case .ask: String(appLocalized: .policyAsk)
        case .oneDay: String(appLocalized: .policyOneDay)
        case .oneWeek: String(appLocalized: .policyOneWeek)
        case .oneMonth: String(appLocalized: .policyOneMonth)
        case .forever: String(appLocalized: .policyForever)
        default: String(appLocalized: .policyMinutes(minutes: rawValue))
        }
    }

    /// Convert calendar time once, then use the continuous clock even across sleep.
    func duration(from date: Date = .now, calendar: Calendar = Calendar(identifier: .gregorian)) -> Duration? {
        switch self {
        case .forever: return nil
        case .oneMonth:
            guard let end = calendar.date(byAdding: .month, value: 1, to: date) else { return .zero }
            return .seconds(end.timeIntervalSince(date))
        case .deny, .ask: return .zero
        default: return .seconds(rawValue * 60)
        }
    }
}

public struct ApplicationRule: Hashable, Sendable, Codable {
    public struct Labels: Hashable, Sendable, Codable {
        public let app: String
        public let key: String
    }

    public let application: SigningIdentity
    public let scope: PolicyScope
    public let decision: PolicyDecision
    public var notices: NoticeMode = .summary
    public var labels: Labels?
}

/// A locally retained restriction is applied *after* normal priority resolution.
/// It stays tied to the affected key even when that key leaves its former group.
struct RetainedRestriction: Hashable, Sendable, Codable {
    enum Coverage: Hashable, Sendable, Codable {
        case exact(PolicyTarget)
        // Preserve exceptions that were unaffected when this restriction was captured.
        case remaining(PolicyOperation, excluding: Set<PolicyTarget>)

        var operation: PolicyOperation {
            switch self {
            case .exact(let target): target.operation
            case .remaining(let operation, _): operation
            }
        }

        var isRemaining: Bool {
            if case .remaining = self { return true }
            return false
        }

        func covers(_ target: PolicyTarget) -> Bool {
            switch self {
            case .exact(let original): original == target
            case .remaining(let operation, let exceptions):
                operation == target.operation && !exceptions.contains(target)
            }
        }
    }

    let application: SigningIdentity
    let key: PolicyKey
    let coverage: Coverage
    let policy: ResolvedPolicy
}

/// Equality excludes the rule source, display metadata, notification preferences
/// and the duration picked for a particular temporary grant.
public enum ResolvedPolicy: Hashable, Sendable, Codable {
    case unmatched
    case matched(PolicyDecision)
    case chooseUpTo(PolicyDecision) // a first-use panel with a retained duration cap
    case singleRequest
    case unavailable

    private var maximum: PolicyDecision {
        switch self {
        case .unmatched: .forever
        case .matched(let decision), .chooseUpTo(let decision): decision
        case .singleRequest: .ask
        case .unavailable: .deny
        }
    }

    private var needsSelection: Bool {
        switch self {
        case .unmatched, .chooseUpTo: true
        default: false
        }
    }

    /// Keep both constraints for mixed changes (e.g. ask -> unmatched).
    func intersecting(_ other: Self) -> Self {
        if self == .unavailable || other == .unavailable { return .unavailable }
        let limit = maximum.rawValue <= other.maximum.rawValue ? maximum : other.maximum
        if limit == .deny { return .matched(.deny) }
        if self == .singleRequest || other == .singleRequest { return .singleRequest }
        if needsSelection || other.needsSelection {
            return limit == .forever ? .unmatched : .chooseUpTo(limit)
        }
        return .matched(limit)
    }

    func change(to proposed: Self) -> PolicyChange {
        let immediate = intersecting(proposed)
        return PolicyChange(immediate: immediate, tightens: immediate != self,
                            needsConfirmation: immediate != proposed)
    }
}

struct PolicyChange: Equatable, Sendable {
    let immediate: ResolvedPolicy
    let tightens: Bool
    let needsConfirmation: Bool
}

struct PolicyResolution: Sendable {
    let policy: ResolvedPolicy
    let sources: Set<ApplicationRule>
    let notices: NoticeMode?
    let retained: Set<RetainedRestriction>
    let authenticationScope: ExactAuthenticationScope?
}

private extension NoticeMode {
    var prominence: Int {
        switch self {
        case .every: 3
        case .first: 2
        case .summary: 1
        case .silent: 0
        }
    }
}

/// A value snapshot for approval, management previews, and before/after comparisons.
/// A missing or untrusted snapshot must not be represented as an empty set of rules.
struct AuthorizationResolver: Sendable {
    let rules: [ApplicationRule]
    var groups: [UUID: Set<PolicyKey>] = [:]
    var retained: Set<RetainedRestriction> = []
    var missingGroups: Set<UUID> = []
    var disputedMembers: [UUID: Set<PolicyKey>] = [:]

    /// Evaluate inheritance without inventing a username or namespace that could
    /// collide with a real exact rule.
    func inherited(_ application: SigningIdentity, _ key: PolicyKey, _ operation: PolicyOperation) -> ResolvedPolicy {
        inheritance(application, key, operation).policy
    }

    func inheritance(_ application: SigningIdentity, _ key: PolicyKey, _ operation: PolicyOperation) -> PolicyResolution {
        resolve(application: application, key: key, operation: operation, target: nil,
                authenticationScope: nil, inheritanceOnly: true)
    }

    func resolve(_ request: PolicyRequest) -> PolicyResolution {
        resolve(application: request.application, key: request.key, operation: request.operation,
                target: request.target, authenticationScope: request.authenticationScope)
    }

    /// A settings preview needs no process chain and must never mint an authentication scope.
    func preview(application: SigningIdentity, key: PolicyKey, target: PolicyTarget) -> PolicyResolution {
        resolve(application: application, key: key, operation: target.operation,
                target: target, authenticationScope: nil)
    }

    private func resolve(application: SigningIdentity?, key: PolicyKey?, operation: PolicyOperation?,
                         target: PolicyTarget?, authenticationScope: ExactAuthenticationScope?,
                         inheritanceOnly: Bool = false) -> PolicyResolution {
        guard let key, key.id.isValid, !hasIdentityConflict(key) else {
            return PolicyResolution(policy: .unavailable, sources: [], notices: nil,
                                    retained: [], authenticationScope: nil)
        }
        let restricted = application == nil || (target == nil && !inheritanceOnly)
        func includes(_ candidate: SigningIdentity, _ action: PolicyOperation) -> Bool {
            (application == nil || application == candidate) && (operation == nil || operation == action)
        }
        let restrictions = retained.filter {
            $0.key == key && includes($0.application, $0.coverage.operation)
                && (restricted || target.map($0.coverage.covers) == true || (inheritanceOnly && $0.coverage.isRemaining))
        }
        let candidates = rules.filter { rule in
            guard includes(rule.application, rule.scope.operation) else { return false }
            switch rule.scope {
            case .exact(let candidate, let destination):
                // Incomplete evidence may never select an allow exception.
                return candidate == key && (restricted || destination == target)
            case .key(let candidate, _): return candidate == key
            case .group(let id, _): return groups[id]?.contains(key) == true
            case .all: return true
            }
        }

        let sources: Set<ApplicationRule>
        let base: ResolvedPolicy
        if restricted {
            sources = Set(candidates.filter { $0.decision == .deny })
            base = sources.isEmpty ? .singleRequest : .matched(.deny)
        } else if let rank = candidates.map({ $0.scope.specificity }).max() {
            let level = candidates.filter { $0.scope.specificity == rank }
            let strictest = level.map(\.decision).min { $0.rawValue < $1.rawValue }
            sources = Set(level.filter { $0.decision == strictest })
            base = strictest.map(ResolvedPolicy.matched) ?? .unmatched
        } else {
            sources = []
            base = .unmatched
        }

        let effective = restrictions.reduce(base) { $0.intersecting($1.policy) }
        // A fork only blocks requests that could depend on the disputed membership.
        // An exact or key-level exception always wins on a fully verified request.
        if effective != .matched(.deny), !missingGroups.isEmpty || !disputedMembers.isEmpty,
           restricted || !sources.contains(where: { $0.scope.specificity > 2 }) {
            let uncertain = Set(rules.compactMap { rule -> UUID? in
                guard includes(rule.application, rule.scope.operation), case .group(let id, _) = rule.scope,
                      !restricted || rule.decision == .deny else { return nil }
                if disputedMembers[id]?.contains(key) == true { return id }
                if case .vault = key.id, missingGroups.contains(id) { return id }
                return nil
            })
            if !uncertain.isEmpty {
                // Removing one group at a time can miss two identical rules
                // disappearing together. Check the fallback and each possible
                // winner against only the uncontested memberships.
                var certain = self
                certain.missingGroups = []
                certain.disputedMembers = [:]
                for id in uncertain { certain.groups[id]?.remove(key) }
                func changes(_ alternative: Self) -> Bool {
                    alternative.resolve(application: application, key: key, operation: operation,
                                        target: target, authenticationScope: nil,
                                        inheritanceOnly: inheritanceOnly).policy != effective
                }
                if changes(certain) || uncertain.contains(where: { id in
                    var possible = certain
                    possible.groups[id, default: []].insert(key)
                    return changes(possible)
                }) {
                    return PolicyResolution(policy: .unavailable, sources: sources, notices: nil,
                                            retained: restrictions, authenticationScope: nil)
                }
            }
        }
        let denied = effective == .matched(.deny) || effective == .unavailable
        let notices = sources.map(\.notices).max { $0.prominence < $1.prominence }
        return PolicyResolution(policy: effective, sources: sources, notices: denied ? nil : notices,
                                retained: restrictions,
                                authenticationScope: denied || effective == .singleRequest ? nil : authenticationScope)
    }

    /// Do not let a replaced key fall through to a broader allow rule.
    private func hasIdentityConflict(_ key: PolicyKey) -> Bool {
        func conflicts(_ candidate: PolicyKey) -> Bool { candidate.id == key.id && candidate != key }
        return rules.contains { $0.scope.key.map(conflicts) == true }
            || groups.values.contains { $0.contains(where: conflicts) }
            || disputedMembers.values.contains { $0.contains(where: conflicts) }
            || retained.contains { conflicts($0.key) }
    }
}
