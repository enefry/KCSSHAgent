import Foundation
import SecretKit
import SSHProtocolKit

extension PolicyKey {
    public init?(secret: AnySecret) {
        guard let provider = secret.base as? any AuthorizationKeyProviding,
              provider.authorizationKeyID.isValid, !secret.publicKey.isEmpty else { return nil }
        self.init(id: provider.authorizationKeyID,
                  fingerprint: OpenSSHPublicKeyWriter().openSSHSHA256Fingerprint(secret: secret))
    }
}

extension ApplicationRule {
    public init(application: SigningIdentity, name: String, scope: PolicyScope, keyName: String,
                decision: PolicyDecision, notices: NoticeMode) {
        self.init(application: application, scope: scope, decision: decision, notices: notices,
                  labels: .init(app: name, key: keyName))
    }

    public func exception(for key: PolicyKey, name: String) -> Self {
        Self(application: application, name: labels?.app ?? application.identifier,
             scope: .key(key, scope.operation), keyName: name, decision: decision, notices: notices)
    }
}

public struct ManagedGroup: Identifiable, Equatable, Sendable {
    public var id: UUID { head.id }
    public let head: GroupRevision
    public let fork: GroupRevision?
    public let hardware: Set<PolicyKey>
    public var members: Set<PolicyKey> { head.members.union(hardware) }
}

public struct PolicyImpact: Hashable, Sendable {
    public let subject: ReviewScope
    public let before: ResolvedPolicy
    public let after: ResolvedPolicy
}

public struct EffectiveAuthorization: Sendable {
    public let policy: ResolvedPolicy
    public let sources: Set<ApplicationRule>
    public let limited: Bool
    public let notices: NoticeMode?

    init(_ result: PolicyResolution) {
        policy = result.policy
        sources = result.sources
        limited = !result.retained.isEmpty
        notices = result.notices
    }
}

/// A read-only projection of one committed policy. Views never resolve precedence.
public struct AuthorizationCatalog: Sendable {
    let state: PolicySnapshot
    let resolver: AuthorizationResolver
    init(_ snapshot: PolicySnapshot) {
        state = snapshot
        resolver = snapshot.resolver
    }

    public var rules: [ApplicationRule] { state.rules }
    public var pending: [GroupReview] { state.pending }
    public var applications: Set<SigningIdentity> {
        Set(rules.map(\.application)).union(state.retained.map(\.application))
    }
    public var groups: [ManagedGroup] {
        state.checkpoints.values.compactMap { entry in
            guard !entry.head.deleted || entry.fork != nil else { return nil }
            return ManagedGroup(head: entry.head, fork: entry.fork, hardware: state.hardware[entry.head.id] ?? [])
        }.sorted { $0.id.uuidString < $1.id.uuidString }
    }

    public func name(_ application: SigningIdentity) -> String {
        rules.first { $0.application == application }?.labels?.app ?? application.identifier
    }

    public func rule(_ application: SigningIdentity, _ scope: PolicyScope) -> ApplicationRule? {
        rules.first { $0.application == application && $0.scope == scope }
    }

    public func applies(_ scope: PolicyScope, to key: PolicyKey) -> Bool {
        switch scope {
        case .exact(let referenced, _), .key(let referenced, _): referenced == key
        case .group(let id, _): resolver.groups[id]?.contains(key) == true
        case .all: true
        }
    }

    public func applicable(to key: PolicyKey, application: SigningIdentity, operation: PolicyOperation) -> [ApplicationRule] {
        rules.filter { $0.application == application && $0.scope.operation == operation && applies($0.scope, to: key) }
    }

    public func effective(_ application: SigningIdentity, key: PolicyKey, operation: PolicyOperation) -> EffectiveAuthorization {
        .init(resolver.inheritance(application, key, operation))
    }

    public func exact(_ application: SigningIdentity, key: PolicyKey, target: PolicyTarget) -> EffectiveAuthorization {
        .init(resolver.preview(application: application, key: key, target: target))
    }

    // Include keys that disappeared as well as keys that joined while the
    // editor was open. Unreferenced keys share the unchanged global fallback.
    private var referencedKeys: Set<PolicyKey> {
        var keys = Set(rules.compactMap(\.scope.key))
        keys.formUnion(state.retained.map(\.key))
        for group in resolver.groups.values { keys.formUnion(group) }
        for disputed in resolver.disputedMembers.values { keys.formUnion(disputed) }
        return keys
    }

    func checkEdit(_ rule: ApplicationRule, remove: Bool, displayed: Self,
                   result: PolicySnapshot) throws {
        guard state != displayed.state else { return }
        let app = rule.application
        let op = rule.scope.operation
        let keys: Set<PolicyKey>
        switch rule.scope {
        case .exact(let key, _), .key(let key, _): keys = [key]
        case .group(let id, _):
            guard displayed.resolver.disputedMembers[id] == resolver.disputedMembers[id] else {
                throw PolicyFailure.stale
            }
            keys = resolver.groups[id] ?? []
        case .all: keys = referencedKeys.union(displayed.referencedKeys)
        }

        var expected = displayed.state
        expected.edit(rule, remove: remove)
        let preview = expected.resolver
        let committed = result.resolver
        for key in keys {
            func policy(_ source: AuthorizationResolver) -> ResolvedPolicy {
                if case .exact(_, let target) = rule.scope {
                    return source.preview(application: app, key: key, target: target).policy
                }
                return source.inherited(app, key, op)
            }
            let old = policy(displayed.resolver)
            let proposed = policy(preview)
            let current = policy(resolver)
            let actual = policy(committed)
            // A broad edit need not restart for a key shielded by another
            // rule both before and after the concurrent change.
            if rule.scope.key == nil, old == proposed, current == actual { continue }
            guard old == current, proposed == actual else { throw PolicyFailure.stale }
        }
    }

    public func membershipChanges(_ review: GroupReview) -> (joined: Set<UUID>, left: Set<UUID>) {
        let key = review.scope.key
        let old = review.baselineOverride ?? state.baseline[key] ?? []
        if let departed = review.departed {
            return (review.groups.subtracting(old), departed)
        }
        let now = Set(resolver.groups.compactMap { $0.value.contains(key) ? $0.key : nil })
        let relevant = Set(rules.compactMap { rule -> UUID? in
            guard rule.application == review.scope.application, case .group(let id, let op) = rule.scope,
                  op == review.scope.operation else { return nil }
            return id
        })
        return (now.subtracting(old).intersection(relevant), old.subtracting(now).intersection(relevant))
    }

    public func impacts(group: UUID, members: Set<PolicyKey>) -> [PolicyImpact] {
        // Resolving a fork can unblock a key even when choosing the current head.
        let changed = (resolver.groups[group] ?? []).symmetricDifference(members)
            .union(resolver.disputedMembers[group] ?? [])
        var proposed = resolver
        proposed.groups[group] = members
        proposed.disputedMembers[group] = nil
        // Show the eventual result. The queue separately enforces any outstanding ceiling.
        proposed.retained = []
        return rules.flatMap { rule -> [PolicyImpact] in
            guard case .group(group, let op) = rule.scope else { return [] }
            return changed.compactMap { key in
                let before = resolver.inherited(rule.application, key, op)
                let after = proposed.inherited(rule.application, key, op)
                guard before != after else { return nil }
                return PolicyImpact(subject: .init(application: rule.application, key: key, operation: op),
                                    before: before, after: after)
            }
        }
    }
}

extension AuthenticationHandler {
    public var catalog: AuthorizationCatalog { AuthorizationCatalog(snapshot) }

    /// Bind the operation to the displayed rule and membership, including when
    /// the user edits a group through one of its member keys.
    public func editRule(_ rule: ApplicationRule, in displayed: AuthorizationCatalog,
                         remove: Bool, selectedApp: URL? = nil) async throws {
        let original = displayed.rule(rule.application, rule.scope)
        if !remove, case .exact(_, let target) = rule.scope, !target.isValid {
            throw PolicyFailure.invalid
        }
        let action: String
        if remove {
            action = String(appLocalized: .policyRemove)
        } else if rule.decision.rawValue > 0 && rule.decision.rawValue <= PolicyDecision.oneHour.rawValue {
            action = String(appLocalized: .policyAllow(minutes: rule.decision.rawValue))
        } else {
            action = rule.decision.title
        }
        let type = rule.scope.operation == .login ? String(appLocalized: .approvalLogin) : String(appLocalized: .approvalSignature)
        let reason = [action, rule.application.identifier, type, ApprovalRange(rule.scope).displayName,
                      rule.scope.key?.fingerprint].compactMap { $0 }.joined(separator: " · ")
        try await manage(reason, verify: {
            guard let selectedApp else { return }
            // Nested bundle validation must not stall signature deadlines on the main actor.
            let identity = await Task.detached(priority: .userInitiated) {
                SigningIdentity.application(at: selectedApp)
            }.value
            guard identity == rule.application else { throw PolicyFailure.invalid }
        }) { state in
            let current = AuthorizationCatalog(state)
            guard current.rule(rule.application, rule.scope) == original, !remove || original != nil else {
                throw PolicyFailure.stale
            }
            if case .group(let id, _) = rule.scope {
                guard displayed.resolver.groups[id] == current.resolver.groups[id],
                      remove || current.groups.contains(where: { $0.id == id && $0.fork == nil })
                else { throw PolicyFailure.stale }
            }
            state.edit(rule, remove: remove)
            try current.checkEdit(rule, remove: remove, displayed: displayed, result: state)
        }
    }

    public func reviewChanges(_ ids: Set<UUID>, allow: Bool) async throws {
        let selection = snapshot.pending.filter { ids.contains($0.id) }
        let action = allow ? String(appLocalized: .manageApproveChanges) : String(appLocalized: .manageKeep)
        try await manage("\(action) · \(selection.count)") { state in
            guard state.pending.filter({ ids.contains($0.id) }) == selection else { throw PolicyFailure.stale }
            try state.review(ids, allow: allow)
        }
    }

    public func setLocalMembers(_ keys: Set<PolicyKey>, group: ManagedGroup, in displayed: AuthorizationCatalog,
                                available: () -> Set<PolicyKey>) async throws {
        let members = group.head.members.union(keys)
        let preview = Set(displayed.impacts(group: group.id, members: members))
        try await manage(String(appLocalized: .manageLocalMembers) + " · " + group.id.uuidString) { state in
            let current = AuthorizationCatalog(state)
            guard keys.isSubset(of: available()), current.groups.contains(group),
                  Set(current.impacts(group: group.id, members: members)) == preview else { throw PolicyFailure.stale }
            try state.setHardware(keys, in: group.id)
        }
    }
}
