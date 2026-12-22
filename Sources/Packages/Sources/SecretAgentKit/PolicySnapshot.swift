import CryptoKit
import Foundation
import SecretKit

struct GroupCheckpoint: Codable, Equatable, Sendable {
    var head: GroupRevision
    var base: GroupRevision?
    var fork: GroupRevision?
    var unpublished: Bool

    mutating func observe(_ incoming: GroupRevision, draft: GroupRevision?) {
        let descendant = incoming.hasParent(head)
        if let fork {
            // Follow either authenticated branch, but only a merge can clear
            // the conflict. A replay must not replace either newer tip.
            let followsFork = incoming.hasParent(fork)
            if followsFork {
                guard incoming.version >= fork.version, incoming.revision > fork.revision,
                      !fork.deleted || incoming.deleted else { return }
                if !descendant {
                    self.fork = incoming
                    return
                }
            }
            guard descendant, incoming.version >= head.version, incoming.revision > head.revision,
                  !head.deleted || incoming.deleted else { return }
            if followsFork { self.fork = nil }
        } else {
            guard incoming.version >= head.version, incoming.revision >= head.revision,
                  incoming.digest != head.digest else { return }
            if (head.deleted && !incoming.deleted) || incoming.revision == head.revision ||
                (!descendant && (incoming.revision - head.revision == 1 || unpublished)) {
                fork = incoming
                return
            }
        }
        base = descendant ? head : nil
        head = incoming
        unpublished = draft?.digest == incoming.digest
    }
}

public struct ReviewScope: Codable, Hashable, Sendable {
    public let application: SigningIdentity
    public let key: PolicyKey
    public let operation: PolicyOperation
}

public struct GroupReview: Codable, Equatable, Sendable, Identifiable {
    public let id: UUID
    public let scope: ReviewScope
    public let current: ResolvedPolicy
    public let proposed: ResolvedPolicy
    public let groups: Set<UUID>
    public let exceptions: Set<PolicyTarget>
    // A second application or operation may start its review after another
    // membership change. Share the key baseline only when it still applies.
    let baselineOverride: Set<UUID>?
    // Keep the reason for the local ceiling even if the source rule is
    // removed later. Older pending items only recorded the key baseline.
    let departed: Set<UUID>?
}

/// One local transaction covers rules, trusted snapshots, differences and the
/// limitations enforced during review. No in-flight authorizations are Codable.
struct PolicySnapshot: Codable, Equatable, Sendable {
    var rules: [ApplicationRule] = []
    var hardware: [UUID: Set<PolicyKey>] = [:]
    private(set) var vault: String?
    private(set) var checkpoints: [UUID: GroupCheckpoint] = [:]
    // Only members awaiting review need an explicit old membership set.
    // For every other member the checkpoint is the confirmed baseline.
    private(set) var baseline: [PolicyKey: Set<UUID>] = [:]
    private(set) var pending: [GroupReview] = []
    private(set) var retained: Set<RetainedRestriction> = []

    private var memberships: [UUID: Set<PolicyKey>] {
        var result = hardware
        for (id, checkpoint) in checkpoints {
            if checkpoint.head.deleted { result[id] = [] }
            else { result[id, default: []].formUnion(checkpoint.head.members) }
        }
        return result
    }

    var resolver: AuthorizationResolver {
        var result = AuthorizationResolver(rules: rules, groups: memberships, retained: retained)
        for rule in rules {
            if case .group(let id, _) = rule.scope, checkpoints[id] == nil, hardware[id] == nil {
                result.missingGroups.insert(id)
            }
        }
        for (id, checkpoint) in checkpoints {
            if let fork = checkpoint.fork {
                var disputed = checkpoint.head.members.symmetricDifference(fork.members)
                if fork.deleted != checkpoint.head.deleted { disputed.formUnion(hardware[id] ?? []) }
                result.disputedMembers[id] = disputed
            }
        }
        return result
    }

    func saveGroups(for key: PolicyKey, in resolver: AuthorizationResolver) -> [UUID: Set<PolicyKey>] {
        resolver.groups.filter { id, members in
            members.contains(key) && checkpoints[id]?.fork == nil
        }
    }

    // Only the explicit, authenticated rebuild may release the vault binding.
    // A hardware member must keep its existing local group restrictions.
    mutating func retireVault(_ id: String) throws {
        guard vault == nil || vault == id else { throw PolicyFailure.stale }
        func belongs(_ key: PolicyKey) -> Bool {
            guard case .vault(let account) = key.id else { return false }
            return account.hasPrefix(id + ".")
        }
        let retired = Set(checkpoints.keys).subtracting(hardware.keys)
        rules.removeAll { rule in
            if case .group(let group, _) = rule.scope { return retired.contains(group) }
            return rule.scope.key.map(belongs) ?? false
        }
        pending.removeAll { belongs($0.scope.key) }
        retained = retained.filter { !belongs($0.key) }
        baseline = baseline.filter { !belongs($0.key) }
        checkpoints.removeAll()
        vault = nil
    }

    mutating func receive(_ batch: GroupSync) throws {
        guard vault == nil || vault == batch.vault else { throw PolicyFailure.stale }
        vault = batch.vault
        for revision in batch.revisions {
            let id = revision.id
            guard revision.vault == batch.vault else { throw PolicyFailure.invalid }
            let draft = batch.localWrites[id]
            if let draft, draft.digest != revision.digest, revision.revision >= draft.revision {
                let head = checkpoints[id]?.head
                let recoversWrite = head.map { draft.revision > $0.revision && draft.hasParent($0) }
                    ?? (draft.revision < revision.revision)
                if recoversWrite {
                    // Enforce a recovered tightening even if the next snapshot
                    // has already undone the same membership change.
                    apply(draft, draft: draft)
                }
            }
            apply(revision, draft: draft)
        }
    }

    private mutating func apply(_ revision: GroupRevision, draft: GroupRevision?) {
        let id = revision.id
        let groups = memberships
        if var checkpoint = checkpoints[id] {
            let prior = checkpoint.head
            checkpoint.observe(revision, draft: draft)
            checkpoints[id] = checkpoint
            guard checkpoint.head != prior else { return }
        } else {
            var checkpoint = GroupCheckpoint(head: revision, unpublished: draft?.digest == revision.digest)
            if let draft, draft.digest != revision.digest, draft.revision >= revision.revision {
                checkpoint.fork = draft
            }
            checkpoints[id] = checkpoint
        }
        if revision.deleted { hardware.removeValue(forKey: id) }
        let next = memberships
        let keys = (groups[id] ?? []).symmetricDifference(next[id] ?? [])
        reconcile(keys, before: groups, after: next)
    }

    private func groupIDs(_ key: PolicyKey, in groups: [UUID: Set<PolicyKey>]) -> Set<UUID> {
        Set(groups.compactMap { $0.value.contains(key) ? $0.key : nil })
    }

    private mutating func reconcile(_ keys: Set<PolicyKey>, before: [UUID: Set<PolicyKey>],
                                    after: [UUID: Set<PolicyKey>]) {
        let old = AuthorizationResolver(rules: rules, groups: before, retained: retained)
        let proposed = AuthorizationResolver(rules: rules, groups: after)
        for key in keys {
            let previous = groupIDs(key, in: before)
            let current = groupIDs(key, in: after)
            let changed = previous.symmetricDifference(current)
            let scopes = Set(rules.compactMap { rule -> ReviewScope? in
                guard case .group(let id, let operation) = rule.scope, changed.contains(id) else { return nil }
                return ReviewScope(application: rule.application, key: key, operation: operation)
            })
            for scope in scopes {
                let app = scope.application
                let op = scope.operation
                let original = old.inherited(app, key, op)
                let candidate = proposed.inherited(app, key, op)
                let change = original.change(to: candidate)
                let prior = pending.first { $0.scope == scope }
                let exceptions = exactTargets(scope)
                let ruleGroups = Set(rules.compactMap { rule -> UUID? in
                    guard rule.application == app, case .group(let group, op) = rule.scope else { return nil }
                    return group
                })
                let relevant = current.intersection(ruleGroups)
                let start = prior.map { $0.baselineOverride ?? baseline[key] ?? previous } ?? previous
                var departed = prior?.departed ?? start.subtracting(previous).intersection(ruleGroups)
                departed.formUnion(previous.subtracting(current).intersection(start).intersection(ruleGroups))
                departed.subtract(current)
                let held = retained.contains { $0.application == app && $0.key == key && $0.coverage.operation == op }
                let beforePolicy = AuthorizationResolver(rules: rules, groups: before).inherited(app, key, op)
                if prior == nil, held, candidate == beforePolicy { continue }
                if prior?.proposed == candidate, prior?.groups == relevant, prior?.departed == departed,
                   prior?.current == change.immediate, prior?.exceptions == exceptions { continue }
                pending.removeAll { $0.scope == scope }
                retained = retained.filter { $0.application != app || $0.key != key || $0.coverage.operation != op }
                if change.needsConfirmation {
                    let override: Set<UUID>?
                    if let prior { override = prior.baselineOverride }
                    else if let shared = baseline[key], shared != previous { override = previous }
                    else { override = nil }
                    retained.insert(RetainedRestriction(application: app, key: key,
                        coverage: .remaining(op, excluding: exceptions), policy: change.immediate))
                    pending.append(GroupReview(id: UUID(), scope: scope, current: change.immediate,
                                               proposed: candidate, groups: relevant, exceptions: exceptions,
                                               baselineOverride: override, departed: departed))
                }
            }
            if pending.contains(where: { $0.scope.key == key }) {
                if baseline[key] == nil { baseline[key] = previous }
            } else { baseline[key] = nil }
        }
    }

    private func exactTargets(_ scope: ReviewScope) -> Set<PolicyTarget> {
        Set(rules.compactMap { rule in
            guard rule.application == scope.application, case .exact(scope.key, let target) = rule.scope,
                  target.operation == scope.operation else { return nil }
            return target
        })
    }

    /// Called only after local authentication. A stale item rejects the entire batch.
    mutating func review(_ ids: Set<UUID>, allow: Bool) throws {
        let selected = pending.filter { ids.contains($0.id) }
        guard !ids.isEmpty, selected.count == ids.count else { throw PolicyFailure.stale }
        var latest = resolver
        latest.retained = []
        for item in selected {
            let s = item.scope
            guard exactTargets(s) == item.exceptions, latest.inherited(s.application, s.key, s.operation) == item.proposed,
                  resolver.inherited(s.application, s.key, s.operation) == item.current else { throw PolicyFailure.stale }
        }
        pending.removeAll { ids.contains($0.id) }
        for item in selected {
            let s = item.scope
            if allow {
                retained = retained.filter { $0.application != s.application || $0.key != s.key || $0.coverage.operation != s.operation }
            }
            if !pending.contains(where: { $0.scope.key == s.key }) { baseline[s.key] = nil }
        }
    }

    /// Local edits must also refresh the differences computed by background sync.
    /// Never apply an older review to a new rule or release a retained ceiling.
    mutating func edit(_ rule: ApplicationRule, remove: Bool) {
        if case .exact = rule.scope {
            editExact(rule, remove: remove)
            return
        }
        let previous = rules.first { $0.application == rule.application && $0.scope == rule.scope }
        rules.removeAll { $0.application == rule.application && $0.scope == rule.scope }
        if !remove { rules.append(rule) }
        if !remove && previous?.decision == rule.decision { return }
        refreshRestrictions()
    }

    mutating func setHardware(_ members: Set<PolicyKey>, in group: UUID) throws {
        guard let checkpoint = checkpoints[group], !checkpoint.head.deleted, checkpoint.fork == nil,
              members.allSatisfy({ $0.isHardware && $0.validFingerprint && $0.id.isValid }),
              Set(members.map(\.id)).count == members.count else { throw PolicyFailure.invalid }
        hardware[group] = members.isEmpty ? nil : members
        refreshRestrictions()
    }

    mutating func forgetHardware(_ id: AuthorizationKeyID) {
        guard case .secureEnclave = id else { return }
        for (group, keys) in hardware { hardware[group] = keys.filter { $0.id != id } }
        pending.removeAll { $0.scope.key.id == id }
        baseline = baseline.filter { $0.key.id != id }
        retained = retained.filter { $0.key.id != id }
    }

    private mutating func refreshRestrictions() {
        let latest = AuthorizationResolver(rules: rules, groups: memberships)
        for item in retained where item.coverage.isRemaining {
            let op = item.coverage.operation
            let scope = ReviewScope(application: item.application, key: item.key, operation: op)
            let result = latest.inherited(scope.application, scope.key, op)
            guard result != .unavailable else { continue }
            let change = item.policy.change(to: result)
            let prior = pending.first { $0.scope == scope }
            let groups = Set(rules.compactMap { rule -> UUID? in
                guard rule.application == scope.application, case .group(let group, op) = rule.scope,
                      latest.groups[group]?.contains(scope.key) == true else { return nil }
                return group
            })
            if let prior, change.needsConfirmation, prior.proposed == result,
               prior.groups == groups, prior.current == change.immediate { continue }
            pending.removeAll { $0.scope == scope }
            retained.remove(item)
            if change.needsConfirmation {
                retained.insert(.init(application: scope.application, key: scope.key,
                                      coverage: item.coverage, policy: change.immediate))
                if let prior {
                    pending.append(.init(id: UUID(), scope: scope, current: change.immediate,
                                         proposed: result, groups: groups, exceptions: prior.exceptions,
                                         baselineOverride: prior.baselineOverride, departed: prior.departed))
                }
            }
            if !pending.contains(where: { $0.scope.key == scope.key }) { baseline[scope.key] = nil }
        }
    }

    mutating func editExact(_ rule: ApplicationRule, remove: Bool) {
        guard case .exact(let key, let target) = rule.scope else { return }
        rules.removeAll { $0.application == rule.application && $0.scope == rule.scope }
        if !remove { rules.append(rule) }
        let scope = ReviewScope(application: rule.application, key: key, operation: target.operation)
        let exclusions = exactTargets(scope)
        for item in retained where item.key == key && item.application == scope.application &&
                item.coverage.operation == scope.operation && item.coverage.isRemaining {
            retained.remove(item)
            retained.insert(RetainedRestriction(application: scope.application, key: key,
                coverage: .remaining(scope.operation, excluding: exclusions), policy: item.policy))
        }
        if let index = pending.firstIndex(where: { $0.scope == scope }), pending[index].exceptions != exclusions {
            let prior = pending[index]
            pending[index] = GroupReview(id: UUID(), scope: scope, current: prior.current,
                                         proposed: prior.proposed, groups: prior.groups, exceptions: exclusions,
                                         baselineOverride: prior.baselineOverride, departed: prior.departed)
        }
    }

    func validate() throws {
        var seen = [SigningIdentity: Set<PolicyScope>]()
        for rule in rules {
            let app = rule.application
            guard SigningIdentity(app.authority + ":" + app.identifier) == app,
                  seen[app, default: []].insert(rule.scope).inserted,
                  rule.scope.key.map({ $0.validFingerprint && $0.id.isValid }) ?? true else { throw PolicyFailure.invalid }
            if case .exact(let key, let target) = rule.scope {
                switch target {
                case .login(let user, let host):
                    guard !user.isEmpty, PolicyKey(id: key.id, fingerprint: host).validFingerprint else { throw PolicyFailure.invalid }
                case .signature(let namespace):
                    guard !namespace.isEmpty else { throw PolicyFailure.invalid }
                }
            }
        }
        for keys in hardware.values {
            for key in keys {
                guard case .secureEnclave = key.id, key.id.isValid, key.validFingerprint else { throw PolicyFailure.invalid }
            }
        }
        for (id, state) in checkpoints {
            for group in [state.head, state.base, state.fork].compactMap({ $0 }) {
                guard group.id == id, group.vault == vault, group.revision > 0, group.version > 0,
                      group.digest == Data(SHA256.hash(data: group.signedBytes)),
                      group.members.allSatisfy({ member in
                          guard case .vault(let account) = member.id else { return false }
                          return account.hasPrefix(group.vault + ".") && member.validFingerprint
                      }) else { throw PolicyFailure.invalid }
            }
        }
        guard Set(pending.map(\.scope)).count == pending.count, Set(pending.map(\.id)).count == pending.count,
              Set(baseline.keys) == Set(pending.map(\.scope.key)) else { throw PolicyFailure.invalid }
        for item in pending {
            let s = item.scope
            guard retained.contains(RetainedRestriction(application: s.application, key: s.key,
                    coverage: .remaining(s.operation, excluding: item.exceptions), policy: item.current))
            else { throw PolicyFailure.invalid }
        }
    }
}
