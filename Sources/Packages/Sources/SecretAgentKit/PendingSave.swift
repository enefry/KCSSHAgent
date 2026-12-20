import Foundation
import LocalAuthentication
import SecretKit

/// The approval UI supplies only a duration and a selector for the current
/// request. Identity and key material never come from editable text.
struct ApprovalChoice: Sendable {
    let minutes: Int
    let remember: PolicyScope?
    let id = UUID()
}

@MainActor final class PendingSave {
    let id: UUID
    let scope: AuthorizationScope
    let proposal: ApplicationRule
    let origin: PolicyRequest
    let original: ResolvedPolicy
    private let displayed: AuthorizationCatalog
    let generation: UUID
    // Once registered, only the frozen deliveries can see this context.
    var approval: AuthenticationHandler.Grant?
    var deliveries = Set<UUID>()
    var failed = false
    var deliveredAt: ContinuousClock.Instant?
    var authenticated = false
    var task: Task<Void, Never>?
    var timer: Task<Void, Never>?
    var authentication: LAContext?

    init(choice: ApprovalChoice, request: SignatureRequest, item: PolicyRequest,
         snapshot: PolicySnapshot, generation: UUID) throws {
        guard let application = item.application, let selection = choice.remember,
              let decision = PolicyDecision(rawValue: choice.minutes), decision != .deny,
              let exact = item.authenticationScope else { throw PolicyFailure.invalid }
        switch selection {
        case .exact(let key, let target):
            guard exact.key == key, exact.target == target else { throw PolicyFailure.invalid }
        case .key(let key, let op):
            guard exact.key == key, exact.target.operation == op else { throw PolicyFailure.invalid }
        case .group(let group, let op):
            guard exact.target.operation == op, snapshot.resolver.groups[group]?.contains(exact.key) == true,
                  snapshot.checkpoints[group]?.fork == nil else { throw PolicyFailure.invalid }
        case .all(let op):
            guard exact.target.operation == op else { throw PolicyFailure.invalid }
        }
        id = choice.id
        self.generation = generation
        scope = AuthorizationScope(request)
        origin = item
        displayed = AuthorizationCatalog(snapshot)
        original = displayed.resolver.resolve(item).policy
        let previous = displayed.rule(application, selection)
        proposal = ApplicationRule(application: application, scope: selection, decision: decision,
                                   notices: previous?.notices ?? .summary,
                                   labels: .init(app: request.provenance.origin.displayName, key: request.secret.name))
    }

    func valid(in snapshot: PolicySnapshot) -> Bool {
        if snapshot == displayed.state { return true }
        let current = AuthorizationCatalog(snapshot)
        guard original == current.resolver.resolve(origin).policy,
              displayed.rule(proposal.application, proposal.scope) == current.rule(proposal.application, proposal.scope)
        else { return false }
        if case .group(let group, _) = proposal.scope {
            guard displayed.resolver.groups[group] == current.resolver.groups[group],
                  snapshot.checkpoints[group]?.fork == nil else { return false }
        }
        // A key-level exception can shield the signing key while a broad
        // rule would change the outcome for another key. Use the editor's
        // before/after comparison against the original approval panel.
        do {
            try current.checkEdit(proposal, remove: false, displayed: displayed, result: applying(to: snapshot))
            return true
        } catch { return false }
    }

    func applying(to snapshot: PolicySnapshot) -> PolicySnapshot {
        var updated = snapshot
        updated.edit(proposal, remove: false)
        return updated
    }

    func affects(_ item: PolicyRequest, current: PolicySnapshot) -> Bool {
        let committed = current.resolver.resolve(item).policy
        if committed == .matched(.deny) || committed == .unavailable { return false }
        if item.authenticationScope == origin.authenticationScope && proposal.decision.rawValue > 0 { return true }
        return applying(to: current).resolver.resolve(item).policy != committed
    }

    func stop() {
        task?.cancel()
        timer?.cancel()
        authentication?.invalidate()
        task = nil
        timer = nil
        authentication = nil
    }
}
