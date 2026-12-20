import Foundation
import Observation
import SecretKit

public enum ApprovalRange: Hashable, Sendable {
    case exact, key, group(UUID), all

    public var displayName: String {
        switch self {
        case .exact: String(localized: .approvalExact)
        case .key: String(localized: .approvalKey)
        case .group(let id): String(localized: .approvalGroup) + " · " + id.uuidString
        case .all: String(localized: .approvalAll)
        }
    }

    public func ruleTitle(minutes: Int) -> String {
        let duration = minutes == 0 ? String(localized: .approvalEvery) : String(localized: .policyMinutes(minutes: minutes))
        return displayName + " · " + duration
    }

    init(_ scope: PolicyScope) {
        switch scope {
        case .exact: self = .exact
        case .key: self = .key
        case .group(let id, _): self = .group(id)
        case .all: self = .all
        }
    }

    func scope(for exact: ExactAuthenticationScope) -> PolicyScope {
        let op = exact.target.operation
        switch self {
        case .exact: return .exact(exact.key, exact.target)
        case .key: return .key(exact.key, op)
        case .group(let group): return .group(group, op)
        case .all: return .all(op)
        }
    }
}

/// UI receives immutable descriptions. Only the handler can bind a choice to a
/// verified application, credential, operation and exact destination.
public struct ApprovalPanel: Identifiable, Sendable {
    public enum Mode: Sendable { case first, restricted, direct, simple, full, restore, save }
    public let id: UUID
    public let revision: UUID
    public let mode: Mode
    public let request: SignatureRequest
    public let count: Int
    public let deadline: ContinuousClock.Instant
    public let authenticating: Bool
    public let minutes: Int
    public let maximum: Int
    public let sources: [ApprovalRange]
    public let matchedMinutes: Int?
    public let locallyLimited: Bool
    public let saving: ApprovalRange?
    public let groups: [UUID]
    public let canSave: Bool
    public let separateAuthentication: Bool
    public var defaultRange: ApprovalRange {
        guard mode == .full, sources.count == 1, let source = sources.first else { return .exact }
        if case .group(let group) = source, !groups.contains(group) { return .exact }
        return source
    }

    public var needsChoice: Bool {
        switch mode {
        case .first, .restricted, .simple, .full: true
        default: false
        }
    }
}

struct ReassessApproval: Error {}

@MainActor final class ApprovalBatch {
    struct Member {
        let id: UUID
        let arrival: UInt64
        let request: SignatureRequest
        let deadline: ContinuousClock.Instant
        let continuation: CheckedContinuation<AuthenticationContext?, any Error>
    }

    struct Offer {
        let mode: ApprovalPanel.Mode
        let minutes: Int
        var restoringGrant: UUID?
        var maximum = 60
        var sources: [ApprovalRange] = []
        var matchedMinutes: Int?
        var locallyLimited = false
        var groups: [UUID] = []
        var canSave = false
        var separateAuthentication = false
    }

    typealias Operation = @MainActor (ApprovalBatch, Int, ApprovalRange?, Bool) async throws -> AuthenticationContext?
    typealias Plan = (offer: Offer, operation: Operation)
    let id = UUID()
    var revision = UUID()
    let offer: Offer
    let scope: ExactAuthenticationScope?
    let ready: ContinuousClock.Instant
    let operation: Operation
    var members: [Member]
    var task: Task<Void, Never>?
    var invalidate: (() -> Void)?
    var selectedMinutes: Int?
    var selectedRange: ApprovalRange?

    init(_ members: [Member], offer: Offer, scope: ExactAuthenticationScope?,
         ready: ContinuousClock.Instant, operation: @escaping Operation) {
        self.members = members
        self.offer = offer
        self.scope = scope
        self.ready = ready
        self.operation = operation
    }

    var deadline: ContinuousClock.Instant { members.map(\.deadline).min() ?? .now }
    var panel: ApprovalPanel {
        ApprovalPanel(id: id, revision: revision, mode: offer.mode, request: members[0].request,
                      count: members.count, deadline: deadline, authenticating: task != nil,
                      minutes: selectedMinutes ?? offer.minutes, maximum: offer.maximum,
                      sources: offer.sources, matchedMinutes: offer.matchedMinutes, locallyLimited: offer.locallyLimited,
                      saving: selectedRange, groups: offer.groups,
                      canSave: offer.canSave, separateAuthentication: offer.separateAuthentication)
    }
}

/// One local interaction channel for signing, restoring access and saving a rule.
/// No socket, password prompt or UI view owns another socket's continuation.
@Observable @MainActor public final class ApprovalQueue {
    public private(set) var panels: [ApprovalPanel] = []
    public private(set) var saveFailed = false
    public var onChange: (() -> Void)?
    var onRejectAll: (() -> Void)?
    @ObservationIgnored private var batches: [ApprovalBatch] = []
    // A rule may commit synchronously between resuming a queued caller and
    // that caller entering the policy loop again. It is still unapproved.
    @ObservationIgnored private(set) var reassessing = Set<UUID>()
    @ObservationIgnored private var arrival: UInt64 = 0
    @ObservationIgnored private var alarm: Task<Void, Never>?
    var collection: Duration = .milliseconds(50)
    @ObservationIgnored var collectionTime: () -> ContinuousClock.Instant = { .now }

    func reportFailure() {
        saveFailed = true
        onChange?()
    }

    public func dismissFailure() {
        saveFailed = false
        onChange?()
    }

    func enqueue(_ request: SignatureRequest, scope: ExactAuthenticationScope?,
                 offer: ApprovalBatch.Offer, deadline: ContinuousClock.Instant,
                 received: ContinuousClock.Instant = .now,
                 operation: @escaping ApprovalBatch.Operation) async throws -> AuthenticationContext? {
        try Task.checkCancellation()
        let id = offer.mode == .save ? UUID() : request.id
        defer { reassessing.remove(id) }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                arrival += 1
                let entry = ApprovalBatch.Member(id: id, arrival: arrival, request: request,
                                                 deadline: deadline, continuation: continuation)
                if let scope, let batch = batches.first(where: {
                    guard $0.scope == scope, $0.offer.mode == offer.mode else { return false }
                    // Recovery restores an existing grant, not a new one-time approval.
                    // Callers for that same grant share the in-progress unlock.
                    if offer.mode == .restore {
                        return offer.restoringGrant != nil && $0.offer.restoringGrant == offer.restoringGrant
                    }
                    return $0.task == nil
                }) {
                    batch.members.append(entry)
                    batch.revision = UUID()
                } else {
                    let collect = offer.mode == .direct && offer.minutes == 0
                    let ready = received.advanced(by: collect ? collection : .zero)
                    batches.append(ApprovalBatch([entry], offer: offer, scope: scope, ready: ready, operation: operation))
                }
                pump()
            }
        } onCancel: {
            Task { @MainActor in self.remove(id) }
        }
    }

    /// The revision is captured by the rendered button. Never silently approve
    /// arrivals or substitutions that were absent from that rendering.
    @discardableResult public func approve(_ panel: ApprovalPanel, minutes: Int,
                                           remember: ApprovalRange?, edited: Bool) -> Bool {
        pump()
        guard let batch = batches.first, batch.id == panel.id, batch.revision == panel.revision,
              batch.task == nil, batch.panel.needsChoice, AuthorizationRule.durations.contains(minutes),
              minutes <= batch.offer.maximum,
              batch.offer.mode != .full || minutes <= batch.offer.minutes || remember != nil else { return false }
        if let remember {
            guard batch.offer.canSave else { return false }
            if case .group(let id) = remember, !batch.offer.groups.contains(id) { return false }
        }
        start(batch, minutes: minutes, range: remember, edited: edited)
        publish()
        return true
    }

    public func reject(_ id: UUID) {
        guard let batch = batches.first(where: { $0.id == id }) else { return }
        finish(batch, .failure(CancellationError()))
        pump()
    }

    public func rejectAll() {
        for batch in batches { finish(batch, .failure(CancellationError())) }
        onRejectAll?()
        pump()
    }

    func remove(_ id: UUID) {
        guard let batch = batches.first(where: { $0.members.contains { $0.id == id } }) else { return }
        drop(id, from: batch)
        pump()
    }

    /// Replace a stale panel and its captured policy together. Removing and
    /// re-enqueuing would let a later direct authentication start in the gap.
    func refreshWaiting(_ refresh: (SignatureRequest, ApprovalBatch.Offer) -> ApprovalBatch.Plan?) {
        for index in batches.indices {
            let batch = batches[index]
            guard batch.task == nil, batch.scope != nil, batch.offer.mode != .restore,
                  let plan = refresh(batch.members[0].request, batch.offer) else { continue }
            batches[index] = ApprovalBatch(batch.members, offer: plan.offer, scope: batch.scope,
                                           ready: batch.ready, operation: plan.operation)
        }
        pump()
    }

    func reassess(restoring: Bool = false, where changed: (SignatureRequest) -> Bool) {
        for batch in batches where batch.offer.mode != .save {
            guard changed(batch.members[0].request) else { continue }
            if restoring ? batch.offer.mode == .restore : batch.task == nil {
                finish(batch, .failure(ReassessApproval()))
            }
        }
        pump()
    }

    private func drop(_ id: UUID, from batch: ApprovalBatch) {
        guard let index = batch.members.firstIndex(where: { $0.id == id }) else { return }
        batch.members.remove(at: index).continuation.resume(throwing: CancellationError())
        batch.revision = UUID()
        if batch.members.isEmpty { finish(batch, .failure(CancellationError())) }
    }

    private func finish(_ batch: ApprovalBatch, _ result: Result<AuthenticationContext?, any Error>) {
        guard let index = batches.firstIndex(where: { $0 === batch }) else { return }
        batches.remove(at: index)
        if case .failure(let error) = result {
            if error is ReassessApproval { reassessing.formUnion(batch.members.map(\.id)) }
            batch.task?.cancel()
            batch.invalidate?()
        }
        batch.task = nil
        batch.invalidate = nil
        for member in batch.members { member.continuation.resume(with: result) }
        batch.members.removeAll()
    }

    private func start(_ batch: ApprovalBatch, minutes: Int, range: ApprovalRange?, edited: Bool) {
        batch.selectedMinutes = minutes
        batch.selectedRange = range
        batch.task = Task {
            do {
                try Task.checkCancellation()
                let context = try await batch.operation(batch, minutes, range, edited)
                self.finish(batch, .success(context))
            } catch { self.finish(batch, .failure(error)) }
            self.pump()
        }
    }

    private func publish() {
        panels = batches.map(\.panel)
        onChange?()
    }

    func pump() {
        alarm?.cancel()
        let now = ContinuousClock.now
        for batch in batches {
            for member in batch.members where member.deadline <= now { drop(member.id, from: batch) }
        }
        // A member with an earlier deadline may have temporarily moved its
        // batch ahead of another. Break ties using the oldest live caller.
        batches.sort { a, b in
            if (a.task == nil) != (b.task == nil) { return a.task != nil }
            if a.deadline != b.deadline { return a.deadline < b.deadline }
            return a.members[0].arrival < b.members[0].arrival
        }
        guard let first = batches.first else { publish(); return }
        var wake = batches.map(\.deadline).min() ?? first.deadline
        if first.task == nil && !first.panel.needsChoice {
            let remaining = collectionTime().duration(to: first.ready)
            if remaining <= .zero {
                start(first, minutes: first.offer.minutes, range: nil, edited: false)
            } else { wake = min(wake, now.advanced(by: remaining)) }
        }
        alarm = Task { [weak self] in
            do { try await Task.sleep(until: wake, clock: .continuous) } catch { return }
            self?.pump()
        }
        publish()
    }
}
