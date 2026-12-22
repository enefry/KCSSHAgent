import Foundation
import Testing
import SecretKit
import SettingsKit
@testable import SecretAgentKit

@MainActor @Suite(.serialized) struct ApprovalQueueTests: ApprovalFixture {
    private func interactive(_ state: PolicySnapshot = .init(), clock: ClockFixture = ClockFixture()) throws -> AuthenticationHandler {
        let h = try handler(state, clock: clock)
        h.interactive = true
        h.requiresSaveAuthentication = { _ in false }
        return h
    }

    private func panel(_ h: AuthenticationHandler, count: Int = 1) async throws -> ApprovalPanel {
        try await wait { h.approvals.panels.first?.count == count }
        return try #require(h.approvals.panels.first)
    }

    @Test(arguments: [true, false])
    func editReplansWaitingBatchInPlace(direct: Bool) async throws {
        let h = try interactive()
        let gate = Gate()
        defer { gate.finish(); h.approvals.rejectAll() }
        h.managementAuthentication = { _ in true }
        h.matchedMode = { direct ? .direct : .simple }
        h.challenge = { _, _, _ in await gate.wait() }
        let target = request()
        let received = ContinuousClock.now - .seconds(30)
        let first = Task { try await deliver(h, target, received: received) }
        _ = try await panel(h)
        let sibling = Task { try await deliver(h, request(), received: received) }
        let old = try await panel(h, count: 2)
        let later = Task { try await deliver(h, request("later"), received: received) }
        try await wait { h.approvals.panels.count == 2 }
        let key = try #require(PolicyRequest(target).key)
        try await h.editRule(.init(application: app, scope: .key(key, .login), decision: .fiveMinutes),
                             in: h.catalog, remove: false)
        let fresh = try #require(h.approvals.panels.first)
        try #require(fresh.request.id == target.id && fresh.count == 2 && fresh.id != old.id)
        #expect(fresh.deadline == old.deadline && fresh.minutes == 5)
        #expect(fresh.mode == (direct ? .direct : .simple))
        #expect(!h.approvals.approve(old, minutes: 0, remember: nil, edited: false))
        if !direct { try #require(h.approvals.approve(fresh, minutes: 5, remember: nil, edited: false)) }
        try await wait { gate.continuation != nil }
        gate.finish()
        try await first.value
        try await sibling.value
        #expect(h.uses == 2 && h.confirmations == 1)
        h.approvals.rejectAll()
        await #expect(throws: CancellationError.self) { try await later.value }
    }

    @Test(arguments: [PolicyDecision.oneDay, .oneWeek, .oneMonth, .forever], [false, true])
    func longApprovalStartsOnDeliveryAndSurvivesReuse(decision: PolicyDecision, remember: Bool) async throws {
        let memory = PolicyMemory()
        let clock = ClockFixture()
        let h = try handler(.init(), memory: memory, clock: clock)
        h.interactive = true
        h.requiresSaveAuthentication = { _ in false }
        defer { h.approvals.rejectAll() }
        let task = Task {
            try await deliver(h, request(), beforeWrite: { clock.instant += .seconds(10) })
        }
        let first = try await panel(h)
        try #require(h.approvals.approve(first, minutes: decision.rawValue,
                                         remember: remember ? .exact : nil, edited: true))
        try await task.value
        let stored = try AuthorizationStore(storage: memory).load().1
        #expect(stored.rules.map(\.decision) == (remember ? [decision] : []))
        let grant = try #require(h.activeGrants.first)
        #expect(grant.approvedMinutes == decision.rawValue)
        switch decision {
        case .oneDay: #expect(grant.expiry == clock.instant + .seconds(86_400))
        case .oneWeek: #expect(grant.expiry == clock.instant + .seconds(604_800))
        case .oneMonth:
            let interval = clock.instant.duration(to: try #require(grant.expiry))
            #expect(interval >= .seconds(27 * 86_400) && interval <= .seconds(32 * 86_400))
        case .forever: #expect(grant.expiry == nil && grant.remaining == nil)
        default: Issue.record("Unexpected approval duration")
        }
        clock.instant += .seconds(3601)
        try await deliver(h, request())
        #expect(h.reuses == 1 && h.activeGrants.first?.expiry == grant.expiry)
        if let end = grant.expiry {
            clock.instant = end
            h.expire()
        } else {
            h.pause(.screen)
            clock.instant += .seconds(365 * 86_400)
            h.resume(.screen)
            try await deliver(h, request())
            clock.instant += .seconds(3600)
            h.expire()
            let restored = try #require(h.activeGrants.first)
            #expect(restored.expiry == nil && restored.uses == 3)
            h.revoke(restored.rule.scope)
        }
        #expect(h.activeGrants.isEmpty)
    }

    @Test func newHostRequiresItsOwnApprovalForTheSameKeyAndUser() async throws {
        let h = try interactive()
        defer { h.approvals.rejectAll() }
        let first = Task { try await deliver(h, request(host: 1)) }
        let initial = try await panel(h)
        try #require(h.approvals.approve(initial, minutes: 15, remember: nil, edited: true))
        try await first.value
        try await deliver(h, request(host: 1))
        let other = request(host: 2)
        let pending = Task { try await deliver(h, other) }
        let next = try await panel(h)
        #expect(next.mode == .first && next.request.id == other.id)
        #expect(h.reuses == 1 && h.confirmations == 1)
        h.approvals.reject(next.id)
        await #expect(throws: CancellationError.self) { try await pending.value }
        #expect(h.activeGrants.count == 1)
    }

    @Test func policyEditCancelsStartedAuthentication() async throws {
        let h = try interactive()
        let gate = Gate()
        defer { gate.finish(); h.approvals.rejectAll() }
        h.managementAuthentication = { _ in true }
        h.challenge = { _, _, _ in await gate.wait() }
        let first = Task { try await deliver(h, request()) }
        let old = try await panel(h)
        try #require(h.approvals.approve(old, minutes: 5, remember: nil, edited: true))
        try await wait { gate.continuation != nil }
        try await h.editRule(timed, in: h.catalog, remove: false)
        gate.finish()
        await #expect(throws: CancellationError.self) { try await first.value }
        #expect(h.uses == 0 && h.grants.isEmpty && h.approvals.panels.isEmpty)
    }

    @Test func firstApprovalPreferenceOnlyChangesAfterSuccessfulDelivery() async throws {
        let h = try interactive()
        var preference = 37
        h.preferredMinutes = { preference }
        h.rememberMinutes = { preference = $0 }
        for success in [false, true] {
            let task = Task { try await deliver(h, request(), success: success) }
            let first = try await panel(h)
            #expect(first.mode == .first && first.canSave && first.minutes == 0)
            #expect(h.approvals.approve(first, minutes: 15, remember: nil, edited: true))
            try await task.value
            #expect(preference == (success ? 15 : 37))
        }
        try await deliver(h, request())
        #expect(h.confirmations == 2 && h.reuses == 1 && h.snapshot.rules.isEmpty)
        let task = Task { try await deliver(h, request("other")) }
        let next = try await panel(h)
        #expect(next.minutes == 15)
        h.approvals.reject(next.id)
        await #expect(throws: CancellationError.self) { try await task.value }
        #expect(preference == 15)
    }

    @Test(arguments: [true, false])
    func lastSuccessfulChoiceWinsDespiteOutOfOrderDelivery(newerSucceeds: Bool) async throws {
        let h = try interactive()
        var saved: [Int] = []
        h.rememberMinutes = { saved.append($0) }
        let delayed = request()
        h.begin(delayed)
        defer { h.end(delayed) }
        let pending = Task { try await h.authenticatedContext(for: delayed, context: h.context(for: delayed)) }
        let initial = try await panel(h)
        #expect(h.approvals.approve(initial, minutes: 15, remember: nil, edited: true))
        let context = try await pending.value
        defer { h.release(context, for: delayed) }
        #expect(saved.isEmpty)

        let newer = Task { try await deliver(h, request(host: 2), success: newerSucceeds) }
        let next = try await panel(h)
        #expect(h.approvals.approve(next, minutes: 5, remember: nil, edited: true))
        try await newer.value
        try h.validate(delayed, context: context, generation: h.generation)
        try h.prepareDelivery(delayed)
        h.signed(delayed)
        #expect(saved == (newerSucceeds ? [5] : [15]))
        #expect(h.activeGrants.count == (newerSucceeds ? 2 : 1))
    }

    @Test func laterDeliveryCanCommitAnUnusedGrantsPreference() async throws {
        let h = try interactive()
        var saved: [Int] = []
        h.rememberMinutes = { saved.append($0) }
        let first = request()
        h.begin(first)
        let pending = Task { try await h.authenticatedContext(for: first, context: h.context(for: first)) }
        let shown = try await panel(h)
        #expect(h.approvals.approve(shown, minutes: 15, remember: nil, edited: true))
        let context = try await pending.value
        #expect(saved.isEmpty)
        // A later caller delivers first. The original socket then disconnects.
        try await deliver(h, request())
        h.release(context, for: first)
        h.end(first)
        try await deliver(h, request())
        #expect(h.confirmations == 1 && h.uses == 2 && h.reuses == 1)
        #expect(saved == [15])
    }

    @Test(arguments: [false, true])
    func immediateSaveRematchesQueuedTargetBeforeWaiterResumes(rejectAll: Bool) async throws {
        let h = try interactive()
        let first = request()
        h.begin(first)
        let pending = Task { try await h.authenticatedContext(for: first, context: h.context(for: first)) }
        let shown = try await panel(h)
        #expect(h.approvals.approve(shown, minutes: 5, remember: .all, edited: true))
        let context = try await pending.value
        let other = Task { try await deliver(h, request(host: 2)) }
        let waiting = try await panel(h)
        #expect(waiting.mode == .first)
        try h.validate(first, context: context, generation: h.generation)
        try h.prepareDelivery(first)
        h.signed(first)
        h.release(context, for: first)
        h.end(first)
        #expect(h.snapshot.rules.count == 1 && h.pendingSaves.isEmpty)
        if rejectAll {
            h.approvals.rejectAll()
            await #expect(throws: CancellationError.self) { try await other.value }
            #expect(h.uses == 1 && h.confirmations == 1)
        } else {
            try await other.value
            #expect(h.uses == 2 && h.confirmations == 2 && h.activeGrants.count == 2)
        }
        #expect(h.approvals.panels.isEmpty && h.saveWaiters.isEmpty)
    }

    @Test func rejectAllIncludesSaveBeforeAuthenticationEnqueues() async throws {
        let h = try interactive()
        h.requiresSaveAuthentication = { _ in true }
        var prompts = 0
        h.saveAuthentication = { _, _ in prompts += 1; return true }
        let first = request()
        h.begin(first)
        let pending = Task { try await h.authenticatedContext(for: first, context: h.context(for: first)) }
        let shown = try await panel(h)
        #expect(h.approvals.approve(shown, minutes: 5, remember: .exact, edited: true))
        let context = try await pending.value
        let other = Task { try await deliver(h, request(host: 2)) }
        _ = try await panel(h)
        try h.validate(first, context: context, generation: h.generation)
        try h.prepareDelivery(first)
        h.signed(first)
        h.release(context, for: first)
        h.end(first)
        h.approvals.rejectAll()
        await #expect(throws: CancellationError.self) { try await other.value }
        try await wait { h.pendingSaves.isEmpty }
        #expect(prompts == 0 && h.approvals.saveFailed)
        #expect(h.uses == 1 && h.snapshot.rules.isEmpty && h.grants.isEmpty)
    }

    @Test func displayedMembershipMustMatchAndLaterArrivalsWait() async throws {
        let h = try interactive()
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let first = Task { try await deliver(h, request()) }
        let stale = try await panel(h)
        let second = Task { try await deliver(h, request()) }
        let shown = try await panel(h, count: 2)
        #expect(!h.approvals.approve(stale, minutes: 0, remember: nil, edited: false))
        #expect(h.approvals.approve(shown, minutes: 0, remember: nil, edited: false))
        try await wait { gate.continuation != nil }
        let late = Task { try await deliver(h, request()) }
        try await wait { h.approvals.panels.count == 2 }
        #expect(h.approvals.panels.map(\.count) == [2, 1])
        gate.finish()
        try await first.value
        try await second.value
        let next = try await panel(h)
        #expect(next.id != shown.id && h.confirmations == 1 && h.uses == 2 && h.grants.isEmpty)
        h.challenge = { _, _, _ in true }
        #expect(h.approvals.approve(next, minutes: 0, remember: nil, edited: false))
        try await late.value
        #expect(h.confirmations == 2 && h.uses == 3 && h.grants.isEmpty)
    }

    @Test func denyWhileRestrictedPromptIsWaiting() async throws {
        let h = try interactive()
        defer { h.approvals.rejectAll() }
        h.managementAuthentication = { _ in true }
        let source = request()
        let caller = Task {
            try await deliver(h, .init(secret: source.secret, provenance: source.provenance, target: nil))
        }
        let shown = try await panel(h)
        try #require(shown.mode == .restricted)
        try await h.editRule(.init(application: app, scope: .all(.login), decision: .deny),
                             in: h.catalog, remove: false)
        try #require(h.approvals.panels.isEmpty)
        do {
            try await caller.value
            Issue.record("Expected a policy denial")
        } catch PolicyFailure.denied {}
        #expect(h.activity.first?.result == String(localized: .activityDenied))
        #expect(h.confirmations == 0 && h.uses == 0)
    }

    @Test func restrictedRequestsCannotShareOrPersist() async throws {
        let h = try interactive(.init(rules: [timed]))
        let original = request()
        let tasks = (0..<2).map { _ in Task {
            try await deliver(h, .init(secret: original.secret, provenance: original.provenance, target: nil))
        } }
        try await wait { h.approvals.panels.count == 2 }
        for _ in tasks {
            let current = try await panel(h)
            #expect(current.mode == .restricted && !current.canSave && current.maximum == 0)
            #expect(!h.approvals.approve(current, minutes: 1, remember: nil, edited: true))
            #expect(!h.approvals.approve(current, minutes: 0, remember: .all, edited: false))
            #expect(h.approvals.approve(current, minutes: 0, remember: nil, edited: false))
            try await wait { h.approvals.panels.first?.id != current.id }
        }
        for task in tasks { try await task.value }
        #expect(h.confirmations == 2 && h.grants.isEmpty)
    }

    @Test func simpleAndFullReviewAreIndependentOfFirstUsePreference() async throws {
        let h = try interactive(.init(rules: [timed]))
        h.rememberMinutes = { _ in Issue.record("Matched rules must not update the preference") }
        h.matchedMode = { .simple }
        let first = Task { try await deliver(h, request()) }
        let simple = try await panel(h)
        #expect(simple.mode == .simple && simple.minutes == 15 && simple.sources == [.all])
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        #expect(!h.approvals.approve(simple, minutes: 5, remember: .key, edited: true))
        #expect(h.approvals.approve(simple, minutes: 5, remember: nil, edited: true))
        try await wait { gate.continuation != nil }
        let authenticating = try await panel(h)
        #expect(authenticating.matchedMinutes == 15 && authenticating.minutes == 5)
        gate.finish()
        try await first.value
        #expect(h.activeGrants.first?.approvedMinutes == 5 && h.snapshot.rules == [timed])
        h.challenge = { _, _, _ in true }
        h.matchedMode = { .full }
        let other = Task { try await deliver(h, request(host: 2)) }
        let full = try await panel(h)
        #expect(full.mode == .full && full.canSave && full.minutes == 15 && full.defaultRange == .all)
        #expect(!h.approvals.approve(full, minutes: 30, remember: nil, edited: true))
        #expect(h.approvals.approve(full, minutes: 30, remember: .all, edited: true))
        try await other.value
        #expect(h.snapshot.rules.count == 1 && h.snapshot.rules.first?.decision == .thirtyMinutes)
        #expect(h.grants.count == 1 && h.activeGrants.first?.approvedMinutes == 30 && h.confirmations == 2)
    }

    @Test func allFourScopesBindToVerifiedRequest() async throws {
        let target = request()
        let key = try #require(PolicyRequest(target).authenticationScope)
        let group = UUID()
        var state = PolicySnapshot()
        state.hardware[group] = [key.key]
        for choice in [ApprovalRange.exact, .key, .group(group), .all] {
            let h = try interactive(state)
            h.challenge = { _, _, reason in
                #expect(reason.contains(choice.ruleTitle(minutes: 5)))
                return true
            }
            let task = Task { try await deliver(h, target) }
            let current = try await panel(h)
            #expect(current.groups == [group])
            #expect(!h.approvals.approve(current, minutes: 5, remember: .group(UUID()), edited: true))
            #expect(h.approvals.approve(current, minutes: 5, remember: choice, edited: true))
            try await task.value
            #expect(h.confirmations == 1 && h.snapshot.rules.first?.scope == choice.scope(for: key))
            try await deliver(h, request())
            #expect(h.reuses == 1)
        }
    }

    @Test func failedRuleCommitReportsDeliveredSignatureAndRequiresFreshApproval() async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(), memory: memory)
        h.interactive = true
        h.requiresSaveAuthentication = { _ in false }
        memory.failCommit = true
        var writes = 0
        let first = Task { try await deliver(h, request(), beforeWrite: { writes += 1 }) }
        let shown = try await panel(h)
        #expect(h.approvals.approve(shown, minutes: 15, remember: .key, edited: true))
        try await first.value
        #expect(writes == 1 && h.uses == 1 && h.approvals.saveFailed)
        #expect(h.grants.isEmpty && h.pendingSaves.isEmpty)
        #expect(try AuthorizationStore(storage: memory).load().1.rules.isEmpty)
        h.approvals.dismissFailure()
        let retry = Task { try await deliver(h, request(), beforeWrite: { writes += 1 }) }
        let fresh = try await panel(h)
        #expect(fresh.mode == .first && !h.approvals.saveFailed)
        h.approvals.rejectAll()
        await #expect(throws: CancellationError.self) { try await retry.value }
        #expect(writes == 1 && h.confirmations == 1)
    }

    @Test func queuedSaveSharesChannelAndItsDeadlineIncludesQueueTime() async throws {
        let h = try interactive()
        h.requiresSaveAuthentication = { _ in true }
        h.saveTimeout = .milliseconds(160)
        var saves = 0
        h.saveAuthentication = { _, reason in
            #expect(reason.contains(ApprovalRange.exact.ruleTitle(minutes: 5)))
            saves += 1
            return true
        }
        let target = request()
        let first = Task { try await deliver(h, target) }
        let initial = try await panel(h)
        #expect(initial.separateAuthentication)
        #expect(h.approvals.approve(initial, minutes: 5, remember: .exact, edited: true))
        try await first.value
        try await wait { h.pendingSaves.isEmpty }
        #expect(saves == 1 && h.snapshot.rules.count == 1)
        let second = Task { try await deliver(h, request(host: 2)) }
        let current = try await panel(h)
        let gate = Gate()
        h.saveAuthentication = { _, _ in await gate.wait() }
        #expect(h.approvals.approve(current, minutes: 5, remember: .exact, edited: false))
        try await second.value
        try await wait { gate.continuation != nil }
        let queued = Task { try await deliver(h, request(host: 3)) }
        try await wait { h.approvals.panels.count == 2 }
        #expect(h.approvals.panels.first?.mode == .save)
        try await wait { h.approvals.saveFailed && h.approvals.panels.first?.mode == .first }
        gate.finish()
        h.approvals.rejectAll()
        await #expect(throws: CancellationError.self) { try await queued.value }
        #expect(h.snapshot.rules.count == 1 && h.grants.count == 1 && h.uses == 2)
    }

    @Test func expirationAndDisconnectAffectOnlyOneMember() async throws {
        let h = try interactive()
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let expiring = Task { try await deliver(h, request(), received: .now - .milliseconds(119_650)) }
        let live = Task { try await deliver(h, request()) }
        let cancelled = Task { try await deliver(h, request()) }
        let current = try await panel(h, count: 3)
        #expect(h.approvals.approve(current, minutes: 0, remember: nil, edited: false))
        try await wait { gate.continuation != nil }
        cancelled.cancel()
        await #expect(throws: CancellationError.self) { try await cancelled.value }
        await #expect(throws: CancellationError.self) { try await expiring.value }
        #expect(h.approvals.panels.first?.count == 1)
        gate.finish()
        try await live.value
        #expect(h.uses == 1 && h.confirmations == 1 && h.approvals.panels.isEmpty)
    }

    @Test func earlierDeadlineWinsAndLockDiscardsLateResponse() async throws {
        let h = try interactive()
        let later = Task { try await deliver(h, request()) }
        let original = try await panel(h)
        let earlier = Task { try await deliver(h, request(host: 2), received: .now - .seconds(12)) }
        try await wait { h.approvals.panels.count == 2 }
        let current = try await panel(h)
        #expect(current.id != original.id)
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        #expect(h.approvals.approve(current, minutes: 5, remember: .all, edited: true))
        try await wait { gate.continuation != nil }
        h.lock()
        gate.finish()
        await #expect(throws: CancellationError.self) { try await earlier.value }
        await #expect(throws: CancellationError.self) { try await later.value }
        #expect(h.approvals.panels.isEmpty && h.grants.isEmpty && h.snapshot.rules.isEmpty)
    }
}

extension ApprovalQueueTests {
    @Test func changedGroupDuringSaveOnlyCancelsPersistence() async throws {
        let first = request()
        let second = request()
        let other = request("other")
        let group = UUID()
        var state = PolicySnapshot()
        state.hardware[group] = [try #require(PolicyRequest(first).key), try #require(PolicyRequest(other).key)]
        let h = try interactive(state)
        h.requiresSaveAuthentication = { _ in true }
        let save = Gate()
        h.saveAuthentication = { _, _ in await save.wait() }
        let epoch = h.generation
        h.begin(second)
        defer { h.end(second) }
        let frozen = Task { try await h.authenticatedContext(for: second, context: h.context(for: second)) }
        let signing = Task { try await deliver(h, first) }
        let shown = try await panel(h, count: 2)
        #expect(h.approvals.approve(shown, minutes: 5, remember: .group(group), edited: true))
        let context = try await frozen.value
        defer { h.release(context, for: second) }
        try await signing.value
        try await wait { save.continuation != nil }
        h.revokeKey(other.secret, removedHardware: true)
        save.finish()
        try await wait { h.approvals.panels.isEmpty }
        #expect(h.approvals.saveFailed && !h.waitsForSave(request()))
        try h.validate(second, context: context, generation: epoch)
        try h.prepareDelivery(second)
        h.signed(second)
        #expect(h.uses == 2 && h.snapshot.rules.isEmpty && h.grants.isEmpty)
    }

    @Test func directOnceCollectsFromFirstArrivalAndFreezesAtAuthentication() async throws {
        let ask = ApplicationRule(application: app, scope: .all(.login), decision: .ask)
        let h = try interactive(.init(rules: [ask]))
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let clock = ClockFixture()
        let start = clock.instant
        h.approvals.collectionTime = { clock.instant }
        var tasks = [Task<Void, any Error>]()
        for offset in [0, 5, 20] {
            let arrival = start.advanced(by: .milliseconds(offset))
            clock.instant = arrival
            tasks.append(Task { try await deliver(h, request(), received: arrival) })
            let count = tasks.count
            try await wait { h.approvals.panels.first?.count == count }
        }
        clock.instant = start.advanced(by: .milliseconds(49))
        h.approvals.pump()
        #expect(h.approvals.panels.first?.authenticating == false)
        clock.instant = start.advanced(by: .milliseconds(50))
        h.approvals.pump()
        try await wait { gate.continuation != nil }
        let first = try #require(h.approvals.panels.first)
        #expect(first.count == 3 && first.authenticating && first.mode == .direct)
        let late = Task { try await deliver(h, request(), received: start.advanced(by: .milliseconds(51))) }
        try await wait { h.approvals.panels.count == 2 }
        #expect(h.approvals.panels.last?.count == 1 && h.confirmations == 1)
        h.challenge = { _, _, _ in true }
        clock.instant = start.advanced(by: .milliseconds(101))
        gate.finish()
        for task in tasks { try await task.value }
        try await late.value
        #expect(h.uses == 4 && h.confirmations == 2 && h.reuses == 0 && h.grants.isEmpty)
    }

    @Test func waitingRequestExpiresWhileAnotherBatchAuthenticates() async throws {
        let h = try interactive(.init(rules: [timed]))
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let active = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        let later = Task { try await deliver(h, request(host: 2), received: .now - .milliseconds(119_800)) }
        try await wait { h.approvals.panels.count == 2 }
        await #expect(throws: CancellationError.self) { try await later.value }
        #expect(h.confirmations == 1 && h.approvals.panels.count == 1)
        gate.finish()
        try await active.value
        #expect(h.activeGrants.count == 1 && h.confirmations == 1)
    }

    @Test(arguments: [true, false])
    func interactiveRecoverySharesLaterWaiters(cancelPrompt: Bool) async throws {
        let clock = ClockFixture()
        let h = try interactive(.init(rules: [timed]), clock: clock)
        try await deliver(h, request())
        let expiry = try #require(h.activeGrants.first?.expiry)
        h.pause(.screen)
        clock.instant += .seconds(60)
        h.resume(.screen)
        let gate = Gate()
        var prompts = 0
        h.challenge = { _, _, _ in
            prompts += 1
            if prompts == 1 { return await gate.wait() }
            return false
        }
        let initial = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        let restoring = try await panel(h)
        let later = (0..<2).map { _ in Task { try await deliver(h, request()) } }
        try await wait { h.approvals.panels.map(\.count).reduce(0, +) == 3 }
        #expect(h.approvals.panels.map(\.id) == [restoring.id])
        initial.cancel()
        await #expect(throws: CancellationError.self) { try await initial.value }
        #expect(h.approvals.panels.first?.id == restoring.id)
        gate.finish(!cancelPrompt)
        for waiter in later {
            if cancelPrompt {
                await #expect(throws: CancellationError.self) { try await waiter.value }
            } else { try await waiter.value }
        }
        #expect(prompts == 1 && h.approvals.panels.isEmpty)
        let grant = try #require(h.activeGrants.first)
        #expect(grant.expiry == expiry && grant.needsUnlock == cancelPrompt)
        #expect(grant.uses == (cancelPrompt ? 1 : 3))
    }

    @Test func simpleApprovalSurvivesUnrelatedGroupMemberRemoval() async throws {
        let target = request()
        let other = request("other")
        var state = PolicySnapshot(rules: [timed])
        state.hardware[UUID()] = [try #require(PolicyRequest(target).key), try #require(PolicyRequest(other).key)]
        let h = try interactive(state)
        h.matchedMode = { .simple }
        let caller = Task { try await deliver(h, target) }
        defer { h.approvals.rejectAll() }
        let original = try await panel(h)
        #expect(original.mode == .simple && !original.canSave)
        h.revokeKey(other.secret, removedHardware: true)
        let current = try await panel(h)
        try #require(current.id == original.id && current.revision == original.revision)
        try #require(h.approvals.approve(original, minutes: 5, remember: nil, edited: true))
        try await caller.value
        #expect(h.activeGrants.first?.approvedMinutes == 5)
    }

    @Test(arguments: [true, false])
    func refreshedGroupApprovalKeepsItsPlace(directFollower: Bool) async throws {
        let target = request()
        let other = request("other")
        let follower = request("follower")
        let group = UUID()
        var state = PolicySnapshot()
        state.hardware[group] = [try #require(PolicyRequest(target).key), try #require(PolicyRequest(other).key)]
        if directFollower {
            let key = try #require(PolicyRequest(follower).key)
            state.rules = [.init(application: app, scope: .key(key, .login), decision: .fiveMinutes)]
        }
        let h = try interactive(state)
        let received = ContinuousClock.now
        let first = Task { try await deliver(h, target, received: received) }
        _ = try await panel(h)
        let sibling = Task { try await deliver(h, request(), received: received) }
        let old = try await panel(h, count: 2)
        let second = Task { try await deliver(h, follower, received: received) }
        defer { h.approvals.rejectAll() }
        try await wait { h.approvals.panels.count == 2 }
        h.revokeKey(other.secret, removedHardware: true)
        let updated = try #require(h.approvals.panels.first)
        try #require(updated.request.id == target.id && updated.id != old.id)
        #expect(updated.deadline == old.deadline && updated.groups == [group] && updated.count == 2)
        #expect(h.approvals.panels.count == 2 && !h.approvals.panels[1].authenticating)
        #expect(!h.approvals.approve(old, minutes: 5, remember: .group(group), edited: true))
        try #require(h.approvals.approve(updated, minutes: 5, remember: .group(group), edited: true))
        try await first.value
        try await sibling.value
        #expect(h.catalog.rule(app, .group(group, .login))?.decision == .fiveMinutes)
        if !directFollower {
            let next = try await panel(h)
            try #require(h.approvals.approve(next, minutes: 0, remember: nil, edited: false))
        }
        try await second.value
        #expect(h.confirmations == 2 && h.uses == 3)
    }

    @Test func equalDeadlinesFollowArrivalAfterEarlierMemberLeaves() async throws {
        let h = try interactive()
        let received = ContinuousClock.now
        let first = Task { try await deliver(h, request(), received: received) }
        let original = try await panel(h)
        let second = Task { try await deliver(h, request(host: 2), received: received) }
        try await wait { h.approvals.panels.count == 2 }
        let earlier = Task { try await deliver(h, request(host: 2), received: received - .seconds(10)) }
        try await wait { h.approvals.panels.first?.count == 2 }
        earlier.cancel()
        await #expect(throws: CancellationError.self) { try await earlier.value }
        #expect(h.approvals.panels.first?.id == original.id)
        h.approvals.rejectAll()
        for task in [first, second] {
            await #expect(throws: CancellationError.self) { try await task.value }
        }
    }

    @Test(arguments: [true, false])
    func expiredRecoveryKeepsPriorityOverDirectFollower(timerFires: Bool) async throws {
        let clock = ClockFixture()
        let h = try interactive(.init(rules: [timed]), clock: clock)
        try await deliver(h, request())
        let expiry = try #require(h.activeGrants.first?.expiry)
        h.pause(.screen)
        h.resume(.screen)
        let gate = Gate()
        defer { gate.finish(); h.approvals.rejectAll() }
        h.challenge = { [weak h] _, _, _ in h?.confirmations == 1 ? await gate.wait() : true }
        let received = ContinuousClock.now - .seconds(1)
        let first = Task { try await deliver(h, request(), received: received) }
        try await wait { gate.continuation != nil }
        let sibling = Task { try await deliver(h, request(), received: received) }
        let old = try await panel(h, count: 2)
        let follower = Task { try await deliver(h, request("other")) }
        try await wait { h.approvals.panels.count == 2 }
        h.matchedMode = { .simple }
        clock.instant = expiry
        if timerFires { h.expire() }
        gate.finish()
        try await wait { h.approvals.panels.first?.mode == .simple }
        let current = try #require(h.approvals.panels.first)
        #expect(current.deadline == old.deadline && current.id != old.id)
        try #require(current.count == 2 && h.approvals.panels.count == 2 && h.confirmations == 1)
        try #require(h.approvals.approve(current, minutes: 1, remember: nil, edited: true))
        try await first.value
        try await sibling.value
        try await follower.value
        #expect(h.uses == 3 && h.confirmations == 3)
        #expect(h.grants[AuthorizationScope(request())]?.expiry == expiry + .seconds(60))
    }

    @Test func reauthenticationOnExpiryUsesModeWithoutRestartingRequestDeadline() async throws {
        let clock = ClockFixture()
        let h = try interactive(.init(rules: [timed]), clock: clock)
        try await deliver(h, request())
        let expiry = try #require(h.activeGrants.first?.expiry)
        h.pause(.screen)
        h.resume(.screen)
        h.matchedMode = { .simple }
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let active = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        let restore = try #require(h.approvals.panels.first)
        #expect(restore.mode == .restore)
        clock.instant = expiry
        h.expire()
        gate.finish()
        try await wait { h.approvals.panels.first?.mode == .simple }
        let fresh = try #require(h.approvals.panels.first)
        #expect(fresh.deadline == restore.deadline)
        h.challenge = { _, _, _ in true }
        #expect(h.approvals.approve(fresh, minutes: 1, remember: nil, edited: true))
        try await active.value
        #expect(h.activeGrants.first?.expiry == expiry.advanced(by: .seconds(60)))
    }

    @Test func saveDeadlineRunsWhileWaitingForInteraction() async throws {
        let h = try interactive()
        h.requiresSaveAuthentication = { _ in true }
        h.saveTimeout = .milliseconds(180)
        h.saveAuthentication = { _, _ in Issue.record("Timed-out save started authentication"); return false }
        let first = request()
        h.begin(first)
        let approval = Task { try await h.authenticatedContext(for: first, context: h.context(for: first)) }
        let initial = try await panel(h)
        #expect(h.approvals.approve(initial, minutes: 5, remember: .exact, edited: false))
        let context = try await approval.value
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let busy = Task { try await deliver(h, request(host: 2)) }
        let unrelated = try await panel(h)
        #expect(h.approvals.approve(unrelated, minutes: 0, remember: nil, edited: false))
        try await wait { gate.continuation != nil }
        try h.prepareDelivery(first)
        h.signed(first)
        h.release(context, for: first)
        h.end(first)
        try await wait { h.approvals.panels.count == 2 }
        try await wait { h.approvals.saveFailed && h.approvals.panels.count == 1 }
        #expect(h.approvals.panels.first?.id == unrelated.id && h.snapshot.rules.isEmpty)
        gate.finish()
        try await busy.value
        #expect(h.uses == 2 && h.grants.isEmpty)
    }
}
