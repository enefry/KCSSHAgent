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
