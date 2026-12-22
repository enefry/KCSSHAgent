import Foundation
import LocalAuthentication
import SecretKit
import CertificateKit
@testable import SSHProtocolKit
import Testing
@testable import SecretAgentKit
@testable import VaultKit

private struct LifecycleKey: Secret, AuthorizationKeyProviding {
    let id: String
    var vault: String?
    var authorizationKeyID: AuthorizationKeyID {
        if let vault { return .vault(vault + "." + id) }
        return .secureEnclave(id)
    }
    var name = "Work"
    var publicKey = Data(repeating: 1, count: 32)
    let attributes = Attributes(keyType: .ed25519, authentication: .presenceRequired)
}

private struct ExpiringStore: SecretStore {
    let id = UUID()
    let name = "Test"
    let isAvailable = true
    let secrets: [LifecycleKey]
    let attempt: @MainActor @Sendable () async throws -> Void

    func reloadSecrets() async {}

    func sign(data: Data, with secret: LifecycleKey, for provenance: SigningRequestProvenance,
              target: SigningRequestTarget?, context: LAContext?) async throws -> Data {
        try await attempt()
        return Data(repeating: 1, count: 64)
    }
}

@MainActor final class ClockFixture {
    var instant = ContinuousClock.now
}

@MainActor final class Gate {
    var continuation: CheckedContinuation<Bool, Never>?
    func wait() async -> Bool {
        await withCheckedContinuation { continuation = $0 }
    }
    func finish(_ answer: Bool = true) {
        continuation?.resume(returning: answer)
        continuation = nil
    }
}

@MainActor protocol ApprovalFixture {}

extension ApprovalFixture {
    var app: SigningIdentity { SigningIdentity("TEAM:app")! }
    var timed: ApplicationRule {
        ApplicationRule(application: app, scope: .all(.login), decision: .fifteenMinutes)
    }

    func request(_ id: String = "primary", host: UInt8 = 1, secret: AnySecret? = nil) -> SignatureRequest {
        var chain = SigningRequestProvenance(root: .init(pid: 43, processName: "ssh", appName: nil,
            iconURL: nil, path: "/usr/bin/ssh", validSignature: true, parentPID: 42,
            signingIdentity: "apple:ssh", startTime: 43))
        chain.chain.append(.init(pid: 42, processName: "App", appName: "App", iconURL: nil,
            path: "/Applications/App.app/Contents/MacOS/App", validSignature: true, parentPID: nil,
            signingIdentity: "TEAM:app", startTime: 42))
        return SignatureRequest(secret: secret ?? AnySecret(LifecycleKey(id: id)), provenance: chain,
            target: .connection(.init(username: "git", hasSignature: true, publicKeyAlgorithm: "ssh-ed25519",
                                      publicKey: Data(), hostKey: Data([host]), host: nil, verified: true)))
    }

    func handler(_ state: PolicySnapshot, memory: PolicyMemory = PolicyMemory(),
                         clock: ClockFixture = ClockFixture()) throws -> AuthenticationHandler {
        _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: memory, now: { clock.instant })
        handler.challenge = { _, _, _ in true }
        return handler
    }

    func wait(until ready: () -> Bool) async throws {
        let end = ContinuousClock.now.advanced(by: .seconds(5))
        while !ready(), ContinuousClock.now < end { try await Task.sleep(for: .milliseconds(2)) }
        try #require(ready())
    }

    func deliver(_ handler: AuthenticationHandler, _ request: SignatureRequest,
                         success: Bool = true, received: ContinuousClock.Instant = .now, beforeWrite: () -> Void = {}) async throws {
        let generation = handler.generation
        handler.begin(request, received: received)
        defer { handler.end(request) }
        let context = try await handler.authenticatedContext(for: request, context: handler.context(for: request))
        defer { handler.release(context, for: request) }
        try handler.validate(request, context: context, generation: generation)
        try handler.prepareDelivery(request)
        beforeWrite()
        if success { handler.signed(request) }
    }

}

@MainActor @Suite(.serialized) struct AuthorizationLifecycleTests: ApprovalFixture {
    enum LateExpiry: CaseIterable { case duringRecovery, afterRecovery, cancelled, afterNewPrompt, revoked }

    @Test(arguments: LateExpiry.allCases, [true, false])
    func concurrentProviderExpiryUsesSameRecovery(timing: LateExpiry, interactive: Bool) async throws {
        let h = try handler(.init(rules: [.init(application: app, scope: .all(.signature), decision: .fiveMinutes)]))
        h.interactive = interactive
        let first = Gate(), second = Gate(), unlock = Gate()
        defer { first.finish(); second.finish(); unlock.finish(); h.lock() }
        let key = LifecycleKey(id: "work")
        let list = SecretStoreList()
        var attempts = 0
        list.add(store: ExpiringStore(secrets: [key]) {
            attempts += 1
            if attempts == 2 || attempts == 3 {
                _ = await (attempts == 2 ? first : second).wait()
                throw SigningAccessExpired()
            }
        })
        var peer = SigningRequestProvenance(root: .init(pid: 43, processName: "ssh-keygen", appName: nil,
            iconURL: nil, path: "/usr/bin/ssh-keygen", validSignature: true, parentPID: 42,
            signingIdentity: "apple:ssh-keygen", startTime: 43))
        peer.chain.append(try #require(request().provenance.chain.last))
        let input = SSHAgent.Request.signRequest(.init(keyBlob: OpenSSHPublicKeyWriter().data(secret: key),
            dataToSign: .init(raw: Data([1]), decoded: .sshSig(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data())))))
        func sign() async -> Bool {
            let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: h)
            return await agent.handle(request: input, provenance: peer, hosts: nil) != SSHAgent.Response.agentFailure.data.lengthAndData
        }
        try #require(await sign())
        let grant = try #require(h.activeGrants.first)
        h.challenge = { [weak h] _, _, _ in h?.confirmations == 2 ? await unlock.wait() : false }
        let one = Task { await sign() }
        try await wait { first.continuation != nil }
        var returned = false
        let two = Task {
            defer { returned = true }
            return await sign()
        }
        try await wait { second.continuation != nil }
        first.finish()
        try await wait { unlock.continuation != nil }
        if timing == .duringRecovery {
            second.finish()
            try await wait {
                returned || h.approvals.panels.first?.count == 2 || h.participantCount(for: grant.rule.scope) == 2
            }
            #expect(!returned)
        }
        let cancelled = timing == .cancelled || timing == .afterNewPrompt
        unlock.finish(!cancelled)
        #expect(await one.value == !cancelled)
        if timing == .revoked { h.revoke(grant.rule.scope) }
        if timing == .afterNewPrompt {
            h.challenge = { _, _, _ in true }
            try #require(await sign())
        }
        second.finish()
        let both = timing == .duringRecovery || timing == .afterRecovery
        #expect(await two.value == both)
        #expect(h.confirmations == (timing == .afterNewPrompt ? 3 : 2) && h.approvals.panels.isEmpty)
        #expect(attempts == (both ? 5 : timing == .cancelled ? 3 : 4))
        if timing != .revoked { #expect(h.activeGrants.first?.expiry == grant.expiry) }
    }

    @Test func overlapAndSharedRecoverySurviveOneDisconnect() async throws {
        let clock = ClockFixture()
        let h = try handler(.init(rules: [timed]), clock: clock)
        let scope = AuthorizationScope(request())
        var selections = 0
        h.approvalChoice = { _, _ in selections += 1; return nil }
        try await deliver(h, request())
        let initial = try #require(h.grants[scope])
        let original = try #require(initial.context?.laContext)
        h.pause(.sleep)
        let epoch = h.generation
        h.pause(.screen)
        #expect(h.activity.isEmpty && h.grants[scope]?.needsUnlock == true)
        h.resume(.sleep)
        #expect(h.suspensions == [.screen])
        await #expect(throws: PolicyFailure.self) { try await deliver(h, request()) }
        #expect(h.receiveGroups(.init(vault: "v", revisions: [], localWrites: [:])))
        #expect(h.generation == epoch)
        clock.instant += .seconds(110)
        h.resume(.screen)
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let callers = (0..<3).map { _ in Task { try await deliver(h, request()) } }
        try await wait { gate.continuation != nil && h.participantCount(for: scope) == 3 }
        callers[0].cancel()
        await #expect(throws: CancellationError.self) { try await callers[0].value }
        gate.finish()
        for task in callers.dropFirst() { try await task.value }
        let next = try #require(h.grants[scope])
        #expect(next.expiry == initial.expiry && next.uses == 3)
        #expect(next.context?.laContext !== original)
        #expect(h.confirmations == 1 && selections == 1)
        clock.instant = try #require(next.expiry)
        h.expire()
        #expect(h.grants.isEmpty)
    }

    @Test func cancelledRecoveryAndLateCallbackAfterSwitch() async throws {
        let h = try handler(.init(rules: [timed]))
        try await deliver(h, request())
        h.pause(.screen)
        h.resume(.screen)
        h.challenge = { _, _, _ in false }
        await #expect(throws: CancellationError.self) { try await deliver(h, request()) }
        #expect(h.grants.values.first?.needsUnlock == true)
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let requestTask = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        h.lock()
        gate.finish()
        h.resume(.screen)
        await #expect(throws: CancellationError.self) { try await requestTask.value }
        #expect(h.grants.isEmpty && h.activity.isEmpty)
    }

    @Test func expiresDuringRecovery() async throws {
        let clock = ClockFixture()
        let h = try handler(.init(rules: [timed]), clock: clock)
        try await deliver(h, request())
        let end = try #require(h.grants.values.first?.expiry)
        h.pause(.screen)
        h.resume(.screen)
        let gate = Gate()
        var approvals = 0
        h.approvalChoice = { _, _ in approvals += 1; return nil }
        h.challenge = { _, _, _ in await gate.wait() }
        let pending = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        clock.instant = end
        h.challenge = { _, _, _ in true }
        h.expire()
        gate.finish()
        try await pending.value
        #expect(h.confirmations == 2 && approvals == 1)
        #expect(h.grants.values.first?.expiry == end.advanced(by: .seconds(900)))
        #expect(h.grants.values.first?.uses == 1)
    }

    @Test func hardwareRemovalDuringSigningInvalidatesOnlyThisKey() async throws {
        let original = request()
        let key = try #require(PolicyRequest(original).key)
        let group = UUID()
        var snapshot = PolicySnapshot(rules: [timed])
        snapshot.hardware[group] = [key]
        let memory = PolicyMemory()
        let h = try handler(snapshot, memory: memory)
        try await deliver(h, request("other"))
        try await deliver(h, request(host: 2))
        let generation = h.generation
        h.begin(original)
        defer { h.end(original) }
        let context = try await h.authenticatedContext(for: original, context: h.context(for: original))
        defer { h.release(context, for: original) }
        h.revokeKey(original.secret, removedHardware: true)
        #expect(throws: CancellationError.self) { try h.validate(original, context: context, generation: generation) }
        #expect(h.generation == generation && h.grants.count == 1)
        try await deliver(h, request("other"))
        #expect(h.reuses == 1)
        #expect(try AuthorizationStore(storage: memory).load().1.hardware[group] == [])
    }
}

extension AuthorizationLifecycleTests {
    @Test(arguments: [false, true])
    func onlyChangedTargetsWaitForCommit(all: Bool) async throws {
        let target = request()
        let group = UUID()
        let exception = request(host: 2)
        let exact = try #require(PolicyRequest(exception).authenticationScope)
        var snapshot = PolicySnapshot(rules: [
            .init(application: app, scope: .exact(exact.key, exact.target), decision: .fiveMinutes),
            .init(application: app, scope: .key(try #require(PolicyRequest(request("denied")).key), .login),
                  decision: .deny)
        ])
        snapshot.hardware[group] = [exact.key]
        let clock = ClockFixture()
        let memory = PolicyMemory()
        let h = try handler(snapshot, memory: memory, clock: clock)
        let selection = all ? PolicyScope.all(.login) : .group(group, .login)
        let gate = Gate()
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: selection) }
        h.saveAuthentication = { _, _ in await gate.wait() }
        let start = clock.instant
        try await deliver(h, target) {
            #expect(h.pendingSaves.count == 1 && !h.waitsForSave(target))
            #expect(h.waitsForSave(request()) && h.waitsForSave(request(host: 3)))
            #expect(!h.waitsForSave(exception) && !h.waitsForSave(request("denied")))
            #expect(h.waitsForSave(request("other")) == all)
            #expect(gate.continuation == nil)
        }
        try await wait { gate.continuation != nil }
        h.approvalChoice = nil
        let waiting = Task { try await deliver(h, request()) }
        let disconnect = Task { try await deliver(h, request(host: 3)) }
        try await wait { h.saveWaiters.count == 2 }
        disconnect.cancel()
        await #expect(throws: CancellationError.self) { try await disconnect.value }
        await #expect(throws: PolicyFailure.self) { try await deliver(h, request("denied")) }
        try await deliver(h, exception)
        let exceptID = try #require(h.grants[AuthorizationScope(exception)]?.id)
        #expect(h.saveWaiters.count == 1 && h.confirmations == 2)
        #expect(try AuthorizationStore(storage: memory).load().1 == snapshot)
        clock.instant += .seconds(100)
        gate.finish()
        try await waiting.value
        #expect(h.confirmations == 2 && h.reuses == 1)
        #expect(h.pendingSaves.isEmpty && h.saveWaiters.isEmpty)
        #expect(h.grants[AuthorizationScope(exception)]?.id == exceptID)
        #expect(h.grants[AuthorizationScope(target)]?.expiry == start.advanced(by: .seconds(900)))
        #expect(try AuthorizationStore(storage: memory).load().1.rules.last?.scope == selection)
    }

    enum SaveFailure: CaseIterable { case write, commit, userCancel, timeout, pause, revoked }

    @Test(arguments: SaveFailure.allCases)
    func completedSignatureNeverBecomesAnUncommittedGrant(_ failure: SaveFailure) async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(), memory: memory)
        let gate = Gate()
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: .all(.login)) }
        h.saveAuthentication = { _, _ in await gate.wait() }
        if failure == .timeout { h.saveTimeout = .milliseconds(150) }
        try await deliver(h, request(), success: failure != .write)
        if failure == .write {
            #expect(h.pendingSaves.isEmpty && h.uses == 0 && gate.continuation == nil)
        } else {
            try await wait { gate.continuation != nil }
            #expect(h.uses == 1)
            switch failure {
            case .commit: memory.failCommit = true
            case .pause: h.pause(.screen); h.resume(.screen)
            case .revoked: h.revokeKey(request().secret)
            case .timeout: try await wait { h.pendingSaves.isEmpty }
            default: break
            }
            gate.finish(failure != .userCancel)
            try await wait { h.pendingSaves.isEmpty }
            #expect(h.ruleSaveFailed)
        }
        #expect(h.grants.isEmpty && !h.policyUnavailable)
        h.approvalChoice = nil
        let before = h.confirmations
        try await deliver(h, request())
        #expect(h.confirmations == before + 1 && h.grants.isEmpty)
        #expect(try AuthorizationStore(storage: memory).load().1.rules.isEmpty)
    }

    @Test func unchangedBaselineKeepsTemporaryDeadline() async throws {
        let h = try handler(.init())
        let scope = AuthorizationScope(request())
        h.requiresSaveAuthentication = { _ in false }
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: nil) }
        try await deliver(h, request())
        let grant = try #require(h.grants[scope])
        #expect(grant.baseline == .unmatched && grant.approvedMinutes == 15)
        let other = try #require(PolicyRequest(request("other")).key)
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: .key(other, .login)) }
        try await deliver(h, request("other"))
        #expect(h.grants[scope]?.expiry == grant.expiry)
        let key = try #require(PolicyRequest(request()).key)
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: .key(key, .login)) }
        try await deliver(h, request(host: 3))
        #expect(h.grants[scope] == nil && h.confirmations == 3)
        #expect(h.grants[AuthorizationScope(request(host: 3))]?.baseline == .matched(.fifteenMinutes))
        #expect(h.pendingSaves.isEmpty && h.snapshot.rules.count == 2)
    }

    @Test func frozenDeliveriesCommitOnceAfterFirstSuccessfulResponse() async throws {
        let h = try handler(.init())
        var prompts = 0
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 5, remember: .all(.login)) }
        h.saveAuthentication = { _, _ in prompts += 1; return true }
        let first = request(), second = request()
        h.begin(first)
        let context = try await h.authenticatedContext(for: first, context: h.context(for: first))
        try await deliver(h, second)
        try await wait { prompts == 1 }
        #expect(h.pendingSaves.count == 1 && h.snapshot.rules.isEmpty)
        #expect(!h.waitsForSave(first))
        try h.validate(first, context: context, generation: h.generation)
        try h.prepareDelivery(first)
        h.signed(first)
        h.release(context, for: first)
        h.end(first)
        try await wait { h.pendingSaves.isEmpty }
        #expect(h.snapshot.rules.count == 1 && prompts == 1)
        #expect(h.uses == 2 && h.confirmations == 1)
    }

    @Test func passwordMaterialIsClearedAndRebuiltWithoutExtendingGrant() async throws {
        let vault = VaultStore(storage: EphemeralStorage())
        let password = "ephemeral lifecycle test"
        try await vault.perform(.initialize(password))
        try await vault.perform(.create("work", "", "", .p384), password: password)
        let key = try #require(vault.secrets.first)
        let item = request(secret: AnySecret(key))
        let h = try handler(.init(rules: [timed]))
        var prompts = 0
        vault.requestPassword = { _ in prompts += 1; return password }
        vault.onKeysRevoked = { [weak h] keys in
            for revoked in keys { h?.revokeKey(AnySecret(revoked)) }
        }
        h.challenge = { _, context, reason in
            try await vault.preparePassword(for: key, context: context, reason: reason)
        }
        h.onLock = { vault.lock() }
        h.onInvalidate = { vault.invalidate($0) }
        try await deliver(h, item)
        let grant = try #require(h.grants.values.first)
        let old = try #require(grant.context)
        h.pause(.sleep)
        await #expect(throws: SigningAccessExpired.self) {
            try await vault.sign(data: Data([1]), with: key, for: item.provenance, target: item.target, context: old.laContext)
        }
        #expect(await vault.refreshForResume())
        h.resume(.sleep)
        try await deliver(h, request(secret: AnySecret(key)))
        let restored = try #require(h.grants.values.first)
        #expect(restored.expiry == grant.expiry && prompts == 2)
        let result = try await vault.sign(data: Data([1]), with: key, for: item.provenance, target: item.target,
                                          context: restored.context?.laContext)
        #expect(!result.isEmpty)
        try await vault.perform(.disable(key))
        #expect(h.grants.isEmpty && vault.secrets.isEmpty)
    }
}

extension AuthorizationLifecycleTests {
    @Test func syncedDenialBlocksDeliveryAndSurvivesPendingRelaxation() async throws {
        let storage = EphemeralStorage()
        let repository = VaultRepository(storage: storage)
        let password = "isolated group lifecycle"
        let header = try await repository.initialize(password: password)
        let master = try await repository.unlock(expected: header, password: password,
                                                  context: AuthenticationReference(value: LAContext()))
        let vault = try #require(storage.list(.groupSigningMetadata).keys.first)
        let secret = AnySecret(LifecycleKey(id: String(repeating: "1", count: 32), vault: vault))
        let item = request(secret: secret)
        let key = try #require(PolicyRequest(item).key)
        let group = UUID()
        let empty = try await repository.writeGroup(group, name: "restricted", members: [], replacing: nil,
                                                    expected: header, master: master)
        let deny = ApplicationRule(application: app, scope: .group(group, .login), decision: .deny)
        var initial = PolicySnapshot(rules: [timed, deny])
        try initial.receive(await repository.groups(expected: header))
        let h = try handler(initial)
        try await deliver(h, request("other"))
        try await deliver(h, request(secret: secret))
        let epoch = h.generation
        let other = try #require(h.grants[AuthorizationScope(request("other"))])
        h.begin(item)
        defer { h.end(item) }
        let context = try await h.authenticatedContext(for: item, context: h.context(for: item))
        defer { h.release(context, for: item) }
        let denied = try await repository.writeGroup(group, name: "restricted", members: [key], replacing: empty,
                                                     expected: header, master: master)
        let sync = try await repository.groups(expected: header)
        let queued = try handler(initial)
        queued.interactive = true
        queued.matchedMode = { .simple }
        defer { queued.approvals.rejectAll() }
        let waiting = Task { try await deliver(queued, request(secret: secret)) }
        try await wait { queued.approvals.panels.first?.mode == .simple }
        try #require(queued.receiveGroups(sync))
        do {
            try await waiting.value
            Issue.record("Expected a policy denial")
        } catch PolicyFailure.denied {}
        #expect(queued.activity.first?.result == String(localized: .activityDenied))
        #expect(queued.confirmations == 0 && queued.approvals.panels.isEmpty)
        #expect(h.receiveGroups(sync))
        #expect(throws: CancellationError.self) { try h.validate(item, context: context, generation: epoch) }
        #expect(h.grants[AuthorizationScope(item)] == nil && h.generation == epoch)
        _ = try await repository.writeGroup(group, name: "restricted", members: [], replacing: denied,
                                            expected: header, master: master)
        let relaxed = try await repository.groups(expected: header)
        #expect(h.receiveGroups(relaxed) && h.pendingGroupReviews == 1)
        await #expect(throws: PolicyFailure.self) { try await deliver(h, request(secret: secret)) }
        try await deliver(h, request("other"))
        #expect(h.grants[other.rule.scope]?.expiry == other.expiry && h.confirmations == 2)
    }

    @Test func revokeDuringApprovalAndPauseBeforeDelivery() async throws {
        let h = try handler(.init(rules: [timed]))
        let gate = Gate()
        h.challenge = { _, _, _ in await gate.wait() }
        let pending = Task { try await deliver(h, request()) }
        try await wait { gate.continuation != nil }
        h.revokeKey(request().secret)
        gate.finish()
        await #expect(throws: CancellationError.self) { try await pending.value }
        #expect(h.grants.isEmpty)
        h.challenge = { _, _, _ in true }
        let item = request()
        h.begin(item)
        defer { h.end(item) }
        let epoch = h.generation
        let context = try await h.authenticatedContext(for: item, context: h.context(for: item))
        defer { h.release(context, for: item) }
        h.pause(.screen)
        h.resume(.screen)
        #expect(throws: CancellationError.self) { try h.validate(item, context: context, generation: epoch) }
        #expect(h.grants.isEmpty && h.uses == 0)
    }
}

extension AuthorizationLifecycleTests {
    @Test func interruptedCommitRequiresExactReadback() async throws {
        let memory = PolicyMemory()
        let h = try handler(.init(), memory: memory)
        memory.loseAcknowledgement = true
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: .all(.login)) }
        h.requiresSaveAuthentication = { _ in false }
        try await deliver(h, request())
        #expect(!h.ruleSaveFailed && h.activeGrants.count == 1)
        #expect(try AuthorizationStore(storage: memory).load().1 == h.snapshot)
        try await deliver(h, request())
        #expect(h.confirmations == 1 && h.reuses == 1)
    }

    @Test func groupChangedDuringApprovalDoesNotWidenProposal() async throws {
        let group = UUID()
        let first = request()
        let other = request("other")
        var snapshot = PolicySnapshot()
        snapshot.hardware[group] = [try #require(PolicyRequest(first).key), try #require(PolicyRequest(other).key)]
        let h = try handler(snapshot)
        let gate = Gate()
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 15, remember: .group(group, .login)) }
        h.challenge = { _, _, _ in await gate.wait() }
        h.requiresSaveAuthentication = { _ in false }
        let task = Task { try await deliver(h, first) }
        try await wait { gate.continuation != nil }
        h.revokeKey(other.secret, removedHardware: true)
        gate.finish()
        try await task.value
        #expect(h.uses == 1 && h.ruleSaveFailed)
        #expect(h.snapshot.rules.isEmpty && h.grants.isEmpty && h.pendingSaves.isEmpty)
    }
}

extension AuthorizationLifecycleTests {
    @Test func failedSaveReleasesWaitersWhileFrozenDeliveryFinishes() async throws {
        let h = try handler(.init())
        let gate = Gate()
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 5, remember: .all(.login)) }
        h.saveAuthentication = { _, _ in await gate.wait() }
        let frozen = request()
        h.begin(frozen)
        let context = try await h.authenticatedContext(for: frozen, context: h.context(for: frozen))
        try await deliver(h, request())
        try await wait { gate.continuation != nil }
        #expect(h.activeGrants.isEmpty && h.grants.isEmpty)
        h.approvalChoice = { _, _ in ApprovalChoice(minutes: 1, remember: nil) }
        let waiting = Task { try await deliver(h, request()) }
        try await wait { h.saveWaiters.count == 1 }
        gate.finish(false)
        try await wait { h.saveWaiters.isEmpty }
        try await waiting.value
        try h.validate(frozen, context: context, generation: h.generation)
        try h.prepareDelivery(frozen)
        h.signed(frozen)
        h.release(context, for: frozen)
        h.end(frozen)
        #expect(h.activeGrants.first?.approvedMinutes == 1 && h.activeGrants.first?.uses == 1)
        #expect(h.confirmations == 2 && h.uses == 3 && h.ruleSaveFailed)
        #expect(h.snapshot.rules.isEmpty && h.pendingSaves.isEmpty)
    }
}
