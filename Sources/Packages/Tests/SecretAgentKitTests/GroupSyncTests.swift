import CryptoKit
import Foundation
import LocalAuthentication
import SecretKit
import Testing
@testable import VaultKit
@testable import SecretAgentKit

private struct Device {
    let storage: EphemeralStorage
    let repo: VaultRepository
    let header: Data
    let master: SymmetricKey
    let vault: String

    init() async throws {
        let store = EphemeralStorage()
        storage = store
        let repository = VaultRepository(storage: store)
        repo = repository
        let password = "group tests only"
        header = try await repository.initialize(password: password)
        master = try await repository.unlock(expected: header, password: password,
                                              context: AuthenticationReference(value: LAContext()))
        vault = try #require(store.list(.groupSigningMetadata).keys.first)
    }

    func member(_ n: Int) -> PolicyKey {
        PolicyKey(id: .vault(vault + "." + String(format: "%032d", n)),
                  fingerprint: "SHA256:" + Data(SHA256.hash(data: Data(String(n).utf8))).base64EncodedString().dropLast())
    }

    func publish(_ members: Set<PolicyKey>, _ previous: GroupRevision? = nil,
                 name: String? = "Confidential team") async throws -> GroupRevision {
        try await repo.writeGroup(previous?.id ?? UUID(), name: name, members: members, replacing: previous,
                                  expected: header, master: master)
    }

    func copy(to peer: EphemeralStorage) throws {
        for collection in VaultKit.Collection.allCases where collection.sync {
            for (id, data) in storage.list(collection) {
                try peer.put(collection, id, data, replacing: peer.read(collection, id))
            }
        }
    }

    func peer() async throws -> (EphemeralStorage, VaultRepository) {
        let peer = EphemeralStorage()
        try copy(to: peer)
        let repo = VaultRepository(storage: peer)
        _ = try await repo.unlock(expected: header, password: "group tests only",
                                  context: AuthenticationReference(value: LAContext()))
        return (peer, repo)
    }
}

// Each fixture exercises real vault initialization. Avoid running many memory-
// intensive password derivations concurrently with deadline-sensitive Agent tests.
@Suite(.serialized) struct GroupSyncTests {
    @Test func rebuildRetiresOnlyOldVaultPolicy() async throws {
        let device = try await Device()
        let key = device.member(1)
        let group = try await device.publish([key])
        let shared = try await device.publish([])
        let local = PolicyKey(id: .secureEnclave("local-account"), fingerprint: device.member(2).fingerprint)
        let app = try #require(SigningIdentity("TEAM:app"))
        var state = PolicySnapshot(hardware: [shared.id: [local]])
        try state.receive(await device.repo.groups(expected: device.header))
        let hardwareRule = ApplicationRule(application: app, scope: .group(shared.id, .login), decision: .deny)
        let global = ApplicationRule(application: app, scope: .all(.login), decision: .ask)
        state.rules = [
            ApplicationRule(application: app, scope: .key(key, .login), decision: .ask),
            ApplicationRule(application: app, scope: .group(group.id, .login), decision: .deny),
            hardwareRule, global
        ]
        let replacement = try await Device()
        let batch = try await replacement.repo.groups(expected: replacement.header)
        #expect(throws: PolicyFailure.self) { try state.receive(batch) }
        #expect(throws: PolicyFailure.self) { try state.retireVault(replacement.vault) }
        try state.retireVault(device.vault)
        try state.receive(batch)
        try state.validate()
        #expect(state.rules == [hardwareRule, global])
        #expect(state.resolver.groups[shared.id] == [local])
        #expect(state.vault == replacement.vault)
    }

    @Test func backgroundVerificationAndIndependentCollections() async throws {
        let a = try await Device()
        let group = try await a.publish([a.member(1)])
        let other = try await a.publish([])
        let b = EphemeralStorage()
        try a.copy(to: b)
        #expect(b.list(.groupTrust).isEmpty && b.list(.groupDraft).isEmpty)
        #expect(b.list(.groupSigningMetadata).count == 1 && b.list(.groupSnapshot).count == 2)
        #expect(group.signedBytes.range(of: Data("Confidential team".utf8)) == nil)
        let repo = VaultRepository(storage: b)
        await #expect(throws: VaultError.notTrusted) { try await repo.groups(expected: a.header) }
        _ = try await repo.unlock(expected: a.header, password: "group tests only",
                                  context: AuthenticationReference(value: LAContext()))
        let pin = b.list(.groupTrust)
        #expect(pin.count == 1)
        let edited = try await a.publish([a.member(2)], group)
        try a.copy(to: b)
        let received = try await repo.groups(expected: a.header)
        #expect(Set(received.revisions) == [other, edited])
        #expect(try await a.repo.groupName(edited, expected: a.header, master: a.master) == "Confidential team")
        #expect(b.list(.key).isEmpty && b.list(.index).isEmpty)
        var state = PolicySnapshot()
        try state.receive(received)
        let original = state
        let account = a.vault + "." + group.id.uuidString
        var damaged = edited.signedBytes
        damaged[damaged.count - 65] ^= 1
        try b.put(.groupSnapshot, account, damaged, replacing: edited.signedBytes)
        let metadata = try #require(b.read(.groupSigningMetadata, a.vault))
        var forged = metadata
        forged[forged.count - 1] ^= 1
        try b.put(.groupSigningMetadata, a.vault, forged, replacing: metadata)
        _ = try await repo.unlock(expected: a.header, password: "group tests only",
                                  context: AuthenticationReference(value: LAContext()))
        #expect(pin == b.list(.groupTrust))
        let partial = try await repo.groups(expected: a.header)
        #expect(partial.revisions == [other])
        try state.receive(partial)
        #expect(state == original)
        b.remove(.groupSnapshot, account)
        try state.receive(await repo.groups(expected: a.header))
        #expect(state == original)
        try b.put(.groupSnapshot, account, group.signedBytes, replacing: nil)
        try state.receive(await repo.groups(expected: a.header))
        #expect(state == original)
    }

    @Test func sizeLimitAndLocalMembers() async throws {
        let a = try await Device()
        let large = Set((1...80).map(a.member))
        let first = try await a.publish(large)
        #expect(first.signedBytes.count <= 4096)
        print("80 member snapshot bytes", first.signedBytes.count)
        let before = a.storage.list(.groupSnapshot)
        let hardware = PolicyKey(id: .secureEnclave("local-account"), fingerprint: a.member(1).fingerprint)
        await #expect(throws: VaultError.invalid) { try await a.publish([hardware], first) }
        let foreign = PolicyKey(id: .vault(String(repeating: "a", count: 32) + "." + String(repeating: "1", count: 32)),
                                fingerprint: hardware.fingerprint)
        await #expect(throws: VaultError.invalid) { try await a.publish([foreign], first) }
        await #expect(throws: VaultError.tooLarge) { try await a.publish(Set((1...85).map(a.member)), first) }
        #expect(before == a.storage.list(.groupSnapshot))
        var local = PolicySnapshot(hardware: [first.id: [hardware]])
        try local.receive(await a.repo.groups(expected: a.header))
        let store = AuthorizationStore(storage: PolicyMemory())
        _ = try store.save(local, replacing: nil)
        #expect(try store.load().1.resolver.groups[first.id]?.count == 81)
        let (_, peer) = try await a.peer()
        var remote = PolicySnapshot()
        try remote.receive(await peer.groups(expected: a.header))
        #expect(remote.resolver.groups[first.id] == large)
        #expect(remote.hardware.isEmpty)
    }

    @Test func jumpDuplicateReplayAndDeletion() async throws {
        let a = try await Device()
        let first = try await a.publish([a.member(1)])
        let (peer, repo) = try await a.peer()
        var state = PolicySnapshot()
        try state.receive(await repo.groups(expected: a.header))
        let second = try await a.publish([], first)
        let third = try await a.publish([a.member(2)], second)
        try a.copy(to: peer)
        let latest = try await repo.groups(expected: a.header)
        try state.receive(latest)
        #expect(state.checkpoints[first.id]?.head == third)
        let before = state
        try state.receive(latest)
        #expect(state == before)
        let deleted = try await a.publish([], third, name: nil)
        try a.copy(to: peer)
        try state.receive(await repo.groups(expected: a.header))
        try state.receive(latest)
        #expect(state.checkpoints[first.id]?.head == deleted)
        #expect(state.resolver.groups[first.id] == [])
        let replacement = try await a.publish([a.member(1)])
        #expect(replacement.id != deleted.id)
        await #expect(throws: VaultError.invalid) { try await a.publish([a.member(3)], deleted) }
    }

    @Test func concurrentSiblingsAndSignedMerge() async throws {
        let a = try await Device()
        let base = try await a.publish([])
        let (b, second) = try await a.peer()
        var policy = PolicySnapshot()
        try policy.receive(await a.repo.groups(expected: a.header))
        let left = try await a.publish([a.member(1)], base)
        try policy.receive(await a.repo.groups(expected: a.header))
        let right = try await second.writeGroup(base.id, name: "Confidential team", members: [a.member(2)],
                                                replacing: base, expected: a.header, master: a.master)
        let account = a.vault + "." + base.id.uuidString
        try a.storage.put(.groupSnapshot, account, right.signedBytes, replacing: left.signedBytes)
        try policy.receive(await a.repo.groups(expected: a.header))
        #expect(policy.checkpoints[base.id]?.base == base)
        #expect(policy.checkpoints[base.id]?.fork == right)
        #expect(policy.resolver.disputedMembers[base.id] == [a.member(1), a.member(2)])
        let merged = try await a.repo.mergeGroup(base: base, local: left, remote: right,
                                                 expected: a.header, master: a.master)
        #expect(merged.members == [a.member(1), a.member(2)])
        try policy.receive(await a.repo.groups(expected: a.header))
        #expect(policy.checkpoints[base.id]?.head == merged)
        #expect(policy.checkpoints[base.id]?.fork == nil)
        try a.copy(to: b)
        #expect(try await second.groups(expected: a.header).revisions == [merged])
    }

    @Test func pendingChangesSurviveRestartAndPartialReview() async throws {
        let a = try await Device()
        let key = a.member(1)
        let work = try await a.publish([key])
        let deny = try await a.publish([])
        let (_, repo) = try await a.peer()
        let apps = [try #require(SigningIdentity("TEAM:one")), try #require(SigningIdentity("TEAM:two"))]
        var state = PolicySnapshot()
        try state.receive(await repo.groups(expected: a.header))
        state.rules = apps.flatMap { app in
            [ApplicationRule(application: app, scope: .all(.login), decision: .thirtyMinutes),
             ApplicationRule(application: app, scope: .group(work.id, .login), decision: .fiveMinutes),
             ApplicationRule(application: app, scope: .group(deny.id, .login), decision: .deny)]
        }
        let exact = PolicyTarget.login(user: "git", hostFingerprint: key.fingerprint)
        state.rules.append(ApplicationRule(application: apps[0], scope: .exact(key, exact), decision: .oneHour))
        let empty = try await a.publish([], work)
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.pending.count == 2)
        let memory = PolicyMemory()
        let store = AuthorizationStore(storage: memory)
        let anchor = try store.save(state, replacing: nil)
        state = try store.load().1
        #expect(state.resolver.preview(application: apps[0], key: key, target: exact).policy == .matched(.oneHour))
        #expect(state.resolver.inherited(apps[0], key, .login) == .matched(.fiveMinutes))
        let first = try #require(state.pending.first { $0.scope.application == apps[0] })
        try state.review([first.id], allow: true)
        #expect(state.pending.count == 1)
        #expect(state.resolver.inherited(apps[0], key, .login) == .matched(.thirtyMinutes))
        let keep = try #require(state.pending.first)
        try state.review([keep.id], allow: false)
        _ = try store.save(state, replacing: anchor)
        state = try store.load().1
        _ = try await a.publish([a.member(2)], empty, name: "Different name")
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.pending.isEmpty)
        #expect(state.resolver.inherited(apps[1], key, .login) == .matched(.fiveMinutes))
        let blocked = try await a.publish([key], deny)
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.resolver.inherited(apps[1], key, .login) == .matched(.deny))
        let unblocked = try await a.publish([], blocked)
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.pending.count == 2)
        #expect(state.resolver.inherited(apps[1], key, .login) == .matched(.deny))
        let ids = Set(state.pending.map(\.id))
        _ = try await a.publish([key], unblocked)
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.pending.isEmpty)
        #expect(throws: PolicyFailure.self) { try state.review(ids, allow: true) }
    }
}

extension GroupSyncTests {
    @Test @MainActor func damagedOrLockedPolicyDoesNotReinitialize() throws {
        let memory = PolicyMemory()
        let store = AuthorizationStore(storage: memory)
        let app = try #require(SigningIdentity("TEAM:app"))
        let policy = PolicySnapshot(rules: [ApplicationRule(application: app, scope: .all(.login), decision: .deny)])
        let first = try store.save(policy, replacing: nil)
        let anchor = try JSONDecoder().decode(AuthorizationStore.Anchor.self, from: first)
        let good = try memory.load(anchor.file)
        #expect(anchor.version == 2)
        memory.locked = true
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        #expect(handler.policyUnavailable)
        #expect(throws: PolicyFailure.self) { try store.save(PolicySnapshot(), replacing: nil) }
        memory.locked = false
        memory.files[anchor.file] = nil
        handler.retryPolicy()
        #expect(handler.policyUnavailable)
        #expect(throws: PolicyFailure.self) { try store.save(PolicySnapshot(), replacing: first) }
        memory.files[anchor.file] = good
        handler.retryPolicy()
        #expect(!handler.policyUnavailable && handler.snapshot == policy)
        memory.damageStaging = true
        #expect(throws: (any Error).self) { try store.save(PolicySnapshot(), replacing: first) }
        #expect(memory.files.count == 1 && memory.anchor == first)
        #expect(try store.load().1 == policy)
        memory.damageStaging = false
        let unsupported = AuthorizationStore.Anchor(version: 10, installation: anchor.installation,
            revision: anchor.revision, file: anchor.file, key: anchor.key, digest: anchor.digest)
        memory.anchor = try JSONEncoder().encode(unsupported)
        #expect(throws: PolicyFailure.self) { try store.load() }
        #expect(throws: PolicyFailure.self) { try store.save(PolicySnapshot(), replacing: memory.anchor) }
        #expect(memory.files[anchor.file] == good)
    }

    @Test @MainActor func failedGroupCommitRetriesAtomically() async throws {
        let a = try await Device()
        let member = a.member(1)
        let base = try await a.publish([member])
        let memory = PolicyMemory()
        let store = AuthorizationStore(storage: memory)
        var state = PolicySnapshot()
        try state.receive(await a.repo.groups(expected: a.header))
        let app = try #require(SigningIdentity("TEAM:app"))
        state.rules = [ApplicationRule(application: app, scope: .group(base.id, .login), decision: .deny),
                       ApplicationRule(application: app, scope: .all(.login), decision: .oneHour)]
        let anchor = try store.save(state, replacing: nil)
        let handler = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        _ = try await a.publish([], base)
        let changes = try await a.repo.groups(expected: a.header)
        memory.failCommit = true
        handler.receiveGroups(changes)
        #expect(handler.policyUnavailable && handler.pendingGroupReviews == 0)
        #expect(memory.anchor == anchor)
        #expect(try store.load().1 == state)
        memory.failCommit = false
        handler.retryPolicy()
        #expect(!handler.policyUnavailable && handler.pendingGroupReviews == 1)
        let current = try store.load().1
        #expect(current.resolver.inherited(app, member, .login) == .matched(.deny))
        #expect(current.baseline[member] == [base.id])
        let reloaded = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        #expect(reloaded.snapshot == current && reloaded.grants.isEmpty)
        let committed = memory.anchor
        reloaded.receiveGroups(changes)
        #expect(memory.anchor == committed)

        // Confirm the first relaxation, then simulate a failed tightening
        // followed by a fresh relaxation before the user retries.
        var approved = current
        try approved.review(Set(approved.pending.map(\.id)), allow: true)
        _ = try store.save(approved, replacing: committed)
        let retry = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        memory.failCommit = true
        let blocked = try await a.publish([member], approved.checkpoints[base.id]?.head)
        let tightened = try await a.repo.groups(expected: a.header)
        #expect(!retry.receiveGroups(tightened))
        _ = try await a.publish([], blocked)
        let relaxed = try await a.repo.groups(expected: a.header)
        #expect(!retry.receiveGroups(relaxed))
        memory.failCommit = false
        retry.retryPolicy()
        #expect(!retry.policyUnavailable && retry.pendingGroupReviews == 1)
        #expect(retry.snapshot.resolver.inherited(app, member, .login) == .matched(.deny))
    }

    @Test func unknownGroupAndForkOnlyBlockDependentDecisions() async throws {
        let a = try await Device()
        let app = try #require(SigningIdentity("TEAM:app"))
        let group = try await a.publish([])
        let key = a.member(1)
        let target = PolicyTarget.signature(namespace: "git")
        var state = PolicySnapshot(rules: [
            ApplicationRule(application: app, scope: .group(group.id, .signature), decision: .deny),
            ApplicationRule(application: app, scope: .exact(key, target), decision: .ask)
        ])
        #expect(state.resolver.inherited(app, key, .signature) == .unavailable)
        #expect(state.resolver.inherited(app, key, .login) == .unmatched)
        #expect(state.resolver.preview(application: app, key: key, target: target).policy == .matched(.ask))
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.resolver.inherited(app, key, .signature) == .unmatched)
        let (_, other) = try await a.peer()
        let left = try await a.publish([], group, name: "Left")
        try state.receive(await a.repo.groups(expected: a.header))
        let right = try await other.writeGroup(group.id, name: nil, members: [], replacing: group,
                                               expected: a.header, master: a.master)
        try state.receive(await other.groups(expected: a.header))
        #expect(state.checkpoints[group.id]?.fork == right)
        await #expect(throws: VaultError.conflict) {
            try await other.mergeGroup(base: group, local: left, remote: right, expected: a.header, master: a.master)
        }
    }

    @Test func pinnedKeyOnlyAdvancesOnAuthenticatedUnlock() async throws {
        let a = try await Device()
        let old = try await a.publish([])
        let header = try Envelope(#require(a.storage.list(.header).values.first))
        let original = try #require(a.storage.read(.groupSigningMetadata, a.vault))
        let rotation = try GroupTrust.create(header, master: a.master, version: 2)
        try a.storage.put(.groupSigningMetadata, a.vault, rotation, replacing: original)
        #expect(try await a.repo.groups(expected: a.header).revisions == [old])
        _ = try await a.repo.unlock(expected: a.header, password: "group tests only",
                                    context: AuthenticationReference(value: LAContext()))
        #expect(try await a.repo.groups(expected: a.header).revisions.isEmpty)
        let pin = a.storage.list(.groupTrust)
        try a.storage.put(.groupSigningMetadata, a.vault, original, replacing: rotation)
        _ = try await a.repo.unlock(expected: a.header, password: "group tests only",
                                    context: AuthenticationReference(value: LAContext()))
        #expect(a.storage.list(.groupTrust) == pin)
        #expect(try await a.repo.groups(expected: a.header).revisions.isEmpty)
    }
}

extension GroupSyncTests {
    @Test(arguments: [false, true])
    func reorderCrossGroupMove(addFirst: Bool) async throws {
        let a = try await Device()
        let key = a.member(1)
        let first = try await a.publish([key])
        let second = try await a.publish([])
        let (b, repo) = try await a.peer()
        var state = PolicySnapshot()
        try state.receive(await repo.groups(expected: a.header))
        let app = try #require(SigningIdentity("TEAM:app"))
        state.rules = [
            ApplicationRule(application: app, scope: .group(first.id, .login), decision: .fiveMinutes),
            ApplicationRule(application: app, scope: .group(second.id, .login), decision: .fifteenMinutes),
            ApplicationRule(application: app, scope: .all(.login), decision: .oneHour)
        ]
        let removed = try await a.publish([], first)
        let added = try await a.publish([key], second)
        let order = addFirst ? [added, removed] : [removed, added]
        var stale: UUID?
        for revision in order {
            let account = a.vault + "." + revision.id.uuidString
            try b.put(.groupSnapshot, account, revision.signedBytes, replacing: b.read(.groupSnapshot, account))
            let changes = try await repo.groups(expected: a.header)
            try state.receive(changes)
            let committed = state
            try state.receive(changes)
            #expect(state == committed)
            #expect(state.resolver.inherited(app, key, .login) == .matched(.fiveMinutes))
            if revision == order.first { stale = state.pending.first?.id }
        }
        if let stale { #expect(throws: PolicyFailure.self) { try state.review([stale], allow: true) } }
        #expect(state.pending.count == 1)
        let current = try #require(state.pending.first)
        #expect(current.proposed == .matched(.fifteenMinutes))
        try state.review([current.id], allow: true)
        #expect(state.resolver.inherited(app, key, .login) == .matched(.fifteenMinutes))
    }

    @Test func adjacentWrongParentAndUnacknowledgedJump() async throws {
        let a = try await Device()
        let key = a.member(1)
        let first = try await a.publish([])
        let (b, remote) = try await a.peer()
        let left = try await a.publish([key], first)
        var state = PolicySnapshot()
        try state.receive(await a.repo.groups(expected: a.header))
        let right = try await remote.writeGroup(first.id, name: "other", members: [], replacing: first,
                                                expected: a.header, master: a.master)
        let later = try await remote.writeGroup(first.id, name: "other", members: [a.member(2)], replacing: right,
                                                expected: a.header, master: a.master)
        var adjacent = state
        let batch = try await remote.groups(expected: a.header)
        try adjacent.receive(GroupSync(vault: batch.vault, revisions: batch.revisions, localWrites: [:]))
        #expect(adjacent.checkpoints[first.id]?.fork == later)
        let jump = try await remote.writeGroup(first.id, name: "other", members: [], replacing: later,
                                               expected: a.header, master: a.master)
        let account = a.vault + "." + first.id.uuidString
        try a.storage.put(.groupSnapshot, account, #require(b.read(.groupSnapshot, account)), replacing: left.signedBytes)
        try state.receive(await a.repo.groups(expected: a.header))
        #expect(state.checkpoints[first.id]?.head == left)
        #expect(state.checkpoints[first.id]?.fork == jump)
        // The signed journal also survives a crash before the first checkpoint.
        var restored = PolicySnapshot()
        try restored.receive(await a.repo.groups(expected: a.header))
        #expect(restored.checkpoints[first.id]?.head == left)
        #expect(restored.checkpoints[first.id]?.fork == jump)
    }

    @Test func encryptedRoundTripAllScopes() async throws {
        let a = try await Device()
        let key = a.member(1)
        let group = try await a.publish([key])
        let app = try #require(SigningIdentity("TEAM:app"))
        var state = PolicySnapshot()
        try state.receive(await a.repo.groups(expected: a.header))
        state.rules = [
            ApplicationRule(application: app, scope: .exact(key, .signature(namespace: "git")), decision: .fiveMinutes),
            ApplicationRule(application: app, scope: .key(key, .login), decision: .ask),
            ApplicationRule(application: app, scope: .group(group.id, .signature), decision: .deny),
            ApplicationRule(application: app, scope: .all(.login), decision: .oneHour, notices: .every)
        ]
        let memory = PolicyMemory()
        let store = AuthorizationStore(storage: memory)
        let anchor = try store.save(state, replacing: nil)
        #expect(try store.load().1 == state)
        let data = try #require(memory.files.values.first)
        #expect(data.range(of: Data(key.id.storageKey.utf8)) == nil)
        #expect(data.range(of: Data(key.fingerprint.utf8)) == nil)
        var invalid = state
        invalid.hardware[group.id] = [key]
        #expect(throws: PolicyFailure.self) { try store.save(invalid, replacing: anchor) }
        #expect(try store.load().1 == state)
    }
}

private struct InterruptedGroupWrite: VaultStorage {
    let backing: EphemeralStorage
    func list(_ collection: VaultKit.Collection) -> [String: Data] { backing.list(collection) }
    func read(_ collection: VaultKit.Collection, _ id: String) -> Data? { backing.read(collection, id) }
    func remove(_ collection: VaultKit.Collection, _ id: String) { backing.remove(collection, id) }
    func put(_ collection: VaultKit.Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        guard collection != .groupSnapshot else { throw VaultError.busy }
        try backing.put(collection, id, value, replacing: replacing)
    }
}

extension GroupSyncTests {
    @Test func interruptedWriteKeepsCompletePriorGroupAndDraft() async throws {
        let a = try await Device()
        let base = try await a.publish([a.member(1)])
        let previous = a.storage.list(.groupDraft)
        let failing = VaultRepository(storage: InterruptedGroupWrite(backing: a.storage))
        await #expect(throws: VaultError.busy) {
            try await failing.writeGroup(base.id, name: "changed", members: [], replacing: base,
                                         expected: a.header, master: a.master)
        }
        #expect(a.storage.list(.groupDraft) == previous)
        #expect(try await a.repo.groups(expected: a.header).revisions == [base])
        let next = try await a.publish([], base)
        #expect(next.revision == base.revision + 1)
    }
}

extension GroupSyncTests {
    @MainActor @Test func managementCatalogAndLocalHardwareStayConsistent() async throws {
        let d = try await Device()
        let key = d.member(1)
        let other = d.member(2)
        let group = try await d.publish([key, other])
        let app = try #require(SigningIdentity("TEAM:one"))
        let hardware = PolicyKey(id: .secureEnclave("test"), fingerprint: d.member(3).fingerprint)
        let broad = ApplicationRule(application: app, scope: .all(.login), decision: .thirtyMinutes)
        let inherited = ApplicationRule(application: app, scope: .group(group.id, .login), decision: .fifteenMinutes)
        let sign = ApplicationRule(application: app, scope: .all(.signature), decision: .deny)
        let target = PolicyTarget.login(user: "git", hostFingerprint: key.fingerprint)
        let exact = ApplicationRule(application: app, scope: .exact(key, target), decision: .oneHour)
        var state = PolicySnapshot(rules: [broad, inherited, sign, exact])
        try state.receive(await d.repo.groups(expected: d.header))
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
        let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        h.managementAuthentication = { _ in true }
        let start = h.catalog
        let prior = try #require(start.groups.first)
        let original = d.storage.list(.groupSnapshot)
        var live: Set<PolicyKey> = [hardware]
        h.managementAuthentication = { _ in live.removeAll(); return true }
        await #expect(throws: PolicyFailure.self) {
            try await h.setLocalMembers([hardware], group: prior, in: start) { live }
        }
        #expect(h.catalog.groups.first?.hardware.isEmpty == true)
        h.managementAuthentication = { _ in true }
        try await h.setLocalMembers([hardware], group: prior, in: start) { [hardware] }
        #expect(d.storage.list(.groupSnapshot) == original)
        #expect(h.catalog.groups.first?.members == [key, other, hardware])
        #expect(h.catalog.effective(app, key: hardware, operation: .login).sources == [inherited])
        #expect(h.catalog.effective(app, key: hardware, operation: .signature).policy == .matched(.deny))
        let exception = inherited.exception(for: key, name: "Work")
        let edited = ApplicationRule(application: app, scope: exception.scope, decision: .fiveMinutes)
        try await h.editRule(edited, in: h.catalog, remove: false)
        #expect(h.catalog.applicable(to: key, application: app, operation: .login).count == 4)
        #expect(h.catalog.effective(app, key: key, operation: .login).policy == .matched(.fiveMinutes))
        #expect(h.catalog.effective(app, key: other, operation: .login).policy == .matched(.fifteenMinutes))
        #expect(h.catalog.exact(app, key: key, target: target).sources == [exact])
        await #expect(throws: PolicyFailure.self) { try await h.editRule(edited, in: start, remove: true) }
        try await h.editRule(edited, in: h.catalog, remove: true)
        #expect(h.catalog.effective(app, key: key, operation: .login).sources == [inherited])
        #expect(h.catalog.rules.contains(inherited) && h.activeGrants.isEmpty)
        let restored = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        #expect(restored.catalog.groups.first?.hardware == [hardware])
        #expect(restored.catalog.rules == h.catalog.rules)
    }

    @MainActor @Test func managementReviewRechecksOnlySelectedChanges() async throws {
        let d = try await Device()
        let key = d.member(1)
        let group = try await d.publish([key])
        let apps = try ["one", "two", "three"].map { name in try #require(SigningIdentity("TEAM:" + name)) }
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = apps.flatMap { app in
            [ApplicationRule(application: app, scope: .all(.login), decision: .thirtyMinutes),
             ApplicationRule(application: app, scope: .group(group.id, .login), decision: .fiveMinutes)]
        }
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
        let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        let empty = try await d.publish([], group)
        let batch = try await d.repo.groups(expected: d.header)
        #expect(h.receiveGroups(batch))
        #expect(h.pendingGroupReviews == 3)
        let selection = Set(h.catalog.pending.prefix(2).map(\.id))
        let remaining = try #require(h.catalog.pending.last)
        #expect(h.catalog.membershipChanges(remaining).left == [group.id])
        let unrelated = try await d.publish([d.member(2)], empty, name: "new")
        let next = try await d.repo.groups(expected: d.header)
        var count = 0
        h.managementAuthentication = { [weak h] _ in
            count += 1
            return h?.receiveGroups(next) == true
        }
        try await h.reviewChanges(selection, allow: true)
        #expect(count == 1 && h.pendingGroupReviews == 1 && h.activeGrants.isEmpty)
        #expect(h.catalog.groups.first?.head == unrelated)
        #expect(h.catalog.pending == [remaining])
        try await h.reviewChanges([remaining.id], allow: false)
        let reloaded = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        #expect(reloaded.pendingGroupReviews == 0 && reloaded.catalog.rules == state.rules)
        #expect(reloaded.catalog.effective(remaining.scope.application, key: key, operation: .login).limited)
        let rejoin = try await d.publish([key, d.member(2)], unrelated)
        let joined = try await d.repo.groups(expected: d.header)
        #expect(reloaded.receiveGroups(joined))
        let left = try await d.publish([d.member(2)], rejoin)
        let relaxed = try await d.repo.groups(expected: d.header)
        #expect(reloaded.receiveGroups(relaxed))
        let ids = Set(reloaded.catalog.pending.map(\.id))
        #expect(ids.count == 3)
        _ = try await d.publish([key, d.member(2)], left)
        let tightened = try await d.repo.groups(expected: d.header)
        reloaded.managementAuthentication = { [weak reloaded] _ in reloaded?.receiveGroups(tightened) == true }
        await #expect(throws: PolicyFailure.self) { try await reloaded.reviewChanges(ids, allow: true) }
        #expect(reloaded.pendingGroupReviews == 0)
        for app in apps {
            #expect(reloaded.catalog.effective(app, key: key, operation: .login).policy == .matched(.fiveMinutes))
        }
    }

    @MainActor @Test func pendingReviewHandlesLocalEditsAndFailedCommit() async throws {
        let d = try await Device()
        let key = d.member(1)
        let group = try await d.publish([key])
        let app = try #require(SigningIdentity("TEAM:one"))
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        let base = ApplicationRule(application: app, scope: .all(.login), decision: .thirtyMinutes)
        state.rules = [base, .init(application: app, scope: .group(group.id, .login), decision: .fiveMinutes)]
        _ = try await d.publish([], group)
        try state.receive(await d.repo.groups(expected: d.header))
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
        let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        let first = try #require(h.catalog.pending.first)
        h.managementAuthentication = { _ in false }
        await #expect(throws: PolicyFailure.self) { try await h.reviewChanges([first.id], allow: true) }
        h.managementAuthentication = { _ in true }
        memory.failCommit = true
        await #expect(throws: PolicyFailure.self) { try await h.reviewChanges([first.id], allow: true) }
        #expect(h.catalog.pending == [first])
        memory.failCommit = false
        var noticeOnly = base
        noticeOnly.notices = .every
        try await h.editRule(noticeOnly, in: h.catalog, remove: false)
        #expect(h.catalog.pending == [first])
        let changed = ApplicationRule(application: app, scope: base.scope, decision: .fifteenMinutes)
        try await h.editRule(changed, in: h.catalog, remove: false)
        let current = try #require(h.catalog.pending.first)
        #expect(current.id != first.id && current.proposed == .matched(.fifteenMinutes))
        let deny = ApplicationRule(application: app, scope: base.scope, decision: .deny)
        try await h.editRule(deny, in: h.catalog, remove: false)
        #expect(h.pendingGroupReviews == 0 && h.catalog.effective(app, key: key, operation: .login).policy == .matched(.deny))
    }
}

extension GroupSyncTests {
    @MainActor @Test func openApprovalRefreshesWhenGroupForkChangesWithoutMembershipChange() async throws {
        struct Fixture: ApprovalFixture {}
        let fixture = Fixture()
        let device = try await Device()
        let base = try await device.publish([])
        let (_, peer) = try await device.peer()
        let left = try await device.publish([], base, name: "Left")
        let right = try await peer.writeGroup(base.id, name: "Right", members: [], replacing: base,
                                              expected: device.header, master: device.master)
        var state = PolicySnapshot()
        try state.receive(await device.repo.groups(expected: device.header))
        let request = fixture.request()
        try state.setHardware([try #require(PolicyRequest(request).key)], in: base.id)
        let h = try fixture.handler(state)
        h.interactive = true
        let caller = Task { try await fixture.deliver(h, request) }
        defer { h.approvals.rejectAll() }
        try await fixture.wait { !h.approvals.panels.isEmpty }
        let initial = try #require(h.approvals.panels.first)
        #expect(initial.groups == [base.id])
        let account = device.vault + "." + base.id.uuidString
        try device.storage.put(.groupSnapshot, account, right.signedBytes, replacing: left.signedBytes)
        let fork = try await device.repo.groups(expected: device.header)
        #expect(h.receiveGroups(fork))
        #expect(h.snapshot.checkpoints[base.id]?.fork == right)
        try await fixture.wait { !h.approvals.panels.isEmpty }
        let conflicted = try #require(h.approvals.panels.first)
        try #require(conflicted.groups.isEmpty && conflicted.id != initial.id)
        #expect(!h.approvals.approve(initial, minutes: 5, remember: .group(base.id), edited: true))
        _ = try await device.repo.resolveGroup(left, right, name: "Resolved", members: [],
                                                expected: device.header, master: device.master)
        let merged = try await device.repo.groups(expected: device.header)
        #expect(h.receiveGroups(merged))
        try await fixture.wait { !h.approvals.panels.isEmpty }
        let updated = try #require(h.approvals.panels.first)
        #expect(updated.groups == [base.id] && updated.deadline == initial.deadline)
        #expect(h.approvals.approve(updated, minutes: 0, remember: nil, edited: false))
        try await caller.value
        #expect(h.uses == 1 && h.confirmations == 1)
    }

    @Test func explicitConflictResolutionRechecksBothBranches() async throws {
        let d = try await Device()
        let base = try await d.publish([])
        let (_, peer) = try await d.peer()
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        let left = try await d.publish([], base, name: "Left")
        try state.receive(await d.repo.groups(expected: d.header))
        let right = try await peer.writeGroup(base.id, name: "Right", members: [], replacing: base,
                                              expected: d.header, master: d.master)
        let id = d.vault + "." + base.id.uuidString
        try d.storage.put(.groupSnapshot, id, right.signedBytes, replacing: left.signedBytes)
        try state.receive(await d.repo.groups(expected: d.header))
        let conflict = try #require(AuthorizationCatalog(state).groups.first)
        #expect(conflict.fork == right)
        let resolved = try await d.repo.resolveGroup(left, right, name: "Selected", members: [],
                                                      expected: d.header, master: d.master)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.checkpoints[base.id]?.head == resolved && state.checkpoints[base.id]?.fork == nil)
        #expect(try await d.repo.groupName(resolved, expected: d.header, master: d.master) == "Selected")
        await #expect(throws: VaultError.self) {
            try await d.repo.resolveGroup(left, right, name: "stale", members: [], expected: d.header, master: d.master)
        }
    }
}

extension GroupSyncTests {
    @Test func recoveredMergeAppliesBothParentsBeforeCloudSuccessor() async throws {
        let d = try await Device()
        let key = d.member(1)
        let app = try #require(SigningIdentity("TEAM:one"))
        let base = try await d.publish([])
        let (_, peer) = try await d.peer()
        let left = try await d.publish([], base, name: "Left")
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [
            .init(application: app, scope: .group(base.id, .login), decision: .deny),
            .init(application: app, scope: .all(.login), decision: .fifteenMinutes)
        ]
        let right = try await peer.writeGroup(base.id, name: "Right", members: [key], replacing: base,
                                              expected: d.header, master: d.master)
        let account = d.vault + "." + base.id.uuidString
        try d.storage.put(.groupSnapshot, account, right.signedBytes, replacing: left.signedBytes)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.checkpoints[base.id]?.fork == right)
        let merged = try await d.repo.resolveGroup(left, right, name: "Merged", members: [],
                                                   preserving: [key], expected: d.header, master: d.master)
        #expect(merged.previous == right.digest && merged.merged == left.digest)
        // Another Mac saves a successor before the merge reaches local policy.
        let (_, nextPeer) = try await d.peer()
        let next = try await nextPeer.writeGroup(base.id, name: "Next", members: [], replacing: merged,
                                                 expected: d.header, master: d.master)
        try d.storage.put(.groupSnapshot, account, next.signedBytes, replacing: merged.signedBytes)
        let sync = try await d.repo.groups(expected: d.header)
        try state.receive(sync)
        #expect(state.checkpoints[base.id]?.head.digest == next.digest && state.checkpoints[base.id]?.fork == nil)
        #expect(state.resolver.inherited(app, key, .login) == .matched(.deny))
        let review = try #require(state.pending.first)
        #expect(review.proposed == .matched(.fifteenMinutes))
        try await d.repo.acknowledgeGroups(sync)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.pending == [review])
        try state.review([review.id], allow: true)
        #expect(state.resolver.inherited(app, key, .login) == .matched(.fifteenMinutes))
    }

    @Test func reviewRecoveredTighteningPrecedesRelaxation() async throws {
        let d = try await Device()
        let key = d.member(1)
        let app = try #require(SigningIdentity("TEAM:one"))
        let base = try await d.publish([])
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [.init(application: app, scope: .group(base.id, .login), decision: .deny),
                       .init(application: app, scope: .all(.login), decision: .thirtyMinutes)]
        // The remote device publishes a successor before local policy commit.
        let tighter = try await d.publish([key], base)
        let (_, peer) = try await d.peer()
        let relaxed = try await peer.writeGroup(base.id, name: "Remote", members: [], replacing: tighter,
                                                expected: d.header, master: d.master)
        try d.storage.put(.groupSnapshot, d.vault + "." + base.id.uuidString,
                          relaxed.signedBytes, replacing: tighter.signedBytes)
        let batch = try await d.repo.groups(expected: d.header)
        try state.receive(batch)
        #expect(state.resolver.inherited(app, key, .login) == .matched(.deny))
        let pending = try #require(state.pending.first)
        #expect(pending.proposed == .matched(.thirtyMinutes))
        try state.receive(batch)
        #expect(state.pending == [pending])
        try state.validate()
    }

    @MainActor @Test func reviewExceptionCannotOverrideConcurrentDenial() async throws {
        let d = try await Device()
        let key = d.member(1)
        let group = try await d.publish([])
        let app = try #require(SigningIdentity("TEAM:one"))
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [.init(application: app, scope: .group(group.id, .login), decision: .deny),
                       .init(application: app, scope: .all(.login), decision: .thirtyMinutes)]
        let memory = PolicyMemory()
        _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
        let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        let displayed = h.catalog
        _ = try await d.publish([key], group)
        let changes = try await d.repo.groups(expected: d.header)
        h.managementAuthentication = { [weak h] _ in h?.receiveGroups(changes) == true }
        let exception = ApplicationRule(application: app, scope: .key(key, .login), decision: .fiveMinutes)
        await #expect(throws: PolicyFailure.self) { try await h.editRule(exception, in: displayed, remove: false) }
        let reloaded = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
        #expect(reloaded.catalog.effective(app, key: key, operation: .login).policy == .matched(.deny))
        h.managementAuthentication = { _ in true }
        let target = PolicyTarget.login(user: "user", hostFingerprint: d.member(2).fingerprint)
        let exact = ApplicationRule(application: app, scope: .exact(key, target), decision: .fiveMinutes)
        await #expect(throws: PolicyFailure.self) { try await h.editRule(exact, in: displayed, remove: false) }
        let unrelated = ApplicationRule(application: app, scope: .key(d.member(2), .login), decision: .fiveMinutes)
        try await h.editRule(unrelated, in: displayed, remove: false)
        #expect(h.catalog.rules.contains(unrelated))

        // The direct exception stays identical while its fallback changes.
        try await h.editRule(exception, in: h.catalog, remove: false)
        let withException = h.catalog
        let head = try #require(withException.groups.first?.head)
        _ = try await d.publish([], head)
        let relaxed = try await d.repo.groups(expected: d.header)
        h.managementAuthentication = { [weak h] _ in h?.receiveGroups(relaxed) == true }
        await #expect(throws: PolicyFailure.self) {
            try await h.editRule(exception, in: withException, remove: true)
        }
        #expect(h.catalog.rules.contains(exception))
    }

    @Test func reviewForkTracksSuccessorUntilExplicitMerge() async throws {
        let d = try await Device()
        let key = d.member(1)
        let base = try await d.publish([])
        let (_, peer) = try await d.peer()
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        let app = try #require(SigningIdentity("TEAM:one"))
        state.rules = [.init(application: app, scope: .group(base.id, .login), decision: .deny)]
        let left = try await d.publish([], base, name: "Left")
        try state.receive(await d.repo.groups(expected: d.header))
        let right = try await peer.writeGroup(base.id, name: "Right", members: [], replacing: base,
                                              expected: d.header, master: d.master)
        let id = d.vault + "." + base.id.uuidString
        try d.storage.put(.groupSnapshot, id, right.signedBytes, replacing: left.signedBytes)
        let fork = try await d.repo.groups(expected: d.header)
        try state.receive(fork)
        let later = try await peer.writeGroup(base.id, name: "Later", members: [key], replacing: right,
                                              expected: d.header, master: d.master)
        try d.storage.put(.groupSnapshot, id, later.signedBytes, replacing: right.signedBytes)
        try state.receive(await d.repo.groups(expected: d.header))
        try state.receive(fork)
        #expect(state.resolver.inherited(app, key, .login) == .unavailable)
        let current = try #require(state.checkpoints[base.id]?.fork)
        #expect(current == later)
        let merged = try await d.repo.resolveGroup(left, current, name: "Resolved", members: [],
                                                   expected: d.header, master: d.master)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.checkpoints[base.id]?.head == merged && state.checkpoints[base.id]?.fork == nil)
    }
}

extension GroupSyncTests {
    @MainActor @Test func reviewConfirmedRemovalClearsOnlyDeletedHardwareReviews() async throws {
        struct Fixture: ApprovalFixture {}
        let fixture = Fixture()
        let d = try await Device()
        let first = fixture.request("first")
        let key = try #require(PolicyRequest(first).key)
        let other = try #require(PolicyRequest(fixture.request("second")).key)
        let group = try await d.publish([])
        var state = PolicySnapshot(rules: [fixture.timed, .init(application: fixture.app, scope: .group(group.id, .login), decision: .deny)])
        try state.receive(await d.repo.groups(expected: d.header))
        try state.setHardware([key, other], in: group.id)
        _ = try await d.publish([], group, name: nil)
        try state.receive(await d.repo.groups(expected: d.header))
        let memory = PolicyMemory()
        let h = try fixture.handler(state, memory: memory)
        h.revokeKey(first.secret)
        #expect(h.pendingGroupReviews == 2)
        h.revokeKey(first.secret, removedHardware: true)
        #expect(h.pendingGroupReviews == 1)
        let saved = try AuthorizationStore(storage: memory).load().1
        #expect(saved.pending.map(\.scope.key) == [other])
        #expect(saved.retained.map(\.key) == [other])
        #expect(Set(saved.baseline.keys) == [other])
        try saved.validate()
    }

    @Test func reviewUnavailableReferencesMustComeFromSignedParents() async throws {
        let d = try await Device()
        let key = d.member(1)
        let original = try await d.publish([key])
        let changed = PolicyKey(id: key.id, fingerprint: d.member(2).fingerprint)
        let hardware = PolicyKey(id: .secureEnclave("local"), fingerprint: key.fingerprint)
        for unknown in [changed, hardware, d.member(2)] {
            await #expect(throws: VaultError.invalid) {
                try await d.repo.saveGroup(name: "New", members: [], replacing: original,
                                           preserving: [unknown], expected: d.header, master: d.master)
            }
        }
        let renamed = try await d.repo.saveGroup(name: "Renamed", members: [], replacing: original,
                                                 preserving: [key], expected: d.header, master: d.master)
        #expect(renamed.members == [key])
        let removed = try await d.repo.saveGroup(name: "Renamed", members: [], replacing: renamed,
                                                 expected: d.header, master: d.master)
        #expect(removed.members.isEmpty)
    }
}

extension GroupSyncTests {
    @MainActor @Test func broadEditsRejectChangedFallbackDuringAuthentication() async throws {
        let d = try await Device()
        let key = d.member(1)
        let app = try #require(SigningIdentity("TEAM:one"))
        let blocked = try await d.publish([key])
        let limited = try await d.publish([key])
        let deny = ApplicationRule(application: app, scope: .group(blocked.id, .login), decision: .deny)
        let fallback = ApplicationRule(application: app, scope: .group(limited.id, .login), decision: .fiveMinutes)
        let broad = ApplicationRule(application: app, scope: .all(.login), decision: .thirtyMinutes)
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        _ = try await d.publish([], limited)
        let departure = try await d.repo.groups(expected: d.header)
        for groupEdit in [true, false] {
            let allDeny = ApplicationRule(application: app, scope: .all(.login), decision: .deny)
            state.rules = groupEdit ? [deny, fallback, broad] : [allDeny, fallback]
            let memory = PolicyMemory()
            _ = try AuthorizationStore(storage: memory).save(state, replacing: nil)
            let h = AuthenticationHandler(settingsStore: .init(), policyStorage: memory)
            let displayed = h.catalog
            h.managementAuthentication = { [weak h] _ in h?.receiveGroups(departure) == true }
            await #expect(throws: PolicyFailure.self) {
                try await h.editRule(groupEdit ? deny : broad, in: displayed, remove: groupEdit)
            }
            let saved = try AuthorizationStore(storage: memory).load().1
            #expect(saved.resolver.inherited(app, key, .login) == .matched(.deny))
            #expect(saved.rules == state.rules)
            // The newly displayed change can be authorized explicitly.
            h.managementAuthentication = { _ in true }
            try await h.editRule(groupEdit ? deny : broad, in: h.catalog, remove: groupEdit)
            #expect(h.catalog.effective(app, key: key, operation: .login).policy == .matched(.thirtyMinutes))
        }
    }

    @Test func forkIdentityConflictAndResolutionPreview() async throws {
        let d = try await Device()
        let key = d.member(1)
        let alternate = PolicyKey(id: key.id, fingerprint: d.member(2).fingerprint)
        let separate = d.member(3)
        let app = try #require(SigningIdentity("TEAM:one"))
        let base = try await d.publish([])
        let (_, peer) = try await d.peer()
        let local = try await d.publish([], base, name: "Local")
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [.init(application: app, scope: .group(base.id, .login), decision: .deny),
                       .init(application: app, scope: .all(.login), decision: .thirtyMinutes)]
        let remote = try await peer.writeGroup(base.id, name: "Other", members: [alternate], replacing: base,
                                               expected: d.header, master: d.master)
        try d.storage.put(.groupSnapshot, d.vault + "." + base.id.uuidString,
                          remote.signedBytes, replacing: local.signedBytes)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.resolver.inherited(app, key, .login) == .unavailable)
        #expect(state.resolver.inherited(app, alternate, .login) == .unavailable)
        #expect(state.resolver.inherited(app, separate, .login) == .matched(.thirtyMinutes))
        let impact = AuthorizationCatalog(state).impacts(group: base.id, members: local.members)
        #expect(impact.contains { $0.subject.key == alternate && $0.before == .unavailable && $0.after == .matched(.thirtyMinutes) })
        _ = try await d.repo.resolveGroup(local, remote, name: "Resolved", members: [],
                                         expected: d.header, master: d.master)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.resolver.inherited(app, key, .login) == .matched(.thirtyMinutes))
    }
}

extension GroupSyncTests {
    @MainActor @Test func approvalShowsRetainedLimitSeparatelyFromSavedRule() async throws {
        struct Fixture: ApprovalFixture {}
        let fixture = Fixture()
        let request = fixture.request()
        let key = try #require(PolicyRequest(request).key)
        let d = try await Device()
        let group = try await d.publish([])
        var state = PolicySnapshot(rules: [fixture.timed,
            .init(application: fixture.app, scope: .group(group.id, .login), decision: .fiveMinutes)])
        try state.receive(await d.repo.groups(expected: d.header))
        try state.setHardware([key], in: group.id)
        _ = try await d.publish([], group, name: nil)
        try state.receive(await d.repo.groups(expected: d.header))
        try state.review(Set(state.pending.map(\.id)), allow: false)
        let h = try fixture.handler(state)
        h.interactive = true
        h.matchedMode = { .full }
        let task = Task { try await fixture.deliver(h, request) }
        try await fixture.wait { !h.approvals.panels.isEmpty }
        let panel = try #require(h.approvals.panels.first)
        #expect(panel.locallyLimited && panel.sources == [.all] && panel.matchedMinutes == 15)
        #expect(panel.minutes == 5 && panel.maximum == 5 && !panel.canSave)
        #expect(h.approvals.approve(panel, minutes: 5, remember: nil, edited: false))
        try await task.value
        #expect(h.activeGrants.first?.approvedMinutes == 5)
    }

    @Test func reviewKeepsDepartureReasonAcrossLocalRuleEdits() async throws {
        let device = try await Device()
        let key = device.member(1)
        let work = try await device.publish([key])
        let other = try await device.publish([key])
        let app = try #require(SigningIdentity("TEAM:editor"))
        let source = ApplicationRule(application: app, scope: .group(work.id, .login), decision: .fiveMinutes)
        var state = PolicySnapshot()
        try state.receive(await device.repo.groups(expected: device.header))
        state.rules = [source, .init(application: app, scope: .all(.login), decision: .thirtyMinutes)]
        _ = try await device.publish([], work)
        try state.receive(await device.repo.groups(expected: device.header))
        let review = try #require(state.pending.first)
        #expect(AuthorizationCatalog(state).membershipChanges(review).left == [work.id])
        _ = try await device.publish([], other)
        try state.receive(await device.repo.groups(expected: device.header))
        state.edit(source, remove: true)
        state.edit(.init(application: app, scope: .group(other.id, .login), decision: .ask), remove: false)
        state.edit(.init(application: app, scope: .all(.login), decision: .fifteenMinutes), remove: false)
        let store = AuthorizationStore(storage: PolicyMemory())
        _ = try store.save(state, replacing: nil)
        state = try store.load().1
        let updated = try #require(state.pending.first)
        let changes = AuthorizationCatalog(state).membershipChanges(updated)
        #expect(changes.left == [work.id] && changes.joined.isEmpty)
        #expect(updated.id != review.id && updated.current == .matched(.fiveMinutes))
        #expect(updated.proposed == .matched(.fifteenMinutes))
        #expect(throws: PolicyFailure.self) { try state.review([review.id], allow: true) }
        try state.review([updated.id], allow: true)
        #expect(state.resolver.inherited(app, key, .login) == .matched(.fifteenMinutes))
    }

    @Test func overlappingReviewsKeepIndependentMembershipHistory() async throws {
        let d = try await Device()
        let key = d.member(1)
        let work = try await d.publish([key])
        let restricted = try await d.publish([])
        let first = try #require(SigningIdentity("TEAM:first"))
        let second = try #require(SigningIdentity("TEAM:second"))
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [
            .init(application: first, scope: .group(work.id, .login), decision: .fiveMinutes),
            .init(application: first, scope: .all(.login), decision: .thirtyMinutes),
            .init(application: second, scope: .group(restricted.id, .login), decision: .deny),
            .init(application: second, scope: .all(.login), decision: .fifteenMinutes)
        ]
        _ = try await d.publish([], work)
        try state.receive(await d.repo.groups(expected: d.header))
        let original = try #require(state.pending.first)
        let blocked = try await d.publish([key], restricted)
        try state.receive(await d.repo.groups(expected: d.header))
        _ = try await d.publish([], blocked)
        try state.receive(await d.repo.groups(expected: d.header))
        #expect(state.pending.count == 2 && state.pending.contains(original))
        #expect(AuthorizationCatalog(state).membershipChanges(original).left == [work.id])
        try state.review([original.id], allow: true)
        let store = AuthorizationStore(storage: PolicyMemory())
        _ = try store.save(state, replacing: nil)
        let catalog = AuthorizationCatalog(try store.load().1)
        let remaining = try #require(catalog.pending.first)
        #expect(remaining.scope.application == second && remaining.current == .matched(.deny))
        #expect(catalog.membershipChanges(remaining).left == [restricted.id])
    }

    @MainActor @Test func rememberedBroadRuleCannotUndoOtherKeyTightening() async throws {
        struct Fixture: ApprovalFixture {}
        let fixture = Fixture()
        let d = try await Device()
        let other = d.member(1)
        let group = try await d.publish([other])
        let request = fixture.request()
        let key = try #require(PolicyRequest(request).key)
        let app = fixture.app
        var state = PolicySnapshot()
        try state.receive(await d.repo.groups(expected: d.header))
        state.rules = [.init(application: app, scope: .key(key, .login), decision: .fifteenMinutes),
                       .init(application: app, scope: .all(.login), decision: .deny),
                       .init(application: app, scope: .group(group.id, .login), decision: .fiveMinutes)]
        let h = try fixture.handler(state)
        h.interactive = true
        h.matchedMode = { .full }
        h.requiresSaveAuthentication = { _ in false }
        _ = try await d.publish([], group)
        let changes = try await d.repo.groups(expected: d.header)
        h.challenge = { [weak h] _, _, _ in h?.receiveGroups(changes) == true }
        let task = Task { try await fixture.deliver(h, request) }
        try await fixture.wait { !h.approvals.panels.isEmpty }
        let panel = try #require(h.approvals.panels.first)
        #expect(h.approvals.approve(panel, minutes: 30, remember: .all, edited: true))
        try await task.value
        #expect(h.uses == 1 && h.ruleSaveFailed && h.activeGrants.isEmpty)
        #expect(h.catalog.rules == state.rules)
        #expect(h.catalog.effective(app, key: other, operation: .login).policy == .matched(.deny))
    }
}
