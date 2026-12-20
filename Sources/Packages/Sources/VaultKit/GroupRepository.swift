import CryptoKit
import Foundation
import SecretKit

extension VaultRepository {
    private func pinned(_ header: Envelope) throws -> GroupTrust {
        guard let bytes = try storage.read(.groupTrust, header.vault.hexID) else { throw VaultError.notTrusted }
        let trust = try JSONDecoder().decode(GroupTrust.self, from: bytes)
        guard trust.vault == header.vault, trust.version > 0 else { throw VaultError.notTrusted }
        return trust
    }

    func pinGroups(_ header: Envelope, master: SymmetricKey) throws {
        let id = header.vault.hexID
        guard let bytes = try storage.read(.groupSigningMetadata, id) else { throw VaultError.missing }
        let candidate = try GroupTrust.verified(bytes, header: header, master: master)
        let prior = try storage.read(.groupTrust, id)
        if let prior {
            let known = try JSONDecoder().decode(GroupTrust.self, from: prior)
            if known == candidate { return }
            guard known.vault == candidate.vault, known.version < candidate.version else { throw VaultError.conflict }
        }
        try storage.put(.groupTrust, id, JSONEncoder().encode(candidate), replacing: prior)
    }

    func refreshGroupTrust(_ header: Envelope, master: SymmetricKey) {
        // Never replace a pin on failed authentication. Group writes separately
        // require the current authenticated metadata to match the device pin.
        try? pinGroups(header, master: master)
    }

    /// Called on active-session refresh. Never loads a master or a signing key.
    func groups(expected: Data) throws -> GroupSync {
        let h = try current(expected).envelope
        let trust = try pinned(h)
        func verified(_ collection: Collection) throws -> [GroupRevision] {
            try storage.list(collection).compactMap { account, data in
                try? GroupSnapshot.verify(data, account: account, trust: trust)
            }
        }
        let local = try verified(.groupDraft)
        let revisions = try verified(.groupSnapshot)
        return GroupSync(vault: h.vault.hexID, revisions: revisions,
                         localWrites: Dictionary(uniqueKeysWithValues: local.map { ($0.id, $0) }))
    }

    func acknowledgeGroups(_ batch: GroupSync) throws {
        // A signed successor acknowledges the local branch. Leaving an old
        // journal behind would incorrectly block edits after a second successor.
        for write in batch.localWrites.values {
            guard batch.revisions.contains(where: { $0.id == write.id && $0.revision > write.revision &&
                    ($0.previous == write.digest || $0.merged == write.digest) }) else { continue }
            let account = batch.vault + "." + write.id.uuidString
            if try storage.read(.groupDraft, account) == write.signedBytes {
                try storage.remove(.groupDraft, account)
            }
        }
    }

    func groupName(_ group: GroupRevision, expected: Data, master: SymmetricKey) throws -> String {
        let header = try current(expected)
        try header.verify(master)
        let account = GroupSnapshot.account(header.envelope.vault, group.id)
        let verified = try GroupSnapshot.verify(group.signedBytes, account: account, trust: pinned(header.envelope))
        return try GroupSnapshot.name(verified, header: header.envelope, master: master)
    }

    /// An unavailable key can only be carried over verbatim from a parent.
    /// writeGroup verifies each parent's signed bytes before publishing.
    private func groupReferences(_ members: [VaultSecret], preserving: Set<PolicyKey>,
                                 from parents: Set<PolicyKey>, expected: Data, master: SymmetricKey) throws -> Set<PolicyKey> {
        guard preserving.isSubset(of: parents) else { throw VaultError.invalid }
        var keys = preserving
        for secret in members {
            let key = PolicyKey(id: secret.authorizationKeyID, fingerprint: secret.fingerprint)
            guard keys.insert(key).inserted else { throw VaultError.duplicate }
            try record(secret, expected: expected, allowGap: true).verify(master)
        }
        return keys
    }

    @discardableResult
    func saveGroup(name: String?, members: [VaultSecret], replacing prior: GroupRevision?,
                   preserving: Set<PolicyKey> = [], expected: Data, master: SymmetricKey) throws -> GroupRevision {
        let keys = try groupReferences(members, preserving: preserving, from: prior?.members ?? [],
                                       expected: expected, master: master)
        return try writeGroup(prior?.id ?? UUID(), name: name, members: keys, replacing: prior,
                              expected: expected, master: master)
    }

    /// A nil name explicitly deletes an existing group. A new group gets a new UUID.
    @discardableResult
    func writeGroup(_ id: UUID, name: String?, members: Set<PolicyKey>, replacing prior: GroupRevision?,
                    merging other: GroupRevision? = nil, expected: Data, master: SymmetricKey) throws -> GroupRevision {
        let header = try current(expected)
        try header.verify(master)
        let h = header.envelope
        let account = GroupSnapshot.account(h.vault, id)
        let trust = try pinned(h)
        guard let metadata = try storage.read(.groupSigningMetadata, h.vault.hexID),
              try storage.read(.groupSnapshot, account) == prior?.signedBytes else { throw VaultError.conflict }
        for revision in [prior, other].compactMap({ $0 }) {
            guard try GroupSnapshot.verify(revision.signedBytes, account: account, trust: trust) == revision
            else { throw VaultError.conflict }
        }
        let draft = try storage.read(.groupDraft, account)
        if let draft {
            let local = try GroupSnapshot.verify(draft, account: account, trust: trust)
            guard let prior, local.digest == prior.digest || local.digest == other?.digest ||
                    prior.previous == local.digest || prior.merged == local.digest ||
                    (prior.revision > local.revision && other != nil) else { throw VaultError.conflict }
        }
        let signer = try trust.signer(metadata, header: h, master: master)
        let bytes = try GroupSnapshot.encode(id: id, name: name, members: members, old: prior, merging: other,
                                             header: h, master: master, trust: trust, signer: signer)
        let result = try GroupSnapshot.verify(bytes, account: account, trust: trust)
        try Task.checkCancellation()
        _ = try current(expected)
        // Preserve the signed local proposal before the synchronizable CAS. A
        // competing cloud value is evidence of a fork, never a last-writer win.
        try storage.put(.groupDraft, account, bytes, replacing: draft)
        do {
            try storage.put(.groupSnapshot, account, bytes, replacing: prior?.signedBytes)
            guard try storage.read(.groupSnapshot, account) == bytes else { throw VaultError.conflict }
        } catch {
            if let observed = try? storage.list(.groupSnapshot), observed[account] == prior?.signedBytes {
                if let draft { try storage.put(.groupDraft, account, draft, replacing: bytes) }
                else { try storage.remove(.groupDraft, account) }
            }
            throw error
        }
        return result
    }

    /// Explicit conflict resolution must reference both verified parents and
    /// replace the branch actually present in the synchronized collection.
    func resolveGroup(_ first: GroupRevision, _ second: GroupRevision, name: String?, members: [VaultSecret],
                      preserving: Set<PolicyKey> = [], expected: Data, master: SymmetricKey) throws -> GroupRevision {
        let h = try current(expected).envelope
        guard first.id == second.id, first.digest != second.digest,
              name == nil || (!first.deleted && !second.deleted),
              let bytes = try storage.read(.groupSnapshot, GroupSnapshot.account(h.vault, first.id)),
              bytes == first.signedBytes || bytes == second.signedBytes else { throw VaultError.conflict }
        let references = try groupReferences(members, preserving: preserving,
                                             from: first.members.union(second.members), expected: expected, master: master)
        let (prior, other) = bytes == first.signedBytes ? (first, second) : (second, first)
        return try writeGroup(first.id, name: name, members: references, replacing: prior, merging: other,
                              expected: expected, master: master)
    }

    /// Only siblings with a verified common base and disjoint changes can
    /// merge automatically. Anything else requires explicit conflict review.
    func mergeGroup(base: GroupRevision, local: GroupRevision, remote: GroupRevision,
                    expected: Data, master: SymmetricKey) throws -> GroupRevision {
        let h = try current(expected).envelope
        let account = GroupSnapshot.account(h.vault, base.id)
        let trust = try pinned(h)
        for revision in [base, local, remote] {
            guard try GroupSnapshot.verify(revision.signedBytes, account: account, trust: trust) == revision,
                  !revision.deleted else { throw VaultError.conflict }
        }
        guard local.previous == base.digest, remote.previous == base.digest,
              local.revision == remote.revision, local.digest != remote.digest else { throw VaultError.conflict }
        let left = local.members.symmetricDifference(base.members)
        let right = remote.members.symmetricDifference(base.members)
        guard Set(left.map(\.id)).isDisjoint(with: right.map(\.id)),
              local.encryptedName == base.encryptedName || remote.encryptedName == base.encryptedName
        else { throw VaultError.conflict }
        let named = local.encryptedName == base.encryptedName ? remote : local
        let name = try GroupSnapshot.name(named, header: h, master: master)
        return try writeGroup(base.id, name: name, members: remote.members.symmetricDifference(left),
                              replacing: remote, merging: local, expected: expected, master: master)
    }
}
