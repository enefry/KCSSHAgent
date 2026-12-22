import Foundation
import CryptoKit
import SSHProtocolKit
import LocalAuthentication

public struct VaultEntry: Identifiable, Sendable, Hashable {
    public let secret: VaultSecret
    public let note: String
    public let hasSecretNote: Bool
    public let algorithm: VaultAlgorithm
    public let enabled: Bool
    public var id: String { secret.id }
}

public struct VaultSnapshot: Sendable {
    public let entries: [VaultEntry]
    public let hasHeader: Bool
    public let mode: DeviceMode
    public let headerDigest: Data?
    public let pendingDeletions: Int
    public static let empty = VaultSnapshot(entries: [], hasHeader: false, mode: .password, headerDigest: nil, pendingDeletions: 0)
}

/// Serializes read/verify/write on this Mac. iCloud propagation is asynchronous, never a distributed transaction.
actor VaultRepository {
    let storage: any VaultStorage
    init(storage: any VaultStorage = SystemVaultStorage()) { self.storage = storage }

    private func assertCurrent(_ e: Envelope, allowGap: Bool = false, readOnly: Bool = false) throws {
        let key = e.account
        // A pending write consists of the proposed digest and its complete previous envelope.
        // Recover only when the observed value exactly matches one of the two known versions.
        if let pending = try storage.read(.pending, key) {
            let original = try Envelope(Data(pending.dropFirst(32)))
            guard original.account == key, original.kind == e.kind,
                  original.bytes == e.bytes || (pending.prefix(32) == e.bytes.digest && e.previous == original.bytes.digest)
            else { throw VaultError.conflict }
            if !readOnly { try storage.remove(.pending, key) }
        }
        guard let anchor = try storage.read(.anchor, key) else { return }
        guard anchor.count == 40 else { throw VaultError.invalid }
        if anchor == Data.be(e.revision) + e.bytes.digest || anchor == Data.be(e.revision - 1) + e.previous { return }
        let previous = anchor.prefix(8).reduce(UInt64.zero) { ($0 << 8) | UInt64($1) }
        guard allowGap, previous < e.revision - 1 else { throw VaultError.conflict }
    }

    private func remember(_ e: Envelope, allowGap: Bool = false) throws {
        try assertCurrent(e, allowGap: allowGap)
        let expected = Data.be(e.revision) + e.bytes.digest
        let old = try storage.read(.anchor, e.account)
        if old != expected { try storage.put(.anchor, e.account, expected, replacing: old) }
    }

    private func save(_ e: Envelope, replacing old: Envelope? = nil) throws {
        let kind: Collection = e.kind == .header ? .header : .key
        try assertCurrent(e)
        if let old {
            guard old.account == e.account, old.bytes.digest == e.previous else { throw VaultError.conflict }
            try storage.put(.pending, e.account, e.bytes.digest + old.bytes, replacing: nil)
        }
        try storage.put(kind, e.account, e.bytes, replacing: old?.bytes)
        guard try storage.read(kind, e.account) == e.bytes else { throw VaultError.conflict }
        if old != nil { try storage.remove(.pending, e.account) }
        try remember(e)
    }

    private func header(readOnly: Bool = false) throws -> VaultHeader? {
        let headers = try storage.list(.header)
        guard headers.count <= 1 else { throw VaultError.duplicate }
        guard let (id, raw) = headers.first else { return nil }
        let h = try VaultHeader(raw)
        guard h.envelope.account == id else { throw VaultError.invalid }
        try assertCurrent(h.envelope, allowGap: true, readOnly: readOnly)
        return h
    }

    // A password check must not enroll this device, advance anchors or recover pending writes.
    func passwordCheckDigest() throws -> Data {
        guard let h = try header(readOnly: true) else { throw VaultError.missing }
        return h.envelope.bytes.digest
    }

    func verifyPassword(_ password: String, expected: Data) throws {
        guard let h = try header(readOnly: true), h.envelope.bytes.digest == expected else { throw VaultError.conflict }
        try Task.checkCancellation()
        let result = Result { _ = try h.unlock(password) }
        try Task.checkCancellation()
        guard try passwordCheckDigest() == expected else { throw VaultError.conflict }
        try result.get()
    }

    func current(_ expected: Data? = nil) throws -> VaultHeader {
        guard let header = try header() else { throw VaultError.missing }
        if let expected, header.envelope.bytes.digest != expected { throw VaultError.conflict }
        return header
    }

    func snapshot() throws -> VaultSnapshot {
        let keys = try storage.list(.key)
        let markers = try storage.list(.deletion)
        guard let h = try header()?.envelope else {
            guard keys.isEmpty, markers.isEmpty, try storage.list(.anchor).isEmpty,
                  try storage.list(.pending).isEmpty, try storage.list(.index).isEmpty,
                  try storage.list(.device).isEmpty else { throw VaultError.missing }
            return .empty
        }
        let device = try storage.read(.device, h.account)
        let mode = try device.map { try JSONDecoder().decode(DeviceWrap.self, from: $0).mode } ?? .password
        // header() has checked the revision against this Mac's checkpoint. A newer
        // password wrap must still be authenticated at unlock, but it does not
        // change the public identities that this Mac has already verified.
        let knownVault = try storage.read(.anchor, h.account) != nil
        var entries = [VaultEntry]()
        var fingerprints = Set<String>()
        var index = try PublicationIndex(header: h, storage: storage)
        var confirmed = Set<String>()
        for (id, deletion) in markers {
            let marker = try Envelope(deletion)
            guard marker.kind == .deletion, marker.account == id, marker.vault == h.vault,
                  marker.revision == 1, marker.body.count == 100 else { throw VaultError.invalid }
        }
        for (id, raw) in keys {
            guard markers[id] == nil, !index.retired(id) else { continue }
            let key = try SSHKeyRecord(raw)
            guard key.envelope.account == id, key.envelope.vault == h.vault else { throw VaultError.invalid }
            guard fingerprints.insert(key.secret.fingerprint).inserted else { throw VaultError.duplicate }
            try assertCurrent(key.envelope, allowGap: true)
            let entryKnown = try storage.read(.anchor, id) == Data.be(key.envelope.revision) + raw.digest
            let published = entryKnown && index.allows(key.secret)
            if published { confirmed.insert(id) }
            entries.append(VaultEntry(secret: key.secret, note: key.note, hasSecretNote: key.hasSecretNote,
                                      algorithm: key.algorithm, enabled: knownVault && published))
        }
        // Commit only after checking the entire scan. A read error cannot be
        // interpreted as remote removal. A changed header alone preserves choices.
        index.retainApprovals(for: confirmed)
        try index.commit(to: storage)
        return VaultSnapshot(entries: entries.sorted { $0.id < $1.id }, hasHeader: true, mode: mode,
                             headerDigest: h.bytes.digest, pendingDeletions: Set(keys.keys).intersection(markers.keys).count)
    }

    @discardableResult func initialize(password: String) throws -> Data {
        guard try !snapshot().hasHeader else { throw VaultError.duplicate }
        let fresh = try NewVault(password: password)
        try Task.checkCancellation()
        return try install(fresh)
    }

    struct NewVault: Sendable {
        let master = SymmetricKey(size: .bits256)
        let header: VaultHeader
        let metadata: Data

        init(password: String) throws {
            header = try VaultHeader.create(master, password: password)
            guard try header.unlock(password) == master else { throw VaultError.invalid }
            metadata = try GroupTrust.create(header.envelope, master: master)
        }
    }

    func install(_ fresh: NewVault) throws -> Data {
        guard try storage.list(.header).isEmpty else { throw VaultError.duplicate }
        let h = fresh.header
        try storage.put(.groupSigningMetadata, h.envelope.vault.hexID, fresh.metadata, replacing: nil)
        try save(h.envelope)
        try pinGroups(h.envelope, master: fresh.master)
        return h.envelope.bytes.digest
    }

    func unlock(expected: Data, password: String?, context: AuthenticationReference) throws -> SymmetricKey {
        let h = try current(expected)
        let master: SymmetricKey
        if let password {
            master = try h.unlock(password)
        } else {
            guard let raw = try storage.read(.device, h.envelope.account) else { throw VaultError.notTrusted }
            master = try JSONDecoder().decode(DeviceWrap.self, from: raw).unlock(header: h.envelope, context: context.value)
            guard try storage.read(.device, h.envelope.account) == raw else { throw VaultError.revoked }
        }
        try Task.checkCancellation()
        _ = try current(expected)
        try h.verify(master)
        try remember(h.envelope, allowGap: true)
        // Missing or delayed group metadata must not disable unrelated SSH keys.
        refreshGroupTrust(h.envelope, master: master)
        return master
    }

    func enroll(_ mode: DeviceMode, expected: Data, password: String, context: AuthenticationReference) throws {
        let h = try current(expected).envelope
        let master = try unlock(expected: expected, password: password, context: context)
        let wrap = try DeviceWrap.create(master: master, header: h, mode: mode, context: context.value)
        try Task.checkCancellation()
        _ = try current(expected)
        try storage.put(.device, h.account, wrap, replacing: storage.read(.device, h.account))
    }

    func forget() throws {
        for account in try storage.list(.device).keys { try storage.remove(.device, account) }
    }

    func changePassword(expected: Data, old: String, new: String) throws {
        let h = try current(expected)
        let master = try h.unlock(old)
        try remember(h.envelope, allowGap: true)
        let next = try VaultHeader.create(master, password: new, old: h)
        guard try next.unlock(new) == master else { throw VaultError.invalid }
        try Task.checkCancellation()
        try save(next.envelope, replacing: h.envelope)
        refreshGroupTrust(next.envelope, master: master)
    }

    func record(_ secret: VaultSecret, expected: Data, allowGap: Bool = false) throws -> SSHKeyRecord {
        let h = try current(expected).envelope
        guard try storage.read(.deletion, secret.id) == nil,
              let raw = try storage.read(.key, secret.id), raw.digest == secret.revisionDigest else { throw VaultError.revoked }
        let key = try SSHKeyRecord(raw)
        guard key.secret == secret, key.envelope.vault == h.vault else { throw VaultError.conflict }
        try assertCurrent(key.envelope, allowGap: allowGap)
        return key
    }

    func create(_ master: SymmetricKey, expected: Data, name: String, note: String, secretNote: String,
                algorithm: VaultAlgorithm) throws {
        let h = try current(expected).envelope
        let key = try SSHKeyRecord.create(vault: h.vault, master: master, name: name, note: note,
                                          secretNote: secretNote, algorithm: algorithm)
        try key.selfTest(master)
        try Task.checkCancellation()
        try save(key.envelope)
        try enable(key.secret, master: master, expected: expected)
    }

    func backup(_ secret: VaultSecret, master: SymmetricKey, expected: Data, password: String) throws -> KeyBackup {
        let header = try current(expected)
        try header.verify(master)
        guard try PublicationIndex(header: header.envelope, storage: storage).allows(secret) else { throw VaultError.revoked }
        let original = try record(secret, expected: expected)
        let result = try KeyBackup(record: original, master: master, password: password)
        try Task.checkCancellation()
        _ = try record(secret, expected: expected)
        guard try PublicationIndex(header: header.envelope, storage: storage).allows(secret) else { throw VaultError.revoked }
        return result
    }

    @discardableResult
    func restore(_ backup: KeyBackup, master: SymmetricKey, expected: Data,
                 password: String, confirmedFingerprint: String) throws -> VaultSecret {
        let header = try current(expected)
        try header.verify(master)
        let restored = try backup.restore(password: password, master: master, vault: header.envelope.vault)
        guard restored.secret.fingerprint == confirmedFingerprint else { throw VaultError.conflict }
        _ = try current(expected)
        for raw in try storage.list(.key).values {
            let existing = try SSHKeyRecord(raw)
            try existing.verify(master)
            guard existing.secret.fingerprint != restored.secret.fingerprint else { throw VaultError.duplicate }
        }
        try Task.checkCancellation()
        try save(restored.envelope)
        // Deliberately leave the fresh ID out of the publication index.
        return restored.secret
    }

    func backupBatch(_ selected: [VaultSecret], expected: Data, password: String) throws -> KeyBatchBackup {
        guard !selected.isEmpty, Set(selected.map(\.fingerprint)).count == selected.count else {
            throw VaultError.invalid
        }
        guard selected.count <= KeyBatchBackup.maxKeys else { throw VaultError.tooLarge }
        let header = try current(expected)
        // Bind the archive password to the current header, even on enrolled devices.
        let master = try header.unlock(password)
        func checkedRecords() throws -> [SSHKeyRecord] {
            let index = try PublicationIndex(header: header.envelope, storage: storage)
            return try selected.map { secret in
                try Task.checkCancellation()
                guard !index.retired(secret.id) else { throw VaultError.revoked }
                return try record(secret, expected: expected, allowGap: true)
            }
        }
        let archive = try KeyBatchBackup(records: checkedRecords(), master: master, password: password)
        _ = try checkedRecords()
        return archive
    }

    func restoreBatch(_ archive: KeyBatchBackup, master: SymmetricKey, expected: Data,
                      password: String, confirmedFingerprints: [String]) throws -> Int {
        let header = try current(expected)
        try header.verify(master)
        // Finish authentication, duplicate checks and all key self-tests before writing anything.
        let records = try archive.restore(password: password, master: master, vault: header.envelope.vault,
                                          confirmedFingerprints: confirmedFingerprints)
        let index = try PublicationIndex(header: header.envelope, storage: storage)
        var existing = Set<String>()
        for (id, raw) in try storage.list(.key) {
            try Task.checkCancellation()
            let key = try SSHKeyRecord(raw)
            guard key.envelope.account == id, key.envelope.vault == header.envelope.vault,
                  !index.retired(id), try storage.read(.deletion, id) == nil else { throw VaultError.conflict }
            try key.verify(master)
            guard existing.insert(key.secret.fingerprint).inserted else { throw VaultError.duplicate }
        }
        let additions = records.filter { !existing.contains($0.secret.fingerprint) }
        // Keychain has no cross-item transaction. Each fresh ID stays unpublished.
        // A retry after an interrupted write skips the records already present.
        for key in additions {
            try Task.checkCancellation()
            _ = try current(expected)
            try save(key.envelope)
        }
        return additions.count
    }

    func enable(_ secret: VaultSecret, master: SymmetricKey, expected: Data) throws {
        try enable([secret], master: master, expected: expected)
    }

    func enable(_ selected: [VaultSecret], master: SymmetricKey, expected: Data) throws {
        guard !selected.isEmpty, Set(selected.map(\.id)).count == selected.count,
              Set(selected.map(\.fingerprint)).count == selected.count else { throw VaultError.invalid }
        let header = try current(expected)
        try header.verify(master)
        var index = try PublicationIndex(header: header.envelope, storage: storage)
        for secret in selected {
            try Task.checkCancellation()
            let key = try record(secret, expected: expected, allowGap: true)
            try key.selfTest(master)
            try index.publish(secret)
        }
        try remember(header.envelope, allowGap: true)
        for secret in selected {
            let key = try record(secret, expected: expected, allowGap: true)
            try remember(key.envelope, allowGap: true)
        }
        try Task.checkCancellation()
        try index.commit(to: storage)
    }

    func disable(_ secret: VaultSecret) throws {
        var index = try PublicationIndex(header: current().envelope, storage: storage)
        index.disable(secret.id)
        try index.commit(to: storage)
    }

    func edit(_ secret: VaultSecret, master: SymmetricKey, expected: Data, name: String,
              note: String, secretNote: String?) throws {
        let original = try record(secret, expected: expected)
        try original.verify(master)
        try remember(original.envelope)
        let next = try original.updated(master: master, name: name, note: note, secretNote: secretNote)
        try next.verify(master)
        try Task.checkCancellation()
        try save(next.envelope, replacing: original.envelope)
        var index = try PublicationIndex(header: current(expected).envelope, storage: storage)
        if index.allows(secret) {
            try index.publish(next.secret)
            try index.commit(to: storage)
        }
    }

    func readNote(_ secret: VaultSecret, master: SymmetricKey, expected: Data) throws -> String {
        try record(secret, expected: expected).readNote(master)
    }

    func delete(_ secret: VaultSecret, master: SymmetricKey, expected: Data) throws {
        let key = try record(secret, expected: expected)
        try key.verify(master)
        let e = key.envelope
        let data = e.bytes.digest + OpenSSHPublicKeyWriter().data(secret: secret).digest + Data.be(UInt64(Date().timeIntervalSince1970))
        let marker = try Envelope.sealed(data, kind: .deletion, vault: e.vault, id: e.id,
                                         key: e.derive(master, purpose: "delete"))
        try Task.checkCancellation()
        try storage.put(.deletion, secret.id, marker.bytes, replacing: nil)
        try finishDeletion(secret.id, master: master)
    }

    func retryDeletions(master: SymmetricKey, expected: Data) throws {
        let header = try current(expected)
        try header.verify(master)
        let keys = try storage.list(.key)
        for id in try storage.list(.deletion).keys where keys[id] != nil {
            try Task.checkCancellation()
            try finishDeletion(id, master: master)
        }
    }

    func finishDeletion(_ id: String, master: SymmetricKey) throws {
        guard let bytes = try storage.read(.deletion, id), let raw = try storage.read(.key, id) else { return }
        let marker = try Envelope(bytes)
        let key = try SSHKeyRecord(raw)
        try key.verify(master)
        let e = key.envelope
        guard marker.kind == .deletion, marker.account == id, e.account == id, marker.revision == 1 else { throw VaultError.invalid }
        let value = try marker.open(e.derive(master, purpose: "delete"))
        guard value.count == 72, value.prefix(64) == raw.digest + OpenSSHPublicKeyWriter().data(secret: key.secret).digest else { throw VaultError.conflict }
        let header = try current()
        guard header.envelope.vault == e.vault else { throw VaultError.conflict }
        try header.verify(master)
        var index = try PublicationIndex(header: header.envelope, storage: storage)
        index.retire(id)
        try index.commit(to: storage)
        guard try storage.read(.deletion, id) == bytes, try storage.read(.key, id) == raw else { throw VaultError.conflict }
        try storage.remove(.key, id)
        try storage.remove(.pending, id)
    }

    func signingField(_ secret: VaultSecret, master: SymmetricKey, expected: Data) throws -> SymmetricKey {
        try record(secret, expected: expected).signingKey(master)
    }

    func sign(_ data: Data, secret: VaultSecret, field: SymmetricKey, expected: Data) throws -> Data {
        let key = try record(secret, expected: expected)
        let header = try current(expected).envelope
        // Publishing an unchanged public key never authorizes a cached field
        // to sign against a password wrap we have not yet verified.
        guard try storage.read(.anchor, header.account) == Data.be(header.revision) + expected else { throw VaultError.locked }
        guard try PublicationIndex(header: header, storage: storage).allows(secret) else { throw VaultError.revoked }
        try Task.checkCancellation()
        let result = try key.sign(data, fieldKey: field)
        _ = try record(secret, expected: expected)
        guard try PublicationIndex(header: current(expected).envelope, storage: storage).allows(secret) else { throw VaultError.revoked }
        return result
    }
}
