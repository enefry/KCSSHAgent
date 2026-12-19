import CryptoKit
import Foundation
import LocalAuthentication
import Testing
import SecretKit
@testable import VaultKit

struct RecordTests {
    @Test(arguments: VaultAlgorithm.allCases)
    func editWithoutReencryptingPrivateKey(algorithm: VaultAlgorithm) throws {
        let master = SymmetricKey(size: .bits256)
        let key = try SSHKeyRecord.create(vault: .random16(), master: master, name: "example", note: "公開\nnote",
                                           secretNote: "秘密 password", algorithm: algorithm)
        try key.selfTest(master)
        #expect(key.envelope.bytes.range(of: Data("公開\nnote".utf8)) != nil)
        #expect(key.envelope.bytes.range(of: Data("秘密 password".utf8)) == nil)
        #expect(key.secret.openSSH.hasPrefix(algorithm == .p384 ? "ecdsa-sha2-nistp384 " : "ssh-ed25519 "))
        #expect(!key.secret.openSSH.contains("note"))
        func encrypted(_ record: SSHKeyRecord) throws -> [UInt16: Data] {
            var reader = Reader(input: record.envelope.body)
            var fields: [UInt16: Data] = [:]
            while reader.remaining > 0 {
                let id = try reader.number(UInt16.self)
                let flags = try reader.number(UInt8.self)
                let data = try reader.read(Int(reader.number(UInt16.self)))
                if flags & 2 != 0 { fields[id] = data }
            }
            return fields
        }
        let edited = try key.updated(master: master, name: "new", note: "", secretNote: nil)
        #expect(edited.note.isEmpty)
        #expect(try edited.readNote(master) == "秘密 password")
        #expect(try encrypted(edited) == encrypted(key))
        let next = try edited.updated(master: master, name: "new", note: "text", secretNote: "changed")
        #expect(try next.readNote(master) == "changed")
        #expect(try encrypted(next)[8] == encrypted(key)[8])
        #expect(try encrypted(next)[9] != encrypted(key)[9])
        let cleared = try next.updated(master: master, name: "new", note: "text", secretNote: "")
        #expect(!cleared.hasSecretNote)
        try cleared.selfTest(master)
        #expect(throws: VaultError.invalid) { try key.verify(SymmetricKey(size: .bits256)) }
        #expect(throws: VaultError.tooLarge) {
            try key.updated(master: master, name: "new", note: "", secretNote: String(repeating: "a", count: 1025))
        }
    }

    @Test func authenticatesEveryByte() throws {
        let master = SymmetricKey(size: .bits256)
        let key = try SSHKeyRecord.create(vault: .random16(), master: master, name: "key", note: "public", secretNote: "secret")
        let data = key.envelope.bytes
        for index in data.indices {
            var changed = data
            changed[index] ^= 1
            do {
                try SSHKeyRecord(changed).verify(master)
                Issue.record("Mutation accepted at \(index)")
            } catch {}
            #expect(throws: (any Error).self) { try SSHKeyRecord(data.prefix(index)) }
        }
    }
}

private final class TestStorage: VaultStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var values = [Collection: [String: Data]]()
    func list(_ collection: Collection) -> [String: Data] { lock.withLock { values[collection] ?? [:] } }
    func read(_ collection: Collection, _ id: String) -> Data? { list(collection)[id] }
    func put(_ collection: Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        try lock.withLock {
            guard values[collection]?[id] == replacing else { throw VaultError.conflict }
            values[collection, default: [:]][id] = value
        }
    }
    func remove(_ collection: Collection, _ id: String) {
        lock.withLock { values[collection]?[id] = nil }
    }
    func receive(from sender: TestStorage) {
        for item in [Collection.header, .key, .deletion] {
            let data = sender.list(item)
            lock.withLock { values[item] = data }
        }
    }
}

struct SyncTests {
    @Test @MainActor func editorCancellationDoesNotUndoLocalRevocation() async throws {
        let storage = TestStorage()
        let store = VaultStore(storage: storage)
        let password = "test passphrase only"
        try await store.perform(.initialize(password))
        try await store.perform(.create("local", "readable", "private", .p384), password: password)
        let secret = try #require(store.secrets.first)
        let id = try #require(storage.list(.header).keys.first)
        // Simulate a closing sheet cancelling its submit task as the Agent locks.
        let disable = Task { _ = try await store.perform(.disable(secret)) }
        store.onInvalidated = { disable.cancel() }
        try await disable.value
        #expect(disable.isCancelled)
        #expect(store.secrets.isEmpty)
        #expect(store.snapshot.entries.first?.enabled == false)
        #expect(storage.list(.key).count == 1)
        try storage.put(.device, id, Data("test-only".utf8), replacing: nil)
        let forget = Task { _ = try await store.perform(.forget) }
        store.onInvalidated = { forget.cancel() }
        try await forget.value
        #expect(forget.isCancelled)
        store.onInvalidated = nil
        #expect(storage.list(.device).isEmpty)
        #expect(storage.list(.header).count == 1)
        #expect(store.snapshot.entries.first?.note == "readable")
    }

    @Test func twoIndependentDevices() async throws {
        let a = TestStorage(), b = TestStorage()
        let alice = VaultRepository(storage: a), bob = VaultRepository(storage: b)
        let password = "separate test passphrase"
        try await alice.initialize(password: password)
        let state = try await alice.snapshot()
        let h = try #require(state.headerDigest)
        let m = try await alice.unlock(expected: h, password: password, context: AuthenticationReference(value: LAContext()))
        try await alice.create(m, expected: h, name: "original", note: "public", secretNote: "hidden", algorithm: .p384)
        let before = try await alice.snapshot()
        let secret = try #require(before.entries.first?.secret)
        #expect(a.list(.key).count == 1)
        #expect(before.entries.first?.enabled == true)
        b.receive(from: a)
        let preview = try await bob.snapshot()
        #expect(preview.entries.first?.note == "public")
        #expect(preview.entries.first?.enabled == false)
        let other = try await bob.unlock(expected: h, password: password, context: AuthenticationReference(value: LAContext()))
        try await bob.enable(secret, master: other, expected: h)
        let field = try await bob.signingField(secret, master: other, expected: h)
        let message = Data("test message".utf8)
        let signature = try await bob.sign(message, secret: secret, field: field, expected: h)
        #expect(try P384.Signing.PublicKey(x963Representation: secret.publicKey)
            .isValidSignature(.init(rawRepresentation: signature), for: message))
        try await alice.disable(secret)
        #expect(try await bob.snapshot().entries.first?.enabled == true)
        try await bob.edit(secret, master: other, expected: h, name: "renamed", note: "multi\nline", secretNote: nil)
        a.receive(from: b)
        let changed = try await alice.snapshot()
        let updated = try #require(changed.entries.first?.secret)
        #expect(updated.fingerprint == secret.fingerprint)
        #expect(try await alice.readNote(updated, master: m, expected: h) == "hidden")
        await #expect(throws: VaultError.revoked) {
            try await alice.edit(secret, master: m, expected: h, name: "stale", note: "", secretNote: nil)
        }
        try await alice.delete(updated, master: m, expected: h)
        b.receive(from: a)
        #expect(try await bob.snapshot().entries.isEmpty)
        await #expect(throws: VaultError.revoked) {
            try await bob.sign(message, secret: updated, field: field, expected: h)
        }
    }
}

extension SyncTests {
    @Test func interruptedWritesAndMissedRevisions() async throws {
        let storage = TestStorage()
        let repo = VaultRepository(storage: storage)
        let master = SymmetricKey(size: .bits256)
        let head = try VaultHeader.create(master, password: "disposable test password").envelope
        try storage.put(.header, head.account, head.bytes, replacing: nil)
        let first = try SSHKeyRecord.create(vault: head.vault, master: master, name: "entry", note: "old", secretNote: "")
        let second = try first.updated(master: master, name: "entry", note: "new", secretNote: nil)
        let third = try second.updated(master: master, name: "entry", note: "third", secretNote: nil)
        let id = first.secret.id
        try storage.put(.key, id, first.envelope.bytes, replacing: nil)
        try await repo.enable(first.secret, master: master, expected: head.bytes.digest)
        let checkpoint = second.envelope.bytes.digest + first.envelope.bytes
        try storage.put(.pending, id, checkpoint, replacing: nil)
        #expect(try await repo.snapshot().entries.first?.note == "old")
        #expect(storage.read(.pending, id) == nil)
        try storage.put(.pending, id, checkpoint, replacing: nil)
        try storage.put(.key, id, second.envelope.bytes, replacing: first.envelope.bytes)
        #expect(try await repo.snapshot().entries.first?.note == "new")
        #expect(storage.read(.pending, id) == nil)
        try storage.put(.key, id, third.envelope.bytes, replacing: second.envelope.bytes)
        let gap = try await repo.snapshot()
        #expect(gap.entries.first?.enabled == false)
        await #expect(throws: VaultError.conflict) {
            try await repo.edit(third.secret, master: master, expected: head.bytes.digest, name: "bad", note: "bad", secretNote: nil)
        }
        try await repo.enable(third.secret, master: master, expected: head.bytes.digest)
        try storage.put(.key, id, first.envelope.bytes, replacing: third.envelope.bytes)
        await #expect(throws: VaultError.conflict) { try await repo.snapshot() }
        #expect(storage.read(.key, id) == first.envelope.bytes)
    }

    @Test func headerRewrapAndDeletionOrder() async throws {
        let a = TestStorage(), b = TestStorage()
        let alice = VaultRepository(storage: a), bob = VaultRepository(storage: b)
        let password = "temporary long passphrase"
        let master = SymmetricKey(size: .bits256)
        let header = try VaultHeader.create(master, password: password)
        let h = header.envelope
        try a.put(.header, h.account, h.bytes, replacing: nil)
        try await alice.create(master, expected: h.bytes.digest, name: "name", note: "text", secretNote: "", algorithm: .ed25519)
        let original = a.list(.key)
        let known = try await alice.snapshot()
        let secret = try #require(known.entries.first?.secret)
        try b.put(.key, secret.id, try #require(original[secret.id]), replacing: nil)
        await #expect(throws: VaultError.missing) { try await bob.snapshot() }
        try await alice.changePassword(expected: h.bytes.digest, old: password, new: "new temporary long passphrase")
        #expect(a.list(.key) == original)
        let next = try VaultHeader(#require(a.read(.header, h.account)))
        try next.verify(master)
        #expect(throws: VaultError.password) { try next.unlock(password) }
        var modified = next.envelope.bytes
        modified[modified.count - 33] ^= 1
        #expect(throws: VaultError.invalid) { try VaultHeader(modified).verify(master) }
        b.receive(from: a)
        try await alice.delete(secret, master: master, expected: next.envelope.bytes.digest)
        let marker = try #require(a.read(.deletion, secret.id))
        try b.put(.deletion, secret.id, marker, replacing: nil)
        let pending = try await bob.snapshot()
        #expect(pending.entries.isEmpty && pending.pendingDeletions == 1)
        try await bob.retryDeletions(master: master, expected: next.envelope.bytes.digest)
        #expect(b.list(.key).isEmpty)
        #expect(b.list(.deletion).count == 1)
    }
}

extension RecordTests {
    @Test func opaqueFieldsSurviveANoteEdit() throws {
        let master = SymmetricKey(size: .bits256)
        let key = try SSHKeyRecord.create(vault: .random16(), master: master, name: "a", note: "public", secretNote: "secret")
        let e = key.envelope
        let field = Data([0, 10, 2, 0, 3, 8, 7, 6])
        func appendField(_ extra: Data) throws -> SSHKeyRecord {
            let body = e.body + extra
            let header = try Envelope.prefix(kind: .key, vault: e.vault, id: e.id, size: body.count)
            let mac = HMAC<SHA256>.authenticationCode(for: e.domain + header.framed + body.framed,
                                                      using: e.derive(master, purpose: "recordMAC"))
            return try SSHKeyRecord(header + body + Data(mac))
        }
        let record = try appendField(field)
        let edited = try record.updated(master: master, name: "b", note: "", secretNote: nil)
        #expect(edited.envelope.body.suffix(field.count) == field)
        #expect(throws: VaultError.unsupported) { try appendField(Data([0, 10, 3, 0, 1, 0])) }
        #expect(throws: VaultError.invalid) { try appendField(field + field) }
    }
}


extension SyncTests {
    @Test @MainActor func selectiveDeviceActivationIsAtomic() async throws {
        let source = TestStorage()
        let target = TestStorage()
        let password = "single entry for selected keys"
        let a = VaultRepository(storage: source)
        let b = VaultStore(storage: target)
        let master = SymmetricKey(size: .bits256)
        let h = try VaultHeader.create(master, password: password).envelope
        try source.put(.header, h.account, h.bytes, replacing: nil)
        for name in ["first", "second", "third"] {
            try await a.create(master, expected: h.bytes.digest, name: name, note: "visible", secretNote: "protected", algorithm: .p384)
        }
        target.receive(from: source)
        await b.reloadSecrets()
        #expect(b.secrets.isEmpty)
        let keys = b.snapshot.entries.map(\.secret)
        try #require(keys.count == 3)
        let selection = [keys[0], keys[2]]
        await #expect(throws: VaultError.password) {
            try await b.perform(.enable(selection), password: "different password")
        }
        #expect(target.list(.anchor).isEmpty && target.list(.index).isEmpty && target.list(.device).isEmpty)
        try await a.edit(keys[2], master: master, expected: h.bytes.digest, name: "updated", note: "", secretNote: nil)
        target.receive(from: source)
        await #expect(throws: VaultError.revoked) { try await b.perform(.enable(selection), password: password) }
        #expect(target.list(.index).isEmpty && b.secrets.isEmpty)
        let updated = try #require(b.snapshot.entries.first { $0.id == keys[2].id }?.secret)
        try await b.perform(.enable([keys[0], updated]), password: password)
        #expect(Set(b.secrets) == [keys[0], updated])
        #expect(target.list(.index).count == 1 && target.list(.device).isEmpty)
        #expect(source.list(.index).count == 1)
        b.lock()
        let restarted = VaultStore(storage: target)
        await restarted.reloadSecrets()
        #expect(restarted.snapshot.mode == .password)
        #expect(Set(restarted.secrets) == [keys[0], updated])
        try await restarted.perform(.disable(keys[0]))
        #expect(restarted.secrets == [updated])
        #expect(try await a.snapshot().entries.allSatisfy(\.enabled))
    }

    @Test func deletionAfterRecordDisappearsStopsReplay() async throws {
        let source = TestStorage(), target = TestStorage()
        let a = VaultRepository(storage: source), b = VaultRepository(storage: target)
        let master = SymmetricKey(size: .bits256)
        let h = try VaultHeader.create(master, password: "simulated deletion order").envelope
        try source.put(.header, h.account, h.bytes, replacing: nil)
        try await a.create(master, expected: h.bytes.digest, name: "old", note: "", secretNote: "", algorithm: .ed25519)
        let entries = try await a.snapshot().entries
        let key = try #require(entries.first?.secret)
        let old = try #require(source.read(.key, key.id))
        target.receive(from: source)
        try await b.enable(key, master: master, expected: h.bytes.digest)
        try await a.delete(key, master: master, expected: h.bytes.digest)
        target.receive(from: source)
        #expect(try await b.snapshot().entries.isEmpty)
        // The marker subsequently disappears, followed by a stale encrypted value.
        for (storage, repo) in [(target, b), (source, a)] {
            storage.remove(.deletion, key.id)
            try storage.put(.key, key.id, old, replacing: nil)
            #expect(try await repo.snapshot().entries.allSatisfy { !$0.enabled })
        }
        await #expect(throws: VaultError.revoked) { try await a.enable(key, master: master, expected: h.bytes.digest) }
    }
}

extension SyncTests {
    private func publishedFixture() async throws -> (TestStorage, Envelope, SSHKeyRecord, SymmetricKey) {
        let storage = TestStorage()
        let repo = VaultRepository(storage: storage)
        let master = SymmetricKey(size: .bits256)
        let header = try VaultHeader.create(master, password: "temporary sync fixture").envelope
        let record = try SSHKeyRecord.create(vault: header.vault, master: master, name: "local",
                                              note: "readable", secretNote: "hidden")
        try storage.put(.header, header.account, header.bytes, replacing: nil)
        try storage.put(.key, record.secret.id, record.envelope.bytes, replacing: nil)
        try await repo.enable(record.secret, master: master, expected: header.bytes.digest)
        return (storage, header, record, master)
    }

    @Test func newerHeaderRequiresVerificationBeforeSigning() async throws {
        let (storage, header, original, master) = try await publishedFixture()
        let repo = VaultRepository(storage: storage)
        let field = try await repo.signingField(original.secret, master: master, expected: header.bytes.digest)
        let old = try VaultHeader(header.bytes)
        let next = try VaultHeader.create(master, password: "replacement passphrase", old: old)
        let anchor = storage.read(.anchor, header.account)
        var damaged = next.envelope.bytes
        damaged[damaged.count - 1] ^= 1
        try storage.put(.header, header.account, damaged, replacing: header.bytes)
        await #expect(throws: VaultError.invalid) {
            try await repo.unlock(expected: damaged.digest, password: "replacement passphrase",
                                  context: AuthenticationReference(value: LAContext()))
        }
        #expect(storage.read(.anchor, header.account) == anchor)
        await #expect(throws: VaultError.locked) {
            try await repo.sign(Data([1]), secret: original.secret, field: field, expected: damaged.digest)
        }
        try storage.put(.header, header.account, next.envelope.bytes, replacing: damaged)
        let changed = try original.updated(master: master, name: "changed", note: "", secretNote: nil)
        try storage.put(.key, original.secret.id, changed.envelope.bytes, replacing: original.envelope.bytes)
        #expect(try await repo.snapshot().entries.first?.enabled == false)
        _ = try await repo.unlock(expected: next.envelope.bytes.digest, password: "replacement passphrase",
                                  context: AuthenticationReference(value: LAContext()))
        #expect(try await repo.snapshot().entries.first?.enabled == false)
    }

    @Test(arguments: [true, false])
    func oldRecordRequiresApprovalAfterDisappearanceOrChange(missing: Bool) async throws {
        let (storage, header, original, master) = try await publishedFixture()
        let repo = VaultRepository(storage: storage)
        let id = original.secret.id
        let digest = header.bytes.digest
        let field = try await repo.signingField(original.secret, master: master, expected: digest)
        let updated = try original.updated(master: master, name: "remote", note: "new", secretNote: nil)
        if missing {
            storage.remove(.key, id)
        } else {
            try storage.put(.key, id, updated.envelope.bytes, replacing: original.envelope.bytes)
        }
        #expect(try await repo.snapshot().entries.allSatisfy { !$0.enabled })
        // No deletion marker has arrived. An old encrypted value returns after a restart.
        try storage.put(.key, id, original.envelope.bytes, replacing: missing ? nil : updated.envelope.bytes)
        let restarted = VaultRepository(storage: storage)
        #expect(try await restarted.snapshot().entries.first?.enabled == false)
        await #expect(throws: VaultError.revoked) {
            try await restarted.sign(Data([1]), secret: original.secret, field: field, expected: digest)
        }
        try await restarted.enable(original.secret, master: master, expected: digest)
        #expect(try await restarted.snapshot().entries.first?.enabled == true)
    }

    @Test @MainActor func failedScanPreservesFilesAndSuccessfulEmptyScanRefreshesThem() async throws {
        let (storage, header, key, _) = try await publishedFixture()
        let vault = VaultStore(storage: storage)
        await vault.reloadSecrets()
        #expect(vault.secrets == [key.secret])
        let index = storage.list(.index)
        try await confirmation("Notify the public key writer only after successful recovery") { notice in
            let token = NotificationCenter.default.addObserver(forName: .secretStoreReloaded, object: nil, queue: nil) { note in
                if note.object as? VaultStore === vault {
                    MainActor.assumeIsolated { #expect(vault.lastError == nil) }
                    notice()
                }
            }
            defer { NotificationCenter.default.removeObserver(token) }
            storage.remove(.header, header.account)
            await vault.reloadSecrets()
            #expect(vault.lastError != nil && vault.secrets.isEmpty)
            #expect(storage.list(.index) == index)
            storage.remove(.key, key.secret.id)
            try storage.put(.header, header.account, header.bytes, replacing: nil)
            await vault.reloadSecrets()
            #expect(vault.lastError == nil && vault.secrets.isEmpty)
            await vault.reloadSecrets()
        }
    }
}

extension SyncTests {
    @Test(arguments: VaultAlgorithm.allCases)
    func backupRoundTripDoesNotShareIdentityOrUnlockState(algorithm: VaultAlgorithm) async throws {
        let master = SymmetricKey(size: .bits256)
        let original = try SSHKeyRecord.create(vault: .random16(), master: master, name: "sensitive alias",
                                               note: "plain note", secretNote: "private note", algorithm: algorithm)
        let password = UUID().uuidString
        let backup = try KeyBackup(record: original, master: master, password: password)
        for marker in ["sensitive alias", "plain note", "private note", password] {
            #expect(!backup.bytes.contains(Data(marker.utf8)))
        }
        #expect(!backup.bytes.contains(original.secret.publicKey))
        #expect(!backup.bytes.contains(original.envelope.vault))
        var root = URL(fileURLWithPath: #filePath)
        for _ in 0..<5 { root.deleteLastPathComponent() }
        let folder = root.appending(path: ".noindex/tmp")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        let file = folder.appending(path: "test-\(UUID()).kcsshbackup")
        try backup.bytes.write(to: file, options: .withoutOverwriting)
        defer { try? FileManager.default.removeItem(at: file) }
        let loaded = try KeyBackup(reading: file)
        let (store, header, _, destination) = try await publishedFixture()
        let repo = VaultRepository(storage: store)
        let digest = header.bytes.digest
        let verified = try await loaded.verifiedFingerprint(password: password)
        #expect(verified == original.secret.fingerprint)
        await #expect(throws: VaultError.conflict) {
            try await repo.restore(loaded, master: destination, expected: digest, password: password, confirmedFingerprint: "other")
        }
        #expect(store.list(.key).count == 1)
        let newKey = try await repo.restore(loaded, master: destination, expected: digest, password: password,
                                            confirmedFingerprint: verified)
        #expect(newKey.id != original.secret.id)
        #expect(newKey.fingerprint == original.secret.fingerprint)
        let restored = try #require(try await repo.snapshot().entries.first { $0.id == newKey.id })
        #expect(!restored.enabled && restored.note == "plain note")
        #expect(try await repo.readNote(newKey, master: destination, expected: digest) == "private note")
        let key = try await repo.signingField(newKey, master: destination, expected: digest)
        await #expect(throws: VaultError.revoked) {
            try await repo.sign(Data([1]), secret: newKey, field: key, expected: digest)
        }
        try await repo.enable(newKey, master: destination, expected: digest)
        #expect(try await !repo.sign(Data([1]), secret: newKey, field: key, expected: digest).isEmpty)
        await #expect(throws: VaultError.duplicate) {
            try await repo.restore(loaded, master: destination, expected: digest, password: password, confirmedFingerprint: verified)
        }
        #expect(store.list(.key).count == 2)
    }

    @Test func invalidBackupLeavesVaultUntouched() async throws {
        let (store, header, original, master) = try await publishedFixture()
        let repo = VaultRepository(storage: store)
        let digest = header.bytes.digest
        let password = UUID().uuidString
        let first = try await repo.backup(original.secret, master: master, expected: digest, password: password)
        let second = try await repo.backup(original.secret, master: master, expected: digest, password: password)
        #expect(first.bytes != second.bytes)
        let before = store.list(.key)
        await #expect(throws: VaultError.backup) {
            try await repo.restore(first, master: master, expected: digest, password: UUID().uuidString,
                                   confirmedFingerprint: original.secret.fingerprint)
        }
        for byte in [0, 7, 16, first.bytes.count - 1] {
            var damaged = first.bytes
            damaged[byte] ^= 1
            await #expect(throws: VaultError.self) {
                try await repo.restore(KeyBackup(bytes: damaged), master: master, expected: digest,
                                       password: password, confirmedFingerprint: original.secret.fingerprint)
            }
        }
        #expect(throws: VaultError.tooLarge) { try KeyBackup(bytes: Data(count: 10_000)) }
        #expect(throws: VaultError.unsupported) { try KeyBackup(bytes: Data()) }
        #expect(store.list(.key) == before)
        try await repo.disable(original.secret)
        await #expect(throws: VaultError.revoked) {
            try await repo.backup(original.secret, master: master, expected: digest, password: password)
        }
    }
}
