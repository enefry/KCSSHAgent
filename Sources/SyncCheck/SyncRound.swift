import CryptoKit
import Foundation
import LocalAuthentication
@testable import SecretKit
@testable import VaultKit

/// The only input is a disposable run identifier. No imported key, SSH request,
/// user password or external challenge is accepted by the verifier.
struct SyncRound: Sendable {
    let id: UUID
    let storage: any VaultStorage
    let report: @Sendable (String) async -> Void
    let timeout: Duration

    init(id: UUID, storage: (any VaultStorage)? = nil, timeout: Duration = .seconds(300),
         report: @escaping @Sendable (String) async -> Void) {
        self.id = id
        self.storage = storage ?? SystemVaultStorage(verificationID: id)
        self.timeout = timeout
        self.report = report
    }

    // Public test fixtures, never use these keys for login or add them to a server.
    private var initial: String { "fixture-1-" + id.uuidString }
    private var rotated: String { "fixture-2-" + id.uuidString }

    struct Failure: LocalizedError {
        let errorDescription: String?
        init(_ reason: String) { errorDescription = reason }
    }

    private func waitFor<T: Sendable>(_ stage: String, _ read: () async throws -> T?) async throws -> T {
        await report(stage)
        let start = ContinuousClock.now
        repeat {
            try Task.checkCancellation()
            if let result = try await read() {
                let seconds = start.duration(to: .now).components.seconds
                await report("已收到 · 等待约 \(seconds) 秒")
                return result
            }
            try await Task.sleep(for: .seconds(2))
        } while start.duration(to: .now) < timeout
        throw Failure("等待超时 · " + stage)
    }

    private func unlock(_ repo: VaultRepository, _ header: Data, _ password: String) async throws -> SymmetricKey {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        return try await repo.unlock(expected: header, password: password, context: .init(value: context))
    }

    private func challenge(_ header: Data) -> Data {
        Data(("KCSSH.SyncCheck.v1/" + id.uuidString).utf8) + header
    }

    private func reply(_ repo: VaultRepository, header: Data, master: SymmetricKey,
                       key: VaultSecret, after prior: GroupRevision) async throws -> GroupRevision {
        let response: GroupRevision = try await waitFor("等待 iPhone 返回第 \(prior.revision) 次签名") {
            let batch = try await repo.groups(expected: header)
            return batch.revisions.first { $0.id == prior.id && $0.revision > prior.revision }
        }
        let name = try await repo.groupName(response, expected: header, master: master)
        let publicKey = try Curve25519.Signing.PublicKey(rawRepresentation: key.publicKey)
        guard response.hasParent(prior), response.members == prior.members,
              let signature = Data(base64Encoded: name),
              publicKey.isValidSignature(signature, for: challenge(header))
        else { throw Failure("签名或分组版本不匹配") }
        await report("已验证 Ed25519 签名和分组版本")
        return response
    }

    func startOnMac() async throws {
        for kind in VaultKit.Collection.allCases where try !storage.list(kind).isEmpty {
            throw Failure("本轮编号已使用，请新建一轮")
        }
        let repo = VaultRepository(storage: storage)
        let header = try await repo.initialize(password: initial)
        let master = try await unlock(repo, header, initial)
        try await repo.create(master, expected: header, name: "SyncCheck", note: "", secretNote: "", algorithm: .ed25519)
        guard let key = try await repo.snapshot().entries.first?.secret else { throw VaultError.missing }
        let first = try await repo.saveGroup(name: id.uuidString, members: [key], replacing: nil,
                                             expected: header, master: master)
        await report("已发布隔离测试库 · " + key.fingerprint)
        let second = try await reply(repo, header: header, master: master, key: key, after: first)
        try await repo.changePassword(expected: header, old: initial, new: rotated)
        guard let next = try await repo.snapshot().headerDigest, next != header else { throw VaultError.invalid }
        await report("已更换测试库密码")
        let third = try await reply(repo, header: next, master: master, key: key, after: second)
        try await repo.delete(key, master: master, expected: next)
        let final: GroupRevision = try await waitFor("已删除密钥，等待 iPhone 确认撤销") {
            let batch = try await repo.groups(expected: next)
            return batch.revisions.first { $0.id == third.id && $0.revision > third.revision }
        }
        guard final.hasParent(third), final.members.isEmpty,
              try await repo.groupName(final, expected: next, master: master) == "deleted-" + id.uuidString
        else { throw Failure("未收到匹配的删除确认") }
        await report("对端已确认密钥删除和拒签")
    }

    func joinOnPhone() async throws {
        let repo = VaultRepository(storage: storage)
        let _: Bool = try await waitFor("等待 Mac 的测试库、密钥和分组") {
            for kind in [VaultKit.Collection.header, .key, .groupSigningMetadata, .groupSnapshot] {
                if try storage.list(kind).isEmpty { return nil }
            }
            return true
        }
        for kind in VaultKit.Collection.allCases where !kind.sync {
            guard try storage.list(kind).isEmpty else { throw Failure("发现意外的本机记录 · " + kind.rawValue) }
        }
        let snapshot = try await repo.snapshot()
        guard let header = snapshot.headerDigest, snapshot.entries.count == 1,
              let entry = snapshot.entries.first, !entry.enabled, entry.algorithm == .ed25519,
              snapshot.mode == .password else { throw Failure("新设备的初始授权状态不正确") }
        let key = entry.secret
        await report("本机授权未同步 · " + key.fingerprint)
        let master = try await unlock(repo, header, initial)
        let batch = try await repo.groups(expected: header)
        guard batch.revisions.count == 1, let group = batch.revisions.first, group.revision == 1,
              group.members.count == 1, group.members.first?.fingerprint == key.fingerprint,
              try await repo.groupName(group, expected: header, master: master) == id.uuidString
        else { throw Failure("测试分组与密钥不匹配") }
        try await repo.enable(key, master: master, expected: header)
        let field = try await repo.signingField(key, master: master, expected: header)
        let signature = try await repo.sign(challenge(header), secret: key, field: field, expected: header)
        let ack = try await repo.saveGroup(name: signature.base64EncodedString(), members: [key], replacing: group,
                                           expected: header, master: master)
        let next: Data = try await waitFor("已回传签名，等待 Mac 改密") {
            let digest = try await repo.snapshot().headerDigest
            return digest == header ? nil : digest
        }
        do {
            _ = try await unlock(repo, next, initial)
            throw Failure("改密后旧测试密码仍有效")
        } catch VaultError.password {}
        do {
            _ = try await repo.sign(challenge(next), secret: key, field: field, expected: next)
            throw Failure("新库头未经验证即可签名")
        } catch VaultError.locked {}
        let updated = try await unlock(repo, next, rotated)
        let renewed = try await repo.signingField(key, master: updated, expected: next)
        let proof = try await repo.sign(challenge(next), secret: key, field: renewed, expected: next)
        let signed = try await repo.saveGroup(name: proof.base64EncodedString(), members: [key], replacing: ack,
                                              expected: next, master: updated)
        await report("旧密码已失效，新密码签名成功")
        let _: Bool = try await waitFor("等待删除标记和密钥移除") {
            guard try storage.read(.deletion, key.id) != nil, try storage.read(.key, key.id) == nil else { return nil }
            return true
        }
        guard try await repo.snapshot().entries.isEmpty else { throw Failure("已删除密钥仍可见") }
        do {
            _ = try await repo.sign(challenge(next), secret: key, field: renewed, expected: next)
            throw Failure("已删除密钥仍可签名")
        } catch VaultError.revoked {}
        try await repo.saveGroup(name: "deleted-" + id.uuidString, members: [], replacing: signed,
                                 expected: next, master: updated)
        await report("密钥已移除，签名被拒绝")
    }

    func clean(includeSynced: Bool) throws {
        for kind in VaultKit.Collection.allCases where includeSynced || !kind.sync {
            for account in try storage.list(kind).keys { try storage.remove(kind, account) }
            guard try storage.list(kind).isEmpty else { throw Failure("清理未完成 · " + kind.rawValue) }
        }
    }
}

#if os(macOS)
/// One Mac can exercise the protocol, but not prove iCloud delivery. Only the
/// synchronized collections point at the same test items in this mode.
private struct LocalPeer: VaultStorage {
    let shared: any VaultStorage
    let local = SystemVaultStorage(verificationID: UUID())

    private func store(_ kind: VaultKit.Collection) -> any VaultStorage { kind.sync ? shared : local }
    func list(_ kind: VaultKit.Collection) throws -> [String: Data] { try store(kind).list(kind) }
    func read(_ kind: VaultKit.Collection, _ id: String) throws -> Data? { try store(kind).read(kind, id) }
    func put(_ kind: VaultKit.Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        try store(kind).put(kind, id, value, replacing: replacing)
    }
    func remove(_ kind: VaultKit.Collection, _ id: String) throws { try store(kind).remove(kind, id) }
}

extension SyncRound {
    func localCheck() async throws {
        let peer = SyncRound(id: id, storage: LocalPeer(shared: storage), timeout: .seconds(30), report: report)
        do {
            try await withThrowingTaskGroup(of: Void.self) { group in
                group.addTask { try await startOnMac() }
                group.addTask { try await peer.joinOnPhone() }
                try await group.waitForAll()
            }
        } catch {
            try peer.clean(includeSynced: false)
            try clean(includeSynced: true)
            throw error
        }
        try peer.clean(includeSynced: false)
        try clean(includeSynced: true)
    }
}
#endif
