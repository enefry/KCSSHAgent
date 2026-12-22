#if os(macOS)
import Foundation
import CryptoKit

/// Created from the exact synchronizable records shown for confirmation.
public struct VaultRebuildPlan: Sendable {
    public let keys: [VaultSecret]
    let vault: String
    let header: Data
    fileprivate let records: [Collection: [String: Data]]
}

extension VaultRepository {
    func prepareRebuild(password: String) throws -> NewVault {
        try NewVault(password: password)
    }

    func rebuildPlan(expected: Data) throws -> VaultRebuildPlan {
        let h = try current(expected).envelope
        let vault = h.vault.hexID
        let prefix = vault + "."
        var records = [Collection: [String: Data]]()
        var keys = [VaultSecret]()
        for kind in Collection.allCases where kind.sync {
            for (account, bytes) in try storage.list(kind) {
                switch kind {
                case .header:
                    guard account == h.account, bytes == h.bytes else { throw VaultError.conflict }
                case .key, .deletion:
                    let item = try Envelope(bytes)
                    guard item.vault == h.vault, item.account == account,
                          item.kind == (kind == .key ? .key : .deletion) else { throw VaultError.conflict }
                    if kind == .key { keys.append(try SSHKeyRecord(bytes).secret) }
                case .groupSigningMetadata:
                    guard account == vault else { continue }
                case .groupSnapshot:
                    guard account.hasPrefix(prefix) else { continue }
                default: throw VaultError.unsupported
                }
                records[kind, default: [:]][account] = bytes.digest
            }
        }
        guard records[.header]?[h.account] == expected else { throw VaultError.conflict }
        return VaultRebuildPlan(keys: keys.sorted { $0.id < $1.id }, vault: vault, header: expected, records: records)
    }

    /// Keychain has no multi-item transaction. Recheck the preview after authentication,
    /// remove only the reviewed records and keep the old header until its children are gone.
    func clearForRebuild(_ plan: VaultRebuildPlan, master: SymmetricKey) throws {
        let h = try current(plan.header)
        try h.verify(master)
        guard try rebuildPlan(expected: plan.header).records == plan.records else { throw VaultError.conflict }
        let prefix = plan.vault + "."
        let account = h.envelope.account
        var local = [Collection: [String: Data]]()
        for kind in Collection.allCases where !kind.sync {
            for (id, data) in try storage.list(kind) {
                let belongs: Bool = switch kind {
                case .groupTrust: id == plan.vault
                case .device, .index: id == account
                case .anchor, .pending, .groupDraft: id.hasPrefix(prefix)
                default: false
                }
                if belongs { local[kind, default: [:]][id] = data }
            }
        }
        try Task.checkCancellation()
        // Once deletion starts, finish even if the editor closes.
        do {
            for kind in [Collection.key, .deletion, .groupSnapshot, .groupSigningMetadata] {
                for (id, digest) in plan.records[kind] ?? [:] {
                    guard try storage.read(.header, account) == h.envelope.bytes,
                          try storage.read(kind, id)?.digest == digest else { throw VaultError.conflict }
                    try storage.remove(kind, id)
                }
            }
            guard try rebuildPlan(expected: plan.header).records.count == 1 else { throw VaultError.conflict }
            for kind in [Collection.groupDraft, .groupTrust, .index, .pending, .anchor, .device] {
                for (id, data) in local[kind] ?? [:] {
                    guard try storage.read(kind, id) == data else { throw VaultError.conflict }
                    try storage.remove(kind, id)
                }
            }
            guard try storage.read(.header, account) == h.envelope.bytes else { throw VaultError.conflict }
            try storage.remove(.header, account)
            guard try storage.list(.header).isEmpty else { throw VaultError.conflict }
        } catch {
            // Keep the enrolled device usable when deletion of the old header failed.
            if let wrap = local[.device]?[account],
               (try? storage.read(.header, account)) == h.envelope.bytes {
                try? storage.put(.device, account, wrap, replacing: nil)
            }
            throw VaultError.rebuildIncomplete
        }
    }
}
#endif
