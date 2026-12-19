import Foundation

/// One device-only Keychain item per vault. A selection becomes visible in one update,
/// only after every selected record has been authenticated and self-tested.
struct PublicationIndex {
    private struct Contents: Codable {
        let version: UInt8
        let vault: Data
        var enabled: [String: Data]
        var retired: Set<String>
    }

    private let account: String
    private let original: Data?
    private var contents: Contents
    private var changed = false

    init(header: Envelope, storage: any VaultStorage) throws {
        account = header.account
        original = try storage.read(.index, account)
        if let original {
            let decoded = try JSONDecoder().decode(Contents.self, from: original)
            let prefix = header.vault.hexID + "."
            guard decoded.version == 1, decoded.vault == header.vault,
                  decoded.enabled.keys.allSatisfy({ $0.hasPrefix(prefix) }),
                  decoded.enabled.values.allSatisfy({ $0.count == 32 }),
                  decoded.retired.isDisjoint(with: decoded.enabled.keys) else { throw VaultError.invalid }
            contents = decoded
        } else {
            contents = Contents(version: 1, vault: header.vault, enabled: [:], retired: [])
        }
    }

    func allows(_ secret: VaultSecret) -> Bool {
        contents.enabled[secret.id] == secret.revisionDigest
    }

    func retired(_ id: String) -> Bool { contents.retired.contains(id) }

    mutating func publish(_ secret: VaultSecret) throws {
        guard !retired(secret.id), secret.id.hasPrefix(contents.vault.hexID + ".") else { throw VaultError.revoked }
        contents.enabled[secret.id] = secret.revisionDigest
        changed = true
    }

    mutating func disable(_ id: String) {
        if contents.enabled.removeValue(forKey: id) != nil { changed = true }
    }

    /// Forget approvals for records missing or changed in a successful scan. This is
    /// reversible by approving the record again. A delayed marker is not required.
    mutating func retainApprovals(for confirmed: Set<String>) {
        for id in contents.enabled.keys where !confirmed.contains(id) { disable(id) }
    }

    /// Retire permanently only after authenticating the deletion marker and its predecessor.
    mutating func retire(_ id: String) {
        disable(id)
        if contents.retired.insert(id).inserted { changed = true }
    }

    func commit(to storage: any VaultStorage) throws {
        guard changed else { return }
        try storage.put(.index, account, JSONEncoder().encode(contents), replacing: original)
    }
}
