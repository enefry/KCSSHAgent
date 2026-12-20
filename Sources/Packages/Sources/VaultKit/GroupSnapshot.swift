import CryptoKit
import Foundation
import SecretKit

/// Public material pinned in this device's non-synchronizable Keychain.
struct GroupTrust: Codable, Equatable, Sendable {
    let vault: Data
    let version: UInt64
    let key: Data

    private var prefix: Data {
        Data("KCSSH/group-signing/v1".utf8) + vault + Data.be(version) + key
    }

    static func create(_ header: Envelope, master: SymmetricKey, version: UInt64 = 1) throws -> Data {
        let signing = Curve25519.Signing.PrivateKey()
        let trust = GroupTrust(vault: header.vault, version: version, key: signing.publicKey.rawRepresentation)
        var bytes = signing.rawRepresentation
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        let box = try AES.GCM.seal(bytes, using: header.derive(master, purpose: "group-wrap"),
                                   authenticating: trust.prefix)
        guard let wrapped = box.combined else { throw VaultError.invalid }
        let body = trust.prefix + wrapped
        let tag = HMAC<SHA256>.authenticationCode(for: body, using: header.derive(master, purpose: "group-metadata"))
        return body + Data(tag)
    }

    /// Authenticate without unwrapping the signing key during ordinary unlock.
    static func verified(_ bytes: Data, header: Envelope, master: SymmetricKey) throws -> GroupTrust {
        let start = Data("KCSSH/group-signing/v1".utf8) + header.vault
        guard bytes.count == start.count + 8 + 32 + 60 + 32, bytes.starts(with: start),
              HMAC<SHA256>.isValidAuthenticationCode(bytes.suffix(32), authenticating: bytes.dropLast(32),
                         using: header.derive(master, purpose: "group-metadata")) else { throw VaultError.notTrusted }
        var reader = Reader(input: bytes, offset: start.count)
        let version = try reader.number(UInt64.self)
        let key = try reader.read(32)
        guard version > 0 else { throw VaultError.invalid }
        _ = try Curve25519.Signing.PublicKey(rawRepresentation: key)
        return GroupTrust(vault: header.vault, version: version, key: key)
    }

    func signer(_ metadata: Data, header: Envelope, master: SymmetricKey) throws -> Curve25519.Signing.PrivateKey {
        guard try Self.verified(metadata, header: header, master: master) == self else { throw VaultError.notTrusted }
        let box = try AES.GCM.SealedBox(combined: metadata.dropFirst(prefix.count).prefix(60))
        var bytes = try AES.GCM.open(box, using: header.derive(master, purpose: "group-wrap"), authenticating: prefix)
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        let signing = try Curve25519.Signing.PrivateKey(rawRepresentation: bytes)
        guard signing.publicKey.rawRepresentation == key else { throw VaultError.notTrusted }
        return signing
    }
}

/// Fixed-width identifiers, big-endian counters, framed ciphertext and sorted
/// (record ID, full SHA-256) tuples. No display names or local providers on the wire.
enum GroupSnapshot {
    private static let domain = Data("KCSG".utf8) + Data.be(UInt16(1))
    static let limit = 4096

    static func account(_ vault: Data, _ id: UUID) -> String { vault.hexID + "." + id.uuidString }

    private static func nameAAD(_ header: Envelope, _ id: UUID) -> Data {
        domain + header.vault + Data(id.uuidString.utf8)
    }

    static func name(_ group: GroupRevision, header: Envelope, master: SymmetricKey) throws -> String {
        let box = try AES.GCM.SealedBox(combined: group.encryptedName)
        return try AES.GCM.open(box, using: header.derive(master, purpose: "group-name"),
                                authenticating: nameAAD(header, group.id)).text(limit: 160)
    }

    private static func memberBytes(_ member: PolicyKey, vault: Data) throws -> Data {
        guard case .vault(let account) = member.id, account.hasPrefix(vault.hexID + "."),
              account.utf8.count == 65, member.validFingerprint,
              let digest = Data(base64Encoded: String(member.fingerprint.dropFirst(7)) + "=")
        else { throw VaultError.invalid }
        let hex = Array(account.utf8.suffix(32))
        var id = Data()
        for i in stride(from: 0, to: 32, by: 2) {
            guard let byte = UInt8(String(decoding: hex[i...i+1], as: UTF8.self), radix: 16) else {
                throw VaultError.invalid
            }
            id.append(byte)
        }
        guard id != Envelope.zeroID, account == vault.hexID + "." + id.hexID else { throw VaultError.invalid }
        return id + digest
    }

    static func encode(id: UUID, name: String?, members: Set<PolicyKey>, old: GroupRevision?,
                       merging: GroupRevision? = nil, header: Envelope, master: SymmetricKey,
                       trust: GroupTrust, signer: Curve25519.Signing.PrivateKey) throws -> Data {
        let revision = max(old?.revision ?? 0, merging?.revision ?? 0)
        guard revision < UInt64.max, members.count <= limit / 48 else { throw VaultError.tooLarge }
        guard old?.deleted != true || (merging != nil && name == nil), name != nil || (old != nil && members.isEmpty),
              Set(members.map(\.id)).count == members.count else { throw VaultError.invalid }
        let encrypted: Data
        if let name {
            let bytes = Data(name.utf8)
            guard !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  try bytes.text(limit: 160) == name else { throw VaultError.invalid }
            if let old, try self.name(old, header: header, master: master) == name {
                encrypted = old.encryptedName
            } else {
                let box = try AES.GCM.seal(bytes, using: header.derive(master, purpose: "group-name"),
                                           authenticating: nameAAD(header, id))
                guard let data = box.combined else { throw VaultError.invalid }
                encrypted = data
            }
        } else { encrypted = Data() }
        var body = domain + Data.be(trust.version) + header.vault + Data(id.uuidString.utf8)
        body += Data.be(revision + 1)
        body += old?.digest ?? Envelope.zeroDigest
        body += merging?.digest ?? Envelope.zeroDigest
        body.append(name == nil ? 1 : 0)
        body += encrypted.framed + Data.be(UInt16(members.count))
        for member in members.sorted(by: { $0.id.storageKey < $1.id.storageKey }) {
            body += try memberBytes(member, vault: header.vault)
        }
        guard body.count + 64 <= limit else { throw VaultError.tooLarge }
        return body + (try signer.signature(for: body))
    }

    static func verify(_ data: Data, account: String, trust: GroupTrust) throws -> GroupRevision {
        guard data.count <= limit, data.count > 64 else { throw VaultError.invalid }
        let bytes = Data(data.dropLast(64))
        let key = try Curve25519.Signing.PublicKey(rawRepresentation: trust.key)
        guard key.isValidSignature(data.suffix(64), for: bytes) else { throw VaultError.notTrusted }
        var r = Reader(input: bytes)
        guard try r.read(domain.count) == domain, try r.number(UInt64.self) == trust.version,
              try r.read(16) == trust.vault else { throw VaultError.unsupported }
        let text = try r.read(36).text(limit: 36)
        guard let id = UUID(uuidString: text), id.uuidString == text, self.account(trust.vault, id) == account
        else { throw VaultError.invalid }
        let revision = try r.number(UInt64.self)
        let previous = try r.read(32)
        let merged = try r.read(32)
        let deleted = try r.number(UInt8.self)
        let encrypted = try r.read(Int(r.number(UInt32.self)))
        let count = Int(try r.number(UInt16.self))
        guard revision > 0, (revision == 1) == (previous == Envelope.zeroDigest),
              revision > 1 || merged == Envelope.zeroDigest, r.remaining == count * 48,
              (deleted == 0 && (29...188).contains(encrypted.count)) ||
              (deleted == 1 && encrypted.isEmpty && count == 0 && revision > 1) else { throw VaultError.invalid }
        var members = Set<PolicyKey>()
        var last = Envelope.zeroID
        for _ in 0..<count {
            let record = try r.read(16)
            guard last.lexicographicallyPrecedes(record) else { throw VaultError.invalid }
            last = record
            let fingerprint = "SHA256:" + (try r.read(32)).base64EncodedString().dropLast()
            members.insert(PolicyKey(id: .vault(trust.vault.hexID + "." + record.hexID), fingerprint: fingerprint))
        }
        return GroupRevision(id: id, vault: trust.vault.hexID, version: trust.version, revision: revision,
                             previous: previous, merged: merged == Envelope.zeroDigest ? nil : merged,
                             encryptedName: encrypted, members: members, deleted: deleted == 1,
                             signedBytes: data, digest: data.digest)
    }
}
