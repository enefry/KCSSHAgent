import Foundation

/// Only VaultKit constructs revisions from signed wire records. SecretAgentKit
/// persists their verified contents in the authenticated local policy.
public struct GroupSync: Sendable, Equatable {
    package let vault: String
    package let revisions: [GroupRevision]
    package let localWrites: [UUID: GroupRevision]

    package init(vault: String, revisions: [GroupRevision], localWrites: [UUID: GroupRevision]) {
        self.vault = vault
        self.revisions = revisions.sorted { $0.id.uuidString < $1.id.uuidString }
        self.localWrites = localWrites
    }
}

public struct GroupRevision: Hashable, Codable, Sendable {
    public let id: UUID
    package let vault: String
    package let version: UInt64
    public let revision: UInt64
    package let previous: Data
    package let merged: Data?
    package let encryptedName: Data
    public let members: Set<PolicyKey>
    public let deleted: Bool
    package let signedBytes: Data
    package let digest: Data

    /// A merge names the synchronized branch first, which may be either local tip.
    package func hasParent(_ parent: Self) -> Bool {
        id == parent.id && vault == parent.vault && (previous == parent.digest || merged == parent.digest)
    }

    package init(id: UUID, vault: String, version: UInt64, revision: UInt64,
                 previous: Data, merged: Data?, encryptedName: Data, members: Set<PolicyKey>,
                 deleted: Bool, signedBytes: Data, digest: Data) {
        self.id = id
        self.vault = vault
        self.version = version
        self.revision = revision
        self.previous = previous
        self.merged = merged
        self.encryptedName = encryptedName
        self.members = members
        self.deleted = deleted
        self.signedBytes = signedBytes
        self.digest = digest
    }
}

public struct PolicyKey: Hashable, Sendable, Codable {
    package let id: AuthorizationKeyID
    public let fingerprint: String

    package init(id: AuthorizationKeyID, fingerprint: String) {
        self.id = id
        self.fingerprint = fingerprint
    }

    public var storageKey: String { id.storageKey }
    public var isHardware: Bool {
        if case .secureEnclave = id { return true }
        return false
    }

    package var validFingerprint: Bool { Self.validFingerprint(fingerprint) }

    package static func validFingerprint(_ fingerprint: String) -> Bool {
        guard fingerprint.hasPrefix("SHA256:"), fingerprint.utf8.count == 50,
              let bytes = Data(base64Encoded: String(fingerprint.dropFirst(7)) + "=") else { return false }
        return bytes.count == 32 && "SHA256:" + bytes.base64EncodedString().dropLast() == fingerprint
    }
}
