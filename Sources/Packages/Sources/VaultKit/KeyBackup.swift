import CryptoKit
import Foundation

/// One encrypted, portable key. Never serialize the source vault header, its master
/// key, device enrollment, authorization state, or the original record identifier.
public struct KeyBackup: Sendable {
    private static let prefix = Data("KCSB".utf8) + Data([0, 1]) + VaultHeader.parameters
    private static let headerSize = prefix.count + 16
    private static let limit = headerSize + 28 + Envelope.limit
    public let bytes: Data

    public init(bytes: Data) throws {
        guard bytes.count <= Self.limit else { throw VaultError.tooLarge }
        guard bytes.count > Self.headerSize + 28, bytes.starts(with: Self.prefix) else {
            throw VaultError.unsupported
        }
        self.bytes = Data(bytes)
    }

    public init(reading url: URL) throws {
        try self.init(bytes: Self.readFile(url, limit: Self.limit))
    }

    static func readFile(_ url: URL, limit: Int) throws -> Data {
        let info = try url.resourceValues(forKeys: [.fileSizeKey, .isRegularFileKey, .isSymbolicLinkKey])
        guard info.isRegularFile == true, info.isSymbolicLink != true, let size = info.fileSize,
              size > 0, size <= limit else { throw VaultError.backup }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        guard let data = try file.read(upToCount: limit + 1), data.count == size,
              try file.read(upToCount: 1)?.isEmpty != false else { throw VaultError.backup }
        return data
    }

    struct Keys {
        let record: SymmetricKey
        let file: SymmetricKey

        init(password: String, header: Data) throws {
            guard password.count >= 12, password.utf8.count <= 1024 else { throw VaultError.backupPassword }
            let input = try VaultHeader.derive(password, salt: Data(header.suffix(16)))
            func derive(_ label: String) -> SymmetricKey {
                HKDF<SHA256>.deriveKey(inputKeyMaterial: input, salt: header,
                                      info: Data("KCSSHAgent/backup/v1/\(label)".utf8), outputByteCount: 32)
            }
            record = derive("record")
            file = derive("file")
        }
    }

    init(record: SSHKeyRecord, master: SymmetricKey, password: String) throws {
        let header = Self.prefix + Data.random16()
        let keys = try Keys(password: password, header: header)
        try Task.checkCancellation()
        let copy = try record.rewrap(from: master, to: keys.record, vault: .random16())
        guard let sealed = try AES.GCM.seal(copy.envelope.bytes, using: keys.file, authenticating: header).combined else {
            throw VaultError.backup
        }
        try self.init(bytes: header + sealed)
    }

    /// Offline verification needs only this file and its own password. No vault write or enrollment.
    @concurrent public func verifiedFingerprint(password: String) async throws -> String {
        let (record, recordKey) = try open(password: password)
        try record.selfTest(recordKey)
        try Task.checkCancellation()
        return record.secret.fingerprint
    }

    func restore(password: String, master: SymmetricKey, vault: Data) throws -> SSHKeyRecord {
        let (record, recordKey) = try open(password: password)
        return try record.rewrap(from: recordKey, to: master, vault: vault)
    }

    private func open(password: String) throws -> (SSHKeyRecord, SymmetricKey) {
        let header = Data(bytes.prefix(Self.headerSize))
        let keys = try Keys(password: password, header: header)
        try Task.checkCancellation()
        guard let data = try? AES.GCM.open(.init(combined: bytes.dropFirst(Self.headerSize)),
                                           using: keys.file, authenticating: header) else { throw VaultError.backup }
        return (try SSHKeyRecord(data), keys.record)
    }
}
