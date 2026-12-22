import CryptoKit
import Foundation

/// One authenticated file, with one Argon2id derivation regardless of key count.
/// The distinct magic in the HKDF salt separates these keys from single-key KCSB files.
public struct KeyBatchBackup: Sendable {
    private static let prefix = Data("KCSM".utf8) + Data([0, 1]) + VaultHeader.parameters
    private static let headerSize = prefix.count + 16
    static let maxKeys = 1024
    private static let limit = headerSize + 28 + 4 + maxKeys * (4 + Envelope.limit)
    public let bytes: Data

    public init(bytes: Data) throws {
        guard bytes.count <= Self.limit else { throw VaultError.tooLarge }
        guard bytes.count > Self.headerSize + 28 + 4, bytes.starts(with: Self.prefix) else {
            throw VaultError.unsupported
        }
        self.bytes = Data(bytes)
    }

    public init(reading url: URL) throws {
        try self.init(bytes: KeyBackup.readFile(url, limit: Self.limit))
    }

    init(records: [SSHKeyRecord], master: SymmetricKey, password: String) throws {
        guard !records.isEmpty else { throw VaultError.invalid }
        guard records.count <= Self.maxKeys else { throw VaultError.tooLarge }
        let header = Self.prefix + Data.random16()
        let keys = try KeyBackup.Keys(password: password, header: header)
        let vault = Data.random16()
        var body = Data.be(UInt32(records.count))
        for record in records {
            try Task.checkCancellation()
            let copy = try record.rewrap(from: master, to: keys.record, vault: vault)
            body += copy.envelope.bytes.framed
        }
        guard let sealed = try AES.GCM.seal(body, using: keys.file, authenticating: header).combined else {
            throw VaultError.backup
        }
        try self.init(bytes: header + sealed)
    }

    private func open(password: String) throws -> ([SSHKeyRecord], SymmetricKey) {
        guard password.count >= 12, password.utf8.count <= 1024 else { throw VaultError.backup }
        let header = Data(bytes.prefix(Self.headerSize))
        let keys = try KeyBackup.Keys(password: password, header: header)
        try Task.checkCancellation()
        guard let body = try? AES.GCM.open(.init(combined: bytes.dropFirst(Self.headerSize)),
                                           using: keys.file, authenticating: header) else { throw VaultError.backup }
        var reader = Reader(input: body)
        let count = Int(try reader.number(UInt32.self))
        guard (1...Self.maxKeys).contains(count) else { throw VaultError.invalid }
        var records = [SSHKeyRecord]()
        var fingerprints = Set<String>()
        for _ in 0..<count {
            try Task.checkCancellation()
            let size = Int(try reader.number(UInt32.self))
            guard size <= Envelope.limit else { throw VaultError.tooLarge }
            let record = try SSHKeyRecord(reader.read(size))
            guard fingerprints.insert(record.secret.fingerprint).inserted else { throw VaultError.duplicate }
            records.append(record)
        }
        guard reader.remaining == 0 else { throw VaultError.invalid }
        return (records, keys.record)
    }

    @concurrent public func preview(password: String) async throws -> [VaultSecret] {
        let (records, key) = try open(password: password)
        return try records.map {
            try Task.checkCancellation()
            try $0.selfTest(key)
            return $0.secret
        }
    }

    func restore(password: String, master: SymmetricKey, vault: Data,
                 confirmedFingerprints: [String]) throws -> [SSHKeyRecord] {
        let (records, key) = try open(password: password)
        guard records.map({ $0.secret.fingerprint }) == confirmedFingerprints else { throw VaultError.conflict }
        return try records.map {
            try Task.checkCancellation()
            return try $0.rewrap(from: key, to: master, vault: vault)
        }
    }
}
