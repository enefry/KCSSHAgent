import Foundation
import SecretKit
import CryptoKit
import CArgon2

public enum VaultError: LocalizedError, Equatable {
    case backup, backupPassword, rebuildIncomplete
    case signing, invalid, unsupported, conflict, locked, missing, duplicate, parameters, tooLarge, revoked, password, notTrusted, busy
    public var errorDescription: String? {
        switch self {
        case .backup: String(appLocalized: .vaultErrorBackup)
        case .backupPassword: String(appLocalized: .vaultErrorBackupPassword)
        case .rebuildIncomplete: String(appLocalized: .vaultRebuildIncomplete)
        case .signing: String(appLocalized: .vaultErrorSigning)
        case .invalid: String(appLocalized: .vaultErrorInvalid)
        case .unsupported: String(appLocalized: .vaultErrorUnsupported)
        case .conflict: String(appLocalized: .vaultErrorConflict)
        case .locked: String(appLocalized: .vaultErrorLocked)
        case .missing: String(appLocalized: .vaultErrorMissing)
        case .duplicate: String(appLocalized: .vaultErrorDuplicate)
        case .parameters: String(appLocalized: .vaultErrorParameters)
        case .tooLarge: String(appLocalized: .vaultErrorTooLarge)
        case .revoked: String(appLocalized: .vaultErrorRevoked)
        case .password: String(appLocalized: .vaultErrorPassword)
        case .notTrusted: String(appLocalized: .vaultErrorTrust)
        case .busy: String(appLocalized: .vaultErrorBusy)
        }
    }
}

extension Data {
    static func be<T: FixedWidthInteger>(_ value: T) -> Data {
        Data((0..<T.bitWidth/8).reversed().map { UInt8(truncatingIfNeeded: value >> (8 * $0)) })
    }

    var digest: Data { Data(SHA256.hash(data: self)) }
    var hexID: String { map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined() }
    var framed: Data { Data.be(UInt32(count)) + self }
    static func random16() -> Data { unsafe SymmetricKey(size: .bits128).withUnsafeBytes { unsafe Data($0) } }

    func text(limit: Int) throws -> String {
        guard count <= limit, let s = String(data: self, encoding: .utf8), !s.utf8.contains(0) else {
            throw VaultError.invalid
        }
        return s
    }
}

struct Reader {
    let input: Data
    var offset = 0
    var remaining: Int { input.count - offset }

    mutating func read(_ count: Int) throws -> Data {
        guard count >= 0, remaining >= count else { throw VaultError.invalid }
        defer { offset += count }
        return input.subdata(in: offset..<(offset + count))
    }

    mutating func number<T: FixedWidthInteger>(_ type: T.Type) throws -> T {
        try read(T.bitWidth/8).reduce(T.zero) { ($0 << 8) | T($1) }
    }
}

/// Only bytes encoded here are authenticated. Never re-encode a parsed header for verification.
struct Envelope: Sendable {
    enum Kind: UInt8, Sendable { case header = 1, key = 2, deletion = 3 }
    static let limit = 4096
    static let zeroID = Data(repeating: 0, count: 16)
    static let zeroDigest = Data(repeating: 0, count: 32)
    let kind: Kind
    let vault: Data
    let epoch: UInt64
    let id: Data
    let revision: UInt64
    let previous: Data
    let options: Data
    let header: Data
    let body: Data
    let bytes: Data

    var account: String { vault.hexID + "." + id.hexID }
    var domain: Data { Data("KCSSHAgent/v1".utf8).framed + Data([kind.rawValue]) }
    var identity: Data { domain + vault + Data.be(epoch) + id }
    var authenticatedHeader: Data { domain + header.framed }

    func derive(_ master: SymmetricKey, purpose: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: master, salt: vault,
                               info: identity + Data(purpose.utf8).framed, outputByteCount: 32)
    }

    init(_ input: Data) throws {
        guard input.count <= Self.limit else { throw VaultError.tooLarge }
        var r = Reader(input: Data(input))
        guard try r.read(4) == Data("KCSA".utf8), try r.number(UInt16.self) == 1,
              let kind = Kind(rawValue: try r.number(UInt8.self)), try r.number(UInt8.self) == 1
        else { throw VaultError.unsupported }
        self.kind = kind
        vault = try r.read(16)
        epoch = try r.number(UInt64.self)
        id = try r.read(16)
        revision = try r.number(UInt64.self)
        previous = try r.read(32)
        guard vault != Self.zeroID, epoch == 1, revision > 0,
              (revision == 1) == (previous == Self.zeroDigest),
              (kind == .header) == (id == Self.zeroID), try r.number(UInt32.self) == 0
        else { throw VaultError.invalid }
        options = try r.read(Int(r.number(UInt16.self)))
        let length = try r.number(UInt32.self)
        header = r.input.prefix(r.offset)
        body = try r.read(Int(length))
        guard r.remaining == (kind == .deletion ? 0 : 32),
              kind == .header || options.isEmpty else { throw VaultError.invalid }
        bytes = r.input
    }

    static func prefix(kind: Kind, vault: Data, id: Data, old: Envelope? = nil,
                       options: Data = Data(), size: Int) throws -> Data {
        guard size <= limit, options.count <= limit, vault.count == 16, id.count == 16,
              (old?.revision ?? 0) < UInt64.max else { throw VaultError.tooLarge }
        var result = Data("KCSA".utf8) + Data([0,1,kind.rawValue,1]) + vault
        result += Data.be(UInt64(1)) + id + Data.be((old?.revision ?? 0) + 1)
        result += old?.bytes.digest ?? zeroDigest
        result += Data.be(UInt32.zero) + Data.be(UInt16(options.count)) + options
        result += Data.be(UInt32(size))
        return result
    }

    static func sealed(_ plaintext: Data, kind: Kind, vault: Data, id: Data, key: SymmetricKey,
                       old: Envelope? = nil, options: Data = Data(), headerMaster: SymmetricKey? = nil) throws -> Envelope {
        let header = try prefix(kind: kind, vault: vault, id: id, old: old,
                                options: options, size: plaintext.count + 28)
        let aad = Data("KCSSHAgent/v1".utf8).framed + Data([kind.rawValue]) + header.framed
        guard let data = try AES.GCM.seal(plaintext, using: key, authenticating: aad).combined
        else { throw VaultError.invalid }
        if kind == .header {
            guard let headerMaster else { throw VaultError.invalid }
            let e = try Envelope(header + data + zeroDigest)
            let mac = HMAC<SHA256>.authenticationCode(for: e.authenticatedHeader + data.framed,
                                                      using: e.derive(headerMaster, purpose: "headerMAC"))
            return try Envelope(header + data + Data(mac))
        }
        return try Envelope(header + data)
    }

    func open(_ key: SymmetricKey) throws -> Data {
        try AES.GCM.open(.init(combined: body), using: key, authenticating: authenticatedHeader)
    }
}

struct VaultHeader {
    let envelope: Envelope
    static let parameters = Data([1, 0x13, 3, 4]) + Data.be(UInt32(65536))

    init(_ bytes: Data) throws {
        envelope = try Envelope(bytes)
        guard envelope.kind == .header, envelope.options.count == Self.parameters.count + 16,
              envelope.options.starts(with: Self.parameters), envelope.body.count == 60
        else { throw VaultError.unsupported }
    }

    // Strictly allowlisted Argon2id v1.3 profile, including before password verification.
    static func derive(_ password: String, salt: Data) throws -> SymmetricKey {
        guard salt.count == 16, !password.isEmpty, password.utf8.count <= 1024 else { throw VaultError.parameters }
        var passwordBytes = Data(password.utf8)
        var output = Data(count: 32)
        defer {
            passwordBytes.resetBytes(in: 0..<passwordBytes.count)
            output.resetBytes(in: 0..<output.count)
        }
        let result = unsafe output.withUnsafeMutableBytes { destination in
            unsafe passwordBytes.withUnsafeBytes { source in
                unsafe salt.withUnsafeBytes { bytes in
                    unsafe argon2id_hash_raw(3, 65536, 4, source.baseAddress, source.count,
                                              bytes.baseAddress, bytes.count, destination.baseAddress, 32)
                }
            }
        }
        guard result == ARGON2_OK.rawValue else { throw VaultError.invalid }
        return SymmetricKey(data: output)
    }

    static func create(_ master: SymmetricKey, password: String, old: Self? = nil) throws -> Self {
        guard password.count >= 12 else { throw VaultError.parameters }
        let salt = Data.random16()
        let wrapping = try derive(password, salt: salt)
        var plain = unsafe master.withUnsafeBytes { unsafe Data($0) }
        defer { plain.resetBytes(in: 0..<plain.count) }
        let sealed = try Envelope.sealed(plain, kind: .header, vault: old?.envelope.vault ?? .random16(),
                                         id: Envelope.zeroID, key: wrapping, old: old?.envelope,
                                         options: parameters + salt, headerMaster: master)
        return try Self(sealed.bytes)
    }

    /// Authenticate a newly synced password wrap even on devices that unlock via hardware.
    func verify(_ master: SymmetricKey) throws {
        guard HMAC<SHA256>.isValidAuthenticationCode(envelope.bytes.suffix(32),
            authenticating: envelope.authenticatedHeader + envelope.body.framed,
            using: envelope.derive(master, purpose: "headerMAC")) else { throw VaultError.invalid }
    }

    func unlock(_ password: String) throws -> SymmetricKey {
        let wrapping = try Self.derive(password, salt: Data(envelope.options.suffix(16)))
        guard var plain = try? envelope.open(wrapping) else { throw VaultError.password }
        defer { plain.resetBytes(in: 0..<plain.count) }
        let result = SymmetricKey(data: plain)
        try verify(result)
        return result
    }
}
