import CryptoKit
import Foundation
import LocalAuthentication
import Security
import SecretKit

enum Collection: String, CaseIterable, Sendable {
    case header, key, deletion, anchor, device, index, pending
    case groupSigningMetadata, groupSnapshot, groupTrust, groupDraft
    var sync: Bool {
        switch self {
        case .header, .key, .deletion, .groupSigningMetadata, .groupSnapshot: true
        case .anchor, .device, .index, .pending, .groupTrust, .groupDraft: false
        }
    }
}

protocol VaultStorage: Sendable {
    func list(_ collection: Collection) throws -> [String: Data]
    func read(_ collection: Collection, _ id: String) throws -> Data?
    func put(_ collection: Collection, _ id: String, _ value: Data, replacing: Data?) throws
    func remove(_ collection: Collection, _ id: String) throws
}

enum PrivateKeychain {
    static func query(_ service: String, sync: Bool, id: String?) throws -> [CFString: Any] {
        let group: String
        if let agent = AgentKeychain.accessGroup {
            group = agent
        } else {
            #if os(iOS)
            if let bundle = Bundle.main.bundleIdentifier, bundle.hasSuffix(".Host"),
               let own = Bundle.main.object(forInfoDictionaryKey: "KCSSHClientGroup") as? String,
               own.hasSuffix("." + bundle), !own.contains("$") {
                // Match the Mac Agent namespace. The system enforces the signed access group.
                group = String(own.dropLast(5)) + ".SecretAgent"
                return attributes(group: group, service: service, sync: sync, id: id)
            }
            #endif
            #if DEBUG
            // The standalone verifier has its own app ID on both platforms.
            // It may only open the disposable verification namespace.
            guard service.hasPrefix("verification."),
                  let id = Bundle.main.bundleIdentifier, id.hasSuffix(".SyncCheck"),
                  let own = Bundle.main.object(forInfoDictionaryKey: "SyncCheckGroup") as? String,
                  own.hasSuffix("." + id), own.count > id.count + 1 else { throw VaultError.signing }
            group = own
            #else
            throw VaultError.signing
            #endif
        }
        return attributes(group: group, service: service, sync: sync, id: id)
    }

    private static func attributes(group: String, service: String, sync: Bool, id: String?) -> [CFString: Any] {
        var q: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecUseDataProtectionKeychain: true,
            kSecAttrService: KCSSHIdentifier.base + ".v1." + service,
            kSecAttrSynchronizable: sync,
            kSecAttrAccessGroup: group
        ]
        if let id { q[kSecAttrAccount] = id }
        return q
    }
}

struct SystemVaultStorage: VaultStorage {
    private let namespace: String

    init() { namespace = "" }

    #if DEBUG
    init(verificationID: UUID) { namespace = "verification." + verificationID.uuidString + "." }
    #endif

    func list(_ collection: Collection) throws -> [String: Data] {
        let q = try PrivateKeychain.query(namespace + collection.rawValue, sync: collection.sync, id: nil)
        let rows = try PasswordItemReader.rows(matching: q)
        var items = [String: Data]()
        for row in rows {
            guard let id = row[kSecAttrAccount] as? String, let data = row[kSecValueData] as? Data,
                  items.updateValue(data, forKey: id) == nil else { throw VaultError.invalid }
        }
        return items
    }

    func read(_ collection: Collection, _ id: String) throws -> Data? {
        var q = try PrivateKeychain.query(namespace + collection.rawValue, sync: collection.sync, id: id)
        q[kSecReturnData] = true
        var result: CFTypeRef?
        let status = unsafe SecItemCopyMatching(KeychainDictionary(q), &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let value = result as? Data else { throw KeychainError(statusCode: status) }
        return value
    }

    func put(_ collection: Collection, _ id: String, _ value: Data, replacing: Data?) throws {
        var q = try PrivateKeychain.query(namespace + collection.rawValue, sync: collection.sync, id: id)
        let status: OSStatus
        if let replacing {
            guard try read(collection, id) == replacing else { throw VaultError.conflict }
            status = SecItemUpdate(KeychainDictionary(q), KeychainDictionary([kSecValueData: value]))
        } else {
            q[kSecAttrAccessible] = collection.sync ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            q[kSecValueData] = value
            status = SecItemAdd(KeychainDictionary(q), nil)
        }
        guard status == errSecSuccess else { throw KeychainError(statusCode: status) }
        guard try read(collection, id) == value else { throw VaultError.conflict }
    }

    func remove(_ collection: Collection, _ id: String) throws {
        let q = try PrivateKeychain.query(namespace + collection.rawValue, sync: collection.sync, id: id)
        let status = SecItemDelete(KeychainDictionary(q))
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError(statusCode: status) }
    }
}

public enum DeviceMode: String, Sendable, CaseIterable, Codable {
    case password, userPresence, currentBiometrics
}

struct DeviceWrap: Codable {
    private let version: Int
    let mode: DeviceMode
    private let device: Data
    private let encapsulated: Data
    private let cipher: Data
    private let check: Data

    private typealias DeviceKey = SecureEnclave.P256.KeyAgreement.PrivateKey
    private static let suite = HPKE.Ciphersuite.P256_SHA256_AES_GCM_256

    private static func info(_ header: Envelope, _ key: DeviceKey, _ mode: DeviceMode) -> Data {
        Data((KCSSHIdentifier.base + ".device.v1").utf8) + header.identity + key.publicKey.x963Representation.digest + Data(mode.rawValue.utf8)
    }

    static func create(master: SymmetricKey, header: Envelope, mode: DeviceMode,
                       context: LAContext) throws -> Data {
        guard mode != .password, SecureEnclave.isAvailable else { throw VaultError.notTrusted }
        let flags: SecAccessControlCreateFlags = mode == .userPresence ?
            [.privateKeyUsage, .userPresence] : [.privateKeyUsage, .biometryCurrentSet]
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                                  flags, nil) else { throw VaultError.notTrusted }
        let key = try DeviceKey(accessControl: access, authenticationContext: context)
        let wrapped = try seal(master: master, header: header, mode: mode, key: key)
        guard try wrapped.unlock(header: header, context: context) == master else { throw VaultError.invalid }
        return try JSONEncoder().encode(wrapped)
    }

    // Keep the HPKE operation independent of enrollment and its access-control decision.
    static func seal(master: SymmetricKey, header: Envelope, mode: DeviceMode,
                     key: SecureEnclave.P256.KeyAgreement.PrivateKey) throws -> Self {
        guard master.bitCount == 256, header.kind == .header, mode != .password else { throw VaultError.invalid }
        let info = info(header, key, mode)
        var sender = try HPKE.Sender(recipientKey: key.publicKey, ciphersuite: suite, info: info)
        var bytes = unsafe master.withUnsafeBytes { unsafe Data($0) }
        defer { bytes.resetBytes(in: 0..<bytes.count) }
        return Self(version: 1, mode: mode, device: key.dataRepresentation, encapsulated: sender.encapsulatedKey,
                    cipher: try sender.seal(bytes, authenticating: info),
                    check: Data(HMAC<SHA256>.authenticationCode(for: info, using: header.derive(master, purpose: "device-check"))))
    }

    func unlock(header: Envelope, context: LAContext) throws -> SymmetricKey {
        guard version == 1, mode != .password, header.kind == .header,
              cipher.count == 48, check.count == 32 else { throw VaultError.unsupported }
        let key = try DeviceKey(dataRepresentation: device, authenticationContext: context)
        let info = Self.info(header, key, mode)
        var recipient = try HPKE.Recipient(privateKey: key, ciphersuite: Self.suite, info: info, encapsulatedKey: encapsulated)
        var plain = try recipient.open(cipher, authenticating: info)
        defer { plain.resetBytes(in: 0..<plain.count) }
        let master = SymmetricKey(data: plain)
        guard HMAC<SHA256>.isValidAuthenticationCode(check, authenticating: info,
              using: header.derive(master, purpose: "device-check")) else { throw VaultError.invalid }
        return master
    }
}
