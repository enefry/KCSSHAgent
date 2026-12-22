import CryptoKit
import Foundation
import SecretKit
import SSHProtocolKit

public struct AuthorizationScope: Codable, Hashable, Sendable {
    public let identity: [String]
    public let executableChain: [String]
    public let keyID: String
    public let fingerprint: String
    public let operation: String
    // Scope equality and storage must not depend on the language of the UI.
    private static let unverifiedTarget = "ssh.unverified"
    private static let unknownTarget = "signing.unknown"

    public var operationTitle: String {
        switch operation {
        case Self.unverifiedTarget: String(appLocalized: .targetUnverified)
        case Self.unknownTarget: String(appLocalized: .targetUnknown)
        default: operation
        }
    }

    public let restriction: Restriction?
    public var reusable: Bool { restriction == nil }

    /// Keep the diagnostic local and omit directories, arguments and unsafe display characters.
    public var restrictionReason: String? {
        guard let restriction else { return nil }
        guard restriction == .unverifiedCode, let index = identity.firstIndex(of: ""),
              executableChain.indices.contains(index), executableChain[index].hasPrefix("/") else {
            return restriction.reason
        }
        let name = URL(filePath: executableChain[index]).lastPathComponent
        guard !name.isEmpty, name.count <= 48,
              name.unicodeScalars.allSatisfy({ CharacterSet.alphanumerics.contains($0) || "._- ".unicodeScalars.contains($0) })
        else { return restriction.reason }
        return String(appLocalized: .restrictionProcess(name: name))
    }

    public enum Restriction: Hashable, Codable, Sendable {
        case unknownPurpose, unverifiedCode, noApplication, unexpectedTool
        case target(SigningRequestTarget.Limitation)

        public var reason: String {
            switch self {
            case .unknownPurpose: String(appLocalized: .restrictionUnknown)
            case .unverifiedCode: String(appLocalized: .restrictionUnverified)
            case .noApplication: String(appLocalized: .restrictionApp)
            case .unexpectedTool: String(appLocalized: .restrictionTool)
            case .target(.unbound): String(appLocalized: .restrictionUnbound)
            case .target(.forwarded): String(appLocalized: .restrictionForwarded)
            case .target(.invalidBinding): String(appLocalized: .restrictionBinding)
            case .target(.unsupportedHostKey): String(appLocalized: .restrictionUnsupportedHostKey)
            case .target(.certificate): String(appLocalized: .restrictionCertificate)
            case .target(.mismatchedKey): String(appLocalized: .restrictionMismatch)
            case .target(.boundFileSignature): String(appLocalized: .restrictionFile)
            }
        }
    }

    init(application: SigningIdentity, key: PolicyKey, target: PolicyTarget) {
        identity = [application.authority + ":" + application.identifier]
        executableChain = []
        keyID = key.id.storageKey
        fingerprint = key.fingerprint
        restriction = nil
        switch target {
        case .login(let user, let host): operation = "SSH \(user) @ \(host)"
        case .signature(let namespace): operation = "SSHSIG · " + namespace
        }
    }

    public init(_ request: SignatureRequest) {
        let chain = request.provenance.chain
        identity = chain.map { $0.validSignature ? ($0.signingIdentity ?? "") : "" }
        executableChain = chain.map(\.path)
        keyID = (request.secret.base as? any AuthorizationKeyProviding)?.authorizationKeyID.storageKey
            ?? String(describing: request.secret.id.base)
        fingerprint = OpenSSHPublicKeyWriter().openSSHSHA256Fingerprint(secret: request.secret)
        let tool: String
        let limitation: SigningRequestTarget.Limitation?
        switch request.target {
        case .connection(let info):
            tool = "/usr/bin/ssh"
            limitation = info.limitation
            let digest = Data(SHA256.hash(data: info.hostKey)).base64EncodedString().replacingOccurrences(of: "=", with: "")
            operation = info.verified ? "SSH \(info.username) @ SHA256:\(digest)" : Self.unverifiedTarget
        case .signature(let info):
            tool = "/usr/bin/ssh-keygen"
            limitation = info.limitation
            operation = "SSHSIG · " + info.namespace
        case nil:
            operation = Self.unknownTarget
            restriction = .unknownPurpose
            return
        }
        if let limitation { restriction = .target(limitation) }
        else if !request.provenance.intact || identity.contains("") { restriction = .unverifiedCode }
        else if chain.last?.appName == nil { restriction = .noApplication }
        else if case .connection = request.target, request.provenance.isLocalTerminal { restriction = nil }
        else if chain.first?.path != tool || chain.first?.signingIdentity?.hasPrefix("apple:") != true {
            restriction = .unexpectedTool
        } else { restriction = nil }
    }
}

public enum NoticeMode: String, Codable, CaseIterable, Sendable {
    case every, first, summary, silent
}

public struct AuthorizationRule: Hashable, Identifiable, Sendable {
    private let selection: PolicyScope?
    // Independent verified references for navigating to existing authorizations.
    // Neither one alone permits creating a rule from a request.
    public let application: SigningIdentity?
    public let managementKey: PolicyKey?
    public var id: AuthorizationScope {
        guard let application, case .exact(let key, let target) = selection else { return scope }
        return AuthorizationScope(application: application, key: key, target: target)
    }
    public var applicationRule: ApplicationRule? {
        guard let application, let selection, let decision = PolicyDecision(rawValue: denied ? -1 : minutes),
              Self.durations.contains(minutes) else { return nil }
        return ApplicationRule(application: application, scope: selection, decision: decision, notices: notices,
                               labels: .init(app: app, key: key))
    }

    init?(displaying rule: ApplicationRule) {
        guard case .exact(let reference, let target) = rule.scope else { return nil }
        application = rule.application
        managementKey = reference
        selection = rule.scope
        app = rule.labels?.app ?? rule.application.identifier
        key = rule.labels?.key ?? reference.id.storageKey
        scope = AuthorizationScope(application: rule.application, key: reference, target: target)
        minutes = max(0, rule.decision.rawValue)
        denied = rule.decision == .deny
        notices = rule.notices
    }
    public let scope: AuthorizationScope
    public let app: String
    public let key: String
    public var minutes: Int
    public var denied: Bool
    public var notices: NoticeMode
    public static let durations = PolicyDecision.allCases.filter { $0 != .deny }.map(\.rawValue)

    public init(_ request: SignatureRequest) {
        self.init(request, item: PolicyRequest(request))
    }

    init(_ request: SignatureRequest, item: PolicyRequest) {
        application = item.application
        managementKey = item.key
        if let key = item.key, let target = item.target { selection = .exact(key, target) }
        else { selection = nil }
        scope = AuthorizationScope(request)
        app = request.provenance.origin.displayName
        key = request.secret.name
        denied = false
        minutes = 0
        notices = .summary
    }

    public var canSave: Bool { scope.reusable && applicationRule != nil }
}

enum PolicyFailure: LocalizedError {
    case invalid, unavailable, denied, stale, missing, version, locked
    case keychain(OSStatus)

    var errorDescription: String? {
        switch self {
        case .missing: String(appLocalized: .policyMissing)
        case .version: String(appLocalized: .policyVersion)
        case .locked: String(appLocalized: .policyLocked)
        case .unavailable: String(appLocalized: .policyUnavailable)
        case .keychain(let status): String(appLocalized: .policyKeychain(status: status))
        case .denied: String(appLocalized: .policyRefused)
        case .stale: String(appLocalized: .policyStale)
        case .invalid: String(appLocalized: .policyInvalid)
        }
    }
}

protocol PolicyStorage {
    func read() throws -> Data?
    func commit(_ data: Data, replacing: Data?) throws
    func load(_ id: UUID) throws -> Data
    func stage(_ data: Data, id: UUID) throws
    func discard(_ id: UUID)
}

struct PolicyFiles: PolicyStorage {
    private let directory: URL
    private let service: String

    init() {
        directory = URL.homeDirectory.appending(path: "Library/Application Support/KCSSHAgent/Rules")
        service = KCSSHIdentifier.base + ".policy.v2"
    }

    #if DEBUG
    init(verificationID: UUID) {
        directory = URL.temporaryDirectory.appending(path: "KCSSHPolicy-" + verificationID.uuidString)
        service = KCSSHIdentifier.base + ".policy.verification." + verificationID.uuidString
    }

    func removeVerificationData(_ id: UUID) throws {
        guard service == KCSSHIdentifier.base + ".policy.verification." + id.uuidString,
              directory.lastPathComponent == "KCSSHPolicy-" + id.uuidString else { throw PolicyFailure.invalid }
        let status = SecItemDelete(KeychainDictionary(try query()))
        guard status == errSecSuccess || status == errSecItemNotFound, try read() == nil else {
            throw PolicyFailure.unavailable
        }
        if FileManager.default.fileExists(atPath: directory.path) {
            try FileManager.default.removeItem(at: directory)
        }
    }
    #endif

    private func query() throws -> [CFString: Any] {
        guard let group = AgentKeychain.accessGroup else { throw PolicyFailure.unavailable }
        return [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service,
            kSecAttrAccount: "active", kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false, kSecAttrAccessGroup: group
        ]
    }

    func read() throws -> Data? {
        var q = try query()
        q[kSecReturnData] = true
        var result: CFTypeRef?
        let status = unsafe SecItemCopyMatching(KeychainDictionary(q), &result)
        if status == errSecItemNotFound { return nil }
        if status == errSecInteractionNotAllowed { throw PolicyFailure.locked }
        guard status == errSecSuccess else { throw PolicyFailure.keychain(status) }
        guard let bytes = result as? Data else { throw PolicyFailure.invalid }
        return bytes
    }

    func commit(_ data: Data, replacing: Data?) throws {
        var q = try query()
        guard try read() == replacing else { throw PolicyFailure.stale }
        let status: OSStatus
        if replacing == nil {
            q[kSecAttrAccessible] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            q[kSecValueData] = data
            status = SecItemAdd(KeychainDictionary(q), nil)
        } else {
            status = SecItemUpdate(KeychainDictionary(q), KeychainDictionary([kSecValueData: data]))
        }
        if status == errSecInteractionNotAllowed { throw PolicyFailure.locked }
        guard status == errSecSuccess else { throw PolicyFailure.keychain(status) }
        guard try read() == data else { throw PolicyFailure.stale }
    }

    func load(_ id: UUID) throws -> Data {
        let file = directory.appending(path: id.uuidString)
        let values = try file.resourceValues(forKeys: [.isSymbolicLinkKey, .fileSizeKey])
        guard values.isSymbolicLink == false, let size = values.fileSize, size < 1_048_576 else { throw PolicyFailure.invalid }
        return try Data(contentsOf: file)
    }

    func stage(_ data: Data, id: UUID) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let file = directory.appending(path: id.uuidString)
        try data.write(to: file, options: .withoutOverwriting)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    func discard(_ id: UUID) {
        try? FileManager.default.removeItem(at: directory.appending(path: id.uuidString))
    }
}

/// Keychain is the commit point. Never choose a policy based on a file's timestamp.
struct AuthorizationStore {
    struct Anchor: Codable {
        let version: UInt8
        let installation: UUID
        let revision: UInt64
        let file: UUID
        let key: Data
        let digest: Data
        var aad: Data { Data("policy/\(version)/\(installation)/\(revision)/\(file)".utf8) }
    }
    let storage: any PolicyStorage

    func load() throws -> (Data, PolicySnapshot) {
        guard let data = try storage.read() else { throw PolicyFailure.missing }
        let anchor = try JSONDecoder().decode(Anchor.self, from: data)
        guard anchor.version == 2 else { throw PolicyFailure.version }
        guard anchor.revision > 0, let bytes = try? storage.load(anchor.file) else { throw PolicyFailure.invalid }
        guard anchor.key.count == 32, Data(SHA256.hash(data: bytes)) == anchor.digest else { throw PolicyFailure.invalid }
        let plain = try AES.GCM.open(.init(combined: bytes), using: SymmetricKey(data: anchor.key), authenticating: anchor.aad)
        let snapshot = try JSONDecoder().decode(PolicySnapshot.self, from: plain)
        try snapshot.validate()
        return (data, snapshot)
    }

    func save(_ snapshot: PolicySnapshot, replacing data: Data?, reset: Bool = false) throws -> Data {
        try snapshot.validate()
        guard try storage.read() == data else { throw PolicyFailure.stale }
        if data != nil && !reset { guard try load().0 == data else { throw PolicyFailure.stale } }
        let prior = reset ? nil : try data.map { try JSONDecoder().decode(Anchor.self, from: $0) }
        guard (prior?.revision ?? 0) < UInt64.max else { throw PolicyFailure.invalid }
        let file = UUID()
        let secret = SymmetricKey(size: .bits256)
        let bytes = unsafe secret.withUnsafeBytes { unsafe Data($0) }
        let next = Anchor(version: 2, installation: prior?.installation ?? UUID(), revision: (prior?.revision ?? 0) + 1,
                          file: file, key: bytes, digest: Data())
        let plain = try JSONEncoder().encode(snapshot)
        guard let cipher = try AES.GCM.seal(plain, using: secret, authenticating: next.aad).combined else {
            throw PolicyFailure.invalid
        }
        guard cipher.count < 1_048_576 else { throw PolicyFailure.invalid }
        // Before attempting the anchor update this file cannot be active.
        // An ambiguous commit failure, however, may already have made it live.
        var attemptedCommit = false
        defer { if !attemptedCommit { storage.discard(file) } }
        try storage.stage(cipher, id: file)
        let staged = try storage.load(file)
        guard try AES.GCM.open(.init(combined: staged), using: secret, authenticating: next.aad) == plain else {
            throw PolicyFailure.invalid
        }
        let final = Anchor(version: 2, installation: next.installation, revision: next.revision, file: file,
                           key: bytes, digest: Data(SHA256.hash(data: staged)))
        let encoded = try JSONEncoder().encode(final)
        attemptedCommit = true
        do { try storage.commit(encoded, replacing: data) }
        catch {
            // The write may have completed before its acknowledgement failed.
            // Only the exact new anchor and authenticated file prove success.
            guard let observed = try? load(), observed.0 == encoded, observed.1 == snapshot else {
                if (try? storage.read()) == data, data != nil { storage.discard(file) }
                throw error
            }
        }
        if let prior { storage.discard(prior.file) }
        return encoded
    }
}
