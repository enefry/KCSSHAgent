import Foundation
import CryptoKit
import Security
import LocalAuthentication
import SecretKit

func tr(_ key: String) -> String {
    String(appLocalized: LocalizedStringResource(String.LocalizationValue(stringLiteral: key), bundle: .module))
}

enum ClientError: String, LocalizedError {
    case invalid = "Check the host, port and username."
    case storage = "Keychain unavailable"
    case hostChanged = "Host key changed. Verify the server before resetting trust."
    case unavailable = "Select an available key or enter a password."
    case jumpMissing = "No unique matching jump server. Check the name, user and port."
    case jumpLoop = "Cyclic or too long jump chain."
    case proxyUnsupported = "Unsupported proxy. Use ProxyJump or ssh -W %h:%p."
    case proxyUnavailable = "Proxy settings unavailable. Direct connection blocked."
    case forwarding = "Jump server could not open the forwarding channel."
    case network = "Connection failed"
    case ssh = "SSH handshake failed"
    case login = "Authentication failed"
    case terminal = "Could not open shell"
    case biometric = "Biometrics unavailable. Enter the SSH password manually."
    case agent = "KCSSH Agent unavailable"
    case agentRefused = "KCSSH Agent declined signing. Check Recent Activity and authorization rules."
    case invalidSignature = "Invalid local SSH signature."
    case agentNotListening = "Cannot reach KCSSH Agent. Quit KCSSH from the menu bar, then reopen it."
    case conflict = "Server changed. Reload before editing."
    var errorDescription: String? { tr(rawValue) }
}

func fingerprint(_ data: Data) -> String {
    "SHA256:" + Data(SHA256.hash(data: data)).base64EncodedString().replacingOccurrences(of: "=", with: "")
}

struct Identity: Identifiable, Hashable, Sendable {
    let name: String
    let blob: Data
    var id: String { fingerprint(blob) }
}

struct Server: Identifiable, Codable, Equatable, Sendable {
    enum Authentication: String, Codable { case key, password }
    var id = UUID()
    var name = ""
    var host = ""
    var port = 22
    var user = ""
    var authentication = Authentication.key
    var key: String?
    var jumpID: UUID?
    // Raw commands stay on this Mac. A synced marker prevents other devices from silently dialing directly.
    var localProxyDigest: String?
    // Rotate only on address/account changes. Legacy records keep their original IDs.
    fileprivate(set) var credentialGeneration: UUID?
    // Password changes must invalidate stale forms without changing device key selections.
    fileprivate(set) var passwordGeneration: UUID?
    var title: String { name.isEmpty ? host : name }
    var address: String { "\(user)@\(host.contains(":") ? "[\(host)]" : host):\(port)" }
    // Length-independent separation. A changed endpoint must never inherit a password.
    var endpoint: String { "\(host.lowercased())\u{0}\(port)" }
    var trustID: String { fingerprint(Data(endpoint.utf8)) }
    var credentialID: String { fingerprint(Data("\(credentialGeneration ?? id)\u{0}\(endpoint)\u{0}\(user)".utf8)) }
    var passwordID: String {
        guard let passwordGeneration else { return credentialID }
        return fingerprint(Data("\(credentialID)\u{0}\(passwordGeneration)".utf8))
    }
    func chosenKey(local: String?) -> String? { local ?? key }

    static func normalizeHost(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
            let inner = String(trimmed.dropFirst().dropLast())
            if inner.contains(":") { return inner }
        }
        return trimmed
    }

    func checked() throws -> Server {
        let colons = host.filter { $0 == ":" }.count
        guard (1...65535).contains(port), !host.isEmpty, !user.isEmpty, host.utf8.count <= 253,
              !host.contains(where: \.isWhitespace), user.utf8.count <= 255, name.utf8.count <= 255,
              [host, user, name].allSatisfy({ $0.rangeOfCharacter(from: .controlCharacters) == nil }),
              !host.contains("/"), !host.contains("@"),
              !host.contains("["), !host.contains("]"), colons != 1 else { throw ClientError.invalid }
        return self
    }
}

// Keep the original Host service names on macOS and iOS so existing records stay visible.
// A separate, device-only namespace holds local overrides and each endpoint's trust.
enum ClientItem: String, Sendable {
    case server, password, trust, overrideKey, openSSH
    var sync: Bool { self == .server || self == .password }
}

protocol ClientRecords: Sendable {
    func read(_ item: ClientItem, _ id: String) throws -> Data?
    func put(_ item: ClientItem, _ id: String, _ data: Data?) throws
    func serverIDs() throws -> [String]
    func hasPassword(_ server: Server) throws -> Bool
}

private struct KeychainRecords: ClientRecords {
    private let group: String
    init() {
        group = Bundle.main.object(forInfoDictionaryKey: "KCSSHClientGroup") as? String ?? ""
    }
    private func query(_ item: ClientItem, _ account: String? = nil) throws -> [CFString: Any] {
        guard let identifier = Bundle.main.bundleIdentifier else { throw ClientError.storage }
        #if os(macOS)
        guard identifier.hasSuffix(".SecretAgent") else { throw ClientError.storage }
        let bundle = String(identifier.dropLast(".SecretAgent".count)) + ".Host"
        #else
        let bundle = identifier
        #endif
        guard bundle.hasSuffix(".Host"),
              group.hasSuffix("." + bundle), !group.contains("$") else { throw ClientError.storage }
        var q: [CFString: Any] = [kSecClass: kSecClassGenericPassword, kSecAttrAccessGroup: group,
            kSecUseDataProtectionKeychain: true, kSecAttrSynchronizable: item.sync,
            kSecAttrService: bundle + ".terminal.v1." + item.rawValue]
        if let account { q[kSecAttrAccount] = account }
        return q
    }

    func read(_ item: ClientItem, _ id: String) throws -> Data? {
        var q = try query(item, id)
        q[kSecReturnData] = true
        var result: CFTypeRef?
        let status = unsafe SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw ClientError.storage }
        return data
    }

    func put(_ item: ClientItem, _ id: String, _ data: Data?) throws {
        let q = try query(item, id)
        guard let data else {
            let status = SecItemDelete(q as CFDictionary)
            guard status == errSecSuccess || status == errSecItemNotFound else { throw ClientError.storage }
            return
        }
        var add = q
        add[kSecValueData] = data
        add[kSecAttrAccessible] = item.sync ? kSecAttrAccessibleWhenUnlocked : kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        var status = SecItemAdd(add as CFDictionary, nil)
        if status == errSecDuplicateItem {
            // Password accounts are single-version. A failed create must never
            // overwrite an existing value and then remove it during rollback.
            if item == .password { throw ClientError.conflict }
            if item == .trust {
                guard try read(item, id) == data else { throw ClientError.hostChanged }
                return
            }
            status = SecItemUpdate(q as CFDictionary, [kSecValueData: data] as CFDictionary)
        }
        guard status == errSecSuccess else { throw ClientError.storage }
    }

    func serverIDs() throws -> [String] {
        var q = try query(.server)
        q[kSecMatchLimit] = kSecMatchLimitAll
        q[kSecReturnAttributes] = true
        var result: CFTypeRef?
        let status = unsafe SecItemCopyMatching(q as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let rows = result as? [[CFString: Any]] else { throw ClientError.storage }
        return try rows.map { row -> String in
            guard let id = row[kSecAttrAccount] as? String else { throw ClientError.storage }
            return id
        }
    }

    func hasPassword(_ server: Server) throws -> Bool {
        var q = try query(.password, server.passwordID)
        q[kSecReturnAttributes] = true
        var attributes: CFTypeRef?
        let status = unsafe SecItemCopyMatching(q as CFDictionary, &attributes)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw ClientError.storage }
        return status == errSecSuccess
    }
}

struct ClientStore: Sendable {
    private let records: any ClientRecords

    init(records: any ClientRecords = KeychainRecords()) { self.records = records }

    private func decode(_ bytes: Data, id: String) throws -> Server {
        let result = try JSONDecoder().decode(Server.self, from: bytes).checked()
        guard result.id.uuidString == id else { throw ClientError.storage }
        return result
    }

    func requireCurrent(_ server: Server) throws {
        let id = server.id.uuidString
        guard let bytes = try records.read(.server, id), try decode(bytes, id: id) == server
        else { throw ClientError.conflict }
    }

    func servers() throws -> [Server] {
        try records.serverIDs().compactMap { id -> Server? in
            guard let bytes = try records.read(.server, id) else { return nil }
            // A damaged or newer record must not hide every other server.
            return try? decode(bytes, id: id)
        }.sorted { $0.title.localizedStandardCompare($1.title) == .orderedAscending }
    }

    func local(_ server: Server) throws -> String? {
        try records.read(.overrideKey, server.credentialID).map { String(decoding: $0, as: UTF8.self) }
    }

    func save(_ server: Server, original: Server?, localKey: String?, password: String?, forget: Bool) throws {
        var updated = try server.checked()
        if updated.jumpID == updated.id { throw ClientError.jumpLoop }
        if let original {
            guard original.id == updated.id else { throw ClientError.conflict }
            if original.credentialID != updated.credentialID { updated.credentialGeneration = UUID() }
            if forget || password?.isEmpty == false { updated.passwordGeneration = UUID() }
        }
        #if os(macOS)
        var change = OptionsChange.keep
        #else
        let change = OptionsChange.keep
        #endif
        if updated.jumpID != nil && updated.jumpID != original?.jumpID {
            updated.localProxyDigest = nil
            #if os(macOS)
            if let original {
                var options = try openSSHOptions(for: original)
                if options.hasProxy {
                    options.proxyCommand = ""
                    options.proxyJump = ""
                    change = .replace(try options.encoded())
                }
            }
            #endif
        }
        try commit(original: original, updated: updated, localKey: localKey, password: password, openSSH: change)
    }

    func delete(_ server: Server) throws {
        try commit(original: server, updated: nil, localKey: nil, password: nil, openSSH: .replace(nil))
    }

    private enum OptionsChange { case keep, replace(Data?) }

    // Keychain has no multi-item transaction. Keep the only destructive password
    // operation last, so recovery never needs to read an existing password.
    private func commit(original: Server?, updated: Server?, localKey: String?, password: String?,
                        openSSH: OptionsChange = .keep) throws {
        guard let id = (original ?? updated)?.id.uuidString else { throw ClientError.invalid }
        let before = try records.read(.server, id)
        guard try before.map({ try decode($0, id: id) }) == original else { throw ClientError.conflict }
        var undo: [() throws -> Void] = []
        func change(_ item: ClientItem, _ account: String, from previous: Data?, to next: Data?) throws {
            guard previous != next else { return }
            try records.put(item, account, next)
            undo.append {
                guard try records.read(item, account) == next else { throw ClientError.conflict }
                try records.put(item, account, previous)
            }
        }
        do {
            #if os(macOS)
            if case .replace(let openSSH) = openSSH {
                try change(.openSSH, id, from: records.read(.openSSH, id), to: openSSH)
            }
            #endif
            if let updated {
                let account = updated.credentialID
                try change(.overrideKey, account, from: records.read(.overrideKey, account),
                           to: localKey.map { Data($0.utf8) })
            }
            if let account = original?.credentialID, account != updated?.credentialID {
                try change(.overrideKey, account, from: records.read(.overrideKey, account), to: nil)
            }
            // Stage a fresh password before publishing its reference. The two
            // records may reach another device in either order.
            if let updated, let password, !password.isEmpty {
                guard updated.passwordID != original?.passwordID else { throw ClientError.conflict }
                try records.put(.password, updated.passwordID, Data(password.utf8))
                undo.append { try records.put(.password, updated.passwordID, nil) }
            }
            guard try records.read(.server, id) == before else { throw ClientError.conflict }
            if original != updated {
                try change(.server, id, from: before, to: updated.map { try JSONEncoder().encode($0) })
            }
            if let account = original?.passwordID, account != updated?.passwordID {
                try records.put(.password, account, nil)
            }
        } catch {
            var rollbackFailed = false
            for restore in undo.reversed() {
                do { try restore() } catch { rollbackFailed = true }
            }
            if rollbackFailed { throw ClientError.conflict }
            throw error
        }
    }

    func hasPassword(_ server: Server) throws -> Bool {
        try records.hasPassword(server)
    }

    // Only cancellation may cross into a running evaluation to invalidate it.
    private final class Evaluation: @unchecked Sendable {
        let context = LAContext()
    }

    func password(_ server: Server, hostKey: Data) async throws -> Data {
        try Task.checkCancellation()
        let evaluation = Evaluation()
        let context = evaluation.context
        defer { context.invalidate() }
        context.localizedFallbackTitle = ""
        context.touchIDAuthenticationAllowableReuseDuration = 0
        let policy = LAPolicy.deviceOwnerAuthenticationWithBiometrics
        guard unsafe context.canEvaluatePolicy(policy, error: nil) else { throw ClientError.biometric }
        let accepted = try await withTaskCancellationHandler {
            try await context.evaluatePolicy(policy, localizedReason: tr("Connect") + " · " + server.address)
        } onCancel: {
            evaluation.context.invalidate()
        }
        guard accepted else { throw ClientError.biometric }
        try Task.checkCancellation()
        try requireCurrent(server)
        guard try trusted(server, key: hostKey),
              let bytes = try records.read(.password, server.passwordID) else { throw ClientError.conflict }
        return bytes
    }

    func trusted(_ server: Server, key: Data) throws -> Bool {
        guard let previous = try records.read(.trust, server.trustID) else { return false }
        guard previous == key else { throw ClientError.hostChanged }
        return true
    }
    func trust(_ server: Server, key: Data?) throws { try records.put(.trust, server.trustID, key) }
}

#if os(macOS)
extension ClientStore {
    func openSSHOptions(for server: Server) throws -> OpenSSHOptions {
        try requireCurrent(server)
        guard let data = try records.read(.openSSH, server.id.uuidString) else { return OpenSSHOptions() }
        return try JSONDecoder().decode(OpenSSHOptions.self, from: data)
    }

    @discardableResult
    func saveOpenSSHOptions(_ options: OpenSSHOptions, for server: Server, jumpID: UUID?) throws -> Server {
        try requireCurrent(server)
        guard options.invalidField == nil else { throw ClientError.invalid }
        let data = try options.encoded()
        guard jumpID == nil || !options.hasProxy else { throw ClientError.proxyUnavailable }
        guard jumpID != server.id else { throw ClientError.jumpLoop }
        var updated = server
        updated.jumpID = jumpID
        updated.localProxyDigest = options.proxyDigest
        try commit(original: server, updated: updated, localKey: local(server), password: nil, openSSH: .replace(data))
        return updated
    }
}
#endif
