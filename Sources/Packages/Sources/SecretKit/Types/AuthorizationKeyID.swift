/// Providers supply the persistent account, never a store instance ID or a Swift type name.
package enum AuthorizationKeyID: Hashable, Sendable, Codable {
    case vault(String)
    case secureEnclave(String)

    package init?(storageKey: String) {
        if storageKey.hasPrefix("vault:") { self = .vault(String(storageKey.dropFirst(6))) }
        else if storageKey.hasPrefix("se:") { self = .secureEnclave(String(storageKey.dropFirst(3))) }
        else { return nil }
        guard isValid else { return nil }
    }

    package init(from decoder: any Decoder) throws {
        let container = try decoder.singleValueContainer()
        guard let id = Self(storageKey: try container.decode(String.self)) else {
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Invalid key reference")
        }
        self = id
    }

    package func encode(to encoder: any Encoder) throws {
        var container = encoder.singleValueContainer()
        try container.encode(storageKey)
    }

    package var isValid: Bool {
        switch self {
        case .vault(let account):
            let parts = account.split(separator: ".", omittingEmptySubsequences: false)
            return parts.count == 2 && parts.allSatisfy { !$0.isEmpty }
        case .secureEnclave(let account): return !account.isEmpty
        }
    }

    package var storageKey: String {
        switch self {
        case .vault(let account): "vault:" + account
        case .secureEnclave(let account): "se:" + account
        }
    }
}

package protocol AuthorizationKeyProviding {
    var authorizationKeyID: AuthorizationKeyID { get }
}
