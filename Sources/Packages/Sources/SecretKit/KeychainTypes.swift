import Foundation
import Security

/// Host and Agent share the product name, but access rights are still determined
/// by the entitlements of the process issuing a Keychain query.
package enum KCSSHIdentifier {
    package static let base = base(for: Bundle.main.bundleIdentifier ?? "KCSSH")

    static func base(for bundleID: String) -> String {
        for suffix in [".Host", ".SecretAgent"] where bundleID.hasSuffix(suffix) {
            return String(bundleID.dropLast(suffix.count))
        }
        return bundleID
    }
}

/// The Agent's own signed app identifier, never the shared group used by the Host.
public enum AgentKeychain {
    public static let accessGroup: String? = {
        #if os(macOS)
        guard let bundle = Bundle.main.bundleIdentifier, bundle.hasSuffix(".SecretAgent"),
              let task = SecTaskCreateFromSelf(nil),
              let group = SecTaskCopyValueForEntitlement(task, "com.apple.application-identifier" as CFString, nil) as? String,
              group.hasSuffix("." + bundle), group.count > bundle.count + 1 else { return nil }
        return group
        #else
        return nil // The production SSH Agent only exists on macOS.
        #endif
    }()
}

/// SecItemCopyMatching cannot return the data for all matching password items in a
/// single query. Keep the service, access group and sync domain on every lookup.
package enum PasswordItemReader {
    package static func rows(matching query: [CFString: Any]) throws -> [[CFString: Any]] {
        try rows(matching: query) { attributes in
            var result: CFTypeRef?
            let status = unsafe SecItemCopyMatching(KeychainDictionary(attributes), &result)
            if status == errSecItemNotFound { return nil }
            guard status == errSecSuccess, let result else { throw KeychainError(statusCode: status) }
            return result
        }
    }

    static func rows(matching query: [CFString: Any],
                     copy: ([CFString: Any]) throws -> Any?) throws -> [[CFString: Any]] {
        var list = query
        list[kSecMatchLimit] = kSecMatchLimitAll
        list[kSecReturnAttributes] = true
        list[kSecReturnData] = nil
        guard let result = try copy(list) else { return [] }
        guard let rows = result as? [[CFString: Any]] else { throw KeychainError(statusCode: errSecDecode) }
        return try rows.map { row in
            guard let id = row[kSecAttrAccount] as? String else { throw KeychainError(statusCode: errSecDecode) }
            var item = query
            item[kSecMatchLimit] = kSecMatchLimitOne
            item[kSecReturnAttributes] = true
            item[kSecReturnData] = true
            item[kSecAttrAccount] = id
            if let group = row[kSecAttrAccessGroup] as? String {
                if let expected = query[kSecAttrAccessGroup] as? String, expected != group {
                    throw KeychainError(statusCode: errSecDecode)
                }
                item[kSecAttrAccessGroup] = group
            }
            // A record disappearing mid-scan must not make an existing vault look empty.
            guard let value = try copy(item) as? [CFString: Any],
                  value[kSecAttrAccount] as? String == id, value[kSecValueData] is Data
            else { throw KeychainError(statusCode: errSecDecode) }
            return value
        }
    }
}

public typealias SecurityError = Unmanaged<CFError>

/// Wraps a Swift dictionary in a CFDictionary.
/// - Parameter dictionary: The Swift dictionary to wrap.
/// - Returns: A CFDictionary containing the keys and values.
public func KeychainDictionary(_ dictionary: [CFString: Any]) -> CFDictionary {
    dictionary as CFDictionary
}

public extension CFError {

    /// The CFError returned when a verification operation fails.
    static let verifyError = CFErrorCreate(nil, NSOSStatusErrorDomain as CFErrorDomain, CFIndex(errSecVerifyFailed), nil)!

    /// Equality operation that only considers domain and code.
    static func ~=(lhs: CFError, rhs: CFError) -> Bool {
        CFErrorGetDomain(lhs) == CFErrorGetDomain(rhs) && CFErrorGetCode(lhs) == CFErrorGetCode(rhs)
    }

}

/// A wrapper around an error code reported by a Keychain API.
public struct KeychainError: LocalizedError {
    /// The status code involved, if one was reported.
    public let statusCode: OSStatus?

    public var errorDescription: String? {
        switch statusCode {
        case errSecInteractionNotAllowed, errSecNotAvailable:
            String(appLocalized: .keychainLocked)
        case errSecMissingEntitlement:
            String(appLocalized: .keychainPermissions)
        case errSecDecode:
            String(appLocalized: .keychainIncomplete)
        case let code?:
            String(appLocalized: .keychainStatus(code: code))
        case nil:
            String(appLocalized: .keychainFailure)
        }
    }

    /// Initializes a KeychainError with an optional error code.
    /// - Parameter statusCode: The status code returned by the keychain operation, if one is applicable.
    public init(statusCode: OSStatus?) {
        self.statusCode = statusCode
    }
}

/// A signing-related error.
public struct SigningError: Error {
    /// The underlying error reported by the API, if one was returned.
    public let error: CFError?

    /// Initializes a SigningError with an optional SecurityError.
    /// - Parameter statusCode: The SecurityError, if one is applicable.
    public init(error: SecurityError?) {
        self.error = unsafe error?.takeRetainedValue()
    }

}

public extension SecretStore {

    /// Returns the appropriate keychian signature algorithm to use for a given secret.
    /// - Parameters:
    ///   - secret: The secret which will be used for signing.
    /// - Returns: The appropriate algorithm.
    func signatureAlgorithm(for secret: SecretType) -> SecKeyAlgorithm? {
        switch secret.keyType {
        case .ecdsa256:
            .ecdsaSignatureMessageX962SHA256
        case .ecdsa384:
            .ecdsaSignatureMessageX962SHA384
        case .rsa2048:
            .rsaSignatureMessagePKCS1v15SHA512
        default:
            nil
        }

    }

}
