import Foundation
import Security
import Testing
@testable import SecretKit

struct PasswordItemReaderTests {
    @Test func keychainServicesUseTheConfiguredProductID() {
        for base in ["win.tools4me.kcsshagent", "org.example.Host.SSH"] {
            #expect(KCSSHIdentifier.base(for: base + ".Host") == base)
            #expect(KCSSHIdentifier.base(for: base + ".SecretAgent") == base)
            #expect(KCSSHIdentifier.base(for: base) == base)
        }
    }

    private func query(sync: Bool) -> [CFString: Any] {
        [kSecClass: kSecClassGenericPassword, kSecAttrService: "test.vault",
         kSecAttrAccessGroup: "test.agent", kSecUseDataProtectionKeychain: true,
         kSecAttrSynchronizable: sync]
    }

    @Test(arguments: [true, false])
    func enumerateAttributesThenReadScopedItems(sync: Bool) throws {
        var calls = 0
        let rows = try PasswordItemReader.rows(matching: query(sync: sync)) { q in
            calls += 1
            #expect(q[kSecAttrAccessGroup] as? String == "test.agent")
            #expect(q[kSecAttrService] as? String == "test.vault")
            #expect(q[kSecAttrSynchronizable] as? Bool == sync)
            #expect(q[kSecUseDataProtectionKeychain] as? Bool == true)
            #expect(q[kSecReturnAttributes] as? Bool == true)
            if calls == 1 {
                #expect(q[kSecMatchLimit] as? String == kSecMatchLimitAll as String)
                #expect(q[kSecReturnData] == nil)
                #expect(q[kSecAttrAccount] == nil)
                return ["a", "b"].map { [kSecAttrAccount: $0, kSecAttrAccessGroup: "test.agent"] }
            }
            #expect(q[kSecMatchLimit] as? String == kSecMatchLimitOne as String)
            #expect(q[kSecReturnData] as? Bool == true)
            let id = try #require(q[kSecAttrAccount] as? String)
            return [kSecAttrAccount: id, kSecValueData: Data(id.utf8)] as [CFString: Any]
        }
        #expect(calls == 3)
        #expect(rows.compactMap { $0[kSecValueData] as? Data } == [Data("a".utf8), Data("b".utf8)])
    }

    @Test func unavailableKeychainIsNotAnEmptyVault() {
        let locked = KeychainError(statusCode: errSecInteractionNotAllowed).localizedDescription
        let invalid = KeychainError(statusCode: errSecDecode).localizedDescription
        #expect(locked == String(localized: .keychainLocked))
        #expect(invalid == String(localized: .keychainIncomplete))
        #expect(locked != invalid)
        #expect(locked != "keychain_locked")
        #expect(invalid != "keychain_incomplete")
        #expect(!locked.contains("SecretKit.KeychainError"))
    }

    @Test func missingOrCrossGroupItemFailsWholeRead() throws {
        let base = query(sync: true)
        #expect(try PasswordItemReader.rows(matching: base) { _ in nil }.isEmpty)
        #expect(throws: KeychainError.self) {
            try PasswordItemReader.rows(matching: base) { q in
                guard q[kSecAttrAccount] == nil else { return nil }
                return [[kSecAttrAccount: "vanished"]]
            }
        }
        #expect(throws: KeychainError.self) {
            try PasswordItemReader.rows(matching: base) { q in
                #expect(q[kSecAttrAccount] == nil)
                return [[kSecAttrAccessGroup: "other", kSecAttrAccount: "a"]]
            }
        }
    }
}
