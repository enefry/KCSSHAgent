import CryptoKit
import Foundation
import LocalAuthentication
import Testing
@testable import VaultKit

struct DeviceWrapTests {
    /// Ephemeral hardware-only HPKE check. No prompt and no Keychain item.
    /// Real userPresence and biometryCurrentSet enrollment require the signed application.
    @Test(.enabled(if: SecureEnclave.isAvailable)) func hardwareEnvelopeRoundTrip() throws {
        let context = LAContext()
        context.interactionNotAllowed = true
        defer { context.invalidate() }
        let a = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let b = try SecureEnclave.P256.KeyAgreement.PrivateKey()
        let master = SymmetricKey(size: .bits256)
        let h = try VaultHeader.create(master, password: "only ephemeral test data")
        let sealed = try DeviceWrap.seal(master: master, header: h.envelope, mode: .userPresence, key: a)
        let bytes = try JSONEncoder().encode(sealed)
        let restored = try JSONDecoder().decode(DeviceWrap.self, from: bytes)
        #expect(try restored.unlock(header: h.envelope, context: context) == master)
        let rewrapped = try VaultHeader.create(master, password: "new ephemeral password", old: h)
        #expect(try restored.unlock(header: rewrapped.envelope, context: context) == master)
        let unrelated = try VaultHeader.create(master, password: "different vault password")
        #expect(throws: (any Error).self) { try restored.unlock(header: unrelated.envelope, context: context) }

        func changed(_ name: String, value: String) throws -> DeviceWrap {
            var fields = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
            fields[name] = value
            return try JSONDecoder().decode(DeviceWrap.self, from: JSONSerialization.data(withJSONObject: fields))
        }
        let otherKey = try changed("device", value: b.dataRepresentation.base64EncodedString())
        #expect(throws: (any Error).self) { try otherKey.unlock(header: h.envelope, context: context) }
        let otherMode = try changed("mode", value: DeviceMode.currentBiometrics.rawValue)
        #expect(throws: (any Error).self) { try otherMode.unlock(header: h.envelope, context: context) }
    }
}
