import Foundation
import SecretKit
import CryptoKit
import LocalAuthentication

struct Stub {}

extension Stub {

    public final class Store: SecretStore, @unchecked Sendable {

        public let isAvailable = true
        public let id = UUID()
        public let name = "Stub"
        public var secrets: [Secret] = []
        public var shouldThrow = false
        var expiredBeforeSign = 0
        private(set) var attempts = 0

        public func sign(data: Data, with secret: Secret, for provenance: SigningRequestProvenance, target: SigningRequestTarget?, context: LAContext?) throws -> Data {
            attempts += 1
            if expiredBeforeSign > 0 {
                expiredBeforeSign -= 1
                throw SigningAccessExpired()
            }
            guard !shouldThrow else {
                throw NSError(domain: "test", code: 0, userInfo: nil)
            }
            let privateKey = try CryptoKit.P256.Signing.PrivateKey(x963Representation: secret.privateKey)
            return try privateKey.signature(for: data).rawRepresentation
        }

        public func reloadSecrets() {
        }

    }

}

extension Stub {

    struct Secret: SecretKit.Secret, CustomDebugStringConvertible {

        let id = Data(UUID().uuidString.utf8)
        let name = UUID().uuidString
        let attributes: Attributes
        let publicKey: Data
        let requiresAuthentication = false
        let privateKey: Data

        init(keySize: Int, publicKey: Data, privateKey: Data) {
            self.attributes = Attributes(keyType: .init(algorithm: .ecdsa, size: keySize), authentication: .notRequiredWhileUnlocked, publicKeyAttribution: "ecdsa-\(keySize)@example.com")
            self.publicKey = publicKey
            self.privateKey = privateKey
        }

        var debugDescription: String { "Test key (\(attributes.keyType.size) bits)" }
    }
}
