import Foundation
import AppKit

/// Describes the target of the signature operation.
public enum SigningRequestTarget: Sendable, Hashable {

    public enum Limitation: String, Codable, Sendable {
        case unbound, forwarded, invalidBinding, unsupportedHostKey, certificate, mismatchedKey, boundFileSignature
    }

    case connection(ConnectionPayload)
    case signature(SignaturePayload)

    public var batchID: Int {
        hashValue
    }


    public struct ConnectionPayload: Sendable, Codable, Hashable {

        public let username: String
        public let hasSignature: Bool
        public let publicKeyAlgorithm: String
        public let publicKey: Data
        public let hostKey: Data
        public let host: String?
        public let limitation: Limitation?
        public var verified: Bool { limitation == nil }

        public init(
            username: String,
            hasSignature: Bool,
            publicKeyAlgorithm: String,
            publicKey: Data,
            hostKey: Data,
            host: String?, verified: Bool = false, limitation: Limitation? = nil
        ) {
            self.limitation = limitation ?? (verified ? nil : .unbound)
            self.username = username
            self.hasSignature = hasSignature
            self.publicKeyAlgorithm = publicKeyAlgorithm
            self.publicKey = publicKey
            self.hostKey = hostKey
            self.host = host
        }

    }

    public struct SignaturePayload: Sendable, Codable, Hashable {

        public let namespace: String
        public let hashAlgorithm: String
        public let hash: Data
        public let limitation: Limitation?

        public init(
            namespace: String,
            hashAlgorithm: String,
            hash: Data, limitation: Limitation? = nil
        ) {
            self.limitation = limitation
            self.namespace = namespace
            self.hashAlgorithm = hashAlgorithm
            self.hash = hash
        }

    }

}
