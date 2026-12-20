import Foundation
import OSLog
import SecretKit
import CertificateKit

import CryptoKit
import Security

func assertParserHost() {
    assert({
        if Bundle.main.bundleURL.pathExtension == "xpc" { return true }
        let process = ProcessInfo.processInfo
        if process.processName == "xctest" { return true }
        #if SWIFT_PACKAGE
        return process.processName == "swiftpm-testing-helper" &&
            process.arguments.contains { $0.contains(".xctest/Contents/MacOS/") }
        #else
        return false
        #endif
    }(), "Potentially unsafe parsing code should run in an XPC service")
}

// Presets must use the same printable, non-space ASCII fields as wire requests.
extension SSHAgent {
    package static func validUsername(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 256 && value.utf8.allSatisfy { (33...126).contains($0) }
    }

    package static func validNamespace(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 128 && value.utf8.allSatisfy { (33...126).contains($0) }
    }
}

public protocol SSHAgentInputParserProtocol {

    func parse(data: Data) async throws -> SSHAgent.Request

}

public struct SSHAgentInputParser: SSHAgentInputParserProtocol {

    private let logger = Logger(subsystem: "com.maxgoedjen.secretive.secretagent", category: "InputParser")

    public init() {
        assertParserHost()
    }

    public func parse(data: Data) throws(AgentParsingError) -> SSHAgent.Request {
        logger.debug("Parsing new data")
        guard data.count > 4 else {
            throw .invalidData
        }
        guard data.count <= 262_148,
              data.prefix(4).reduce(0, { ($0 << 8) | Int($1) }) == data.count - 4 else { throw .invalidData }
        let rawRequestInt = data[4]
        lazy var body = Data(data.dropFirst(5))
        switch rawRequestInt {
        case SSHAgent.Request.requestIdentities.protocolID:
            return .requestIdentities
        case SSHAgent.Request.signRequest(.empty).protocolID:
            do {
                return .signRequest(try signatureRequestContext(from: body))
            } catch {
                throw .openSSHReader(error)
            }
        case SSHAgent.Request.addIdentity.protocolID:
            return .addIdentity
        case SSHAgent.Request.removeIdentity.protocolID:
            return .removeIdentity
        case SSHAgent.Request.removeAllIdentities.protocolID:
            return .removeAllIdentities
        case SSHAgent.Request.addIDConstrained.protocolID:
            return .addIDConstrained
        case SSHAgent.Request.addSmartcardKey.protocolID:
            return .addSmartcardKey
        case SSHAgent.Request.removeSmartcardKey.protocolID:
            return .removeSmartcardKey
        case SSHAgent.Request.lock.protocolID:
            return .lock
        case SSHAgent.Request.unlock.protocolID:
            return .unlock
        case SSHAgent.Request.addSmartcardKeyConstrained.protocolID:
            return .addSmartcardKeyConstrained
        case SSHAgent.Request.protocolExtension(.empty).protocolID:
            return .protocolExtension(try protocolExtension(from: body))
        default:
            return .unknown(rawRequestInt)
        }
    }

}

extension SSHAgentInputParser {

    private enum Constants {
        static let userAuthMagic: UInt8 = 50 // SSH2_MSG_USERAUTH_REQUEST
        static let sshSigMagic = Data("SSHSIG".utf8)
    }

    func signatureRequestContext(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext {
        let reader = OpenSSHReader(data: data)
        let rawKeyBlob = try reader.readNextChunk()
        let keyBlob = certificatePublicKeyBlob(from: rawKeyBlob) ?? rawKeyBlob
        let rawPayload = try reader.readNextChunk()
        _ = try reader.readNextBytes(as: UInt32.self)
        guard reader.done else { throw .incorrectFormat }
        let payload: SSHAgent.Request.SignatureRequestContext.SignaturePayload
        do {
            if rawPayload.count > 6 && rawPayload[0..<6] == Constants.sshSigMagic {
                payload = .init(raw: rawPayload, decoded: .sshSig(try sshSigPayload(from: rawPayload[6...])))
            } else {
                payload = .init(raw: rawPayload, decoded: .sshConnection(try sshConnectionPayload(from: rawPayload)))
            }
        } catch {
            payload = .init(raw: rawPayload, decoded: nil)
        }
        return SSHAgent.Request.SignatureRequestContext(keyBlob: keyBlob, dataToSign: payload, isCertificate: keyBlob != rawKeyBlob)
    }

    func sshSigPayload(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHSigPayload {
        // https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.sshsig#L79
        let payloadReader = OpenSSHReader(data: data)
        let namespace = try payloadReader.readNextChunkAsString()
        guard try payloadReader.readNextChunk().isEmpty else { throw .incorrectFormat }
        let hashAlgorithm = try payloadReader.readNextChunkAsString()
        let hash = try payloadReader.readNextChunk()
        guard payloadReader.done, SSHAgent.validNamespace(namespace),
              (hashAlgorithm == "sha256" && hash.count == 32) || (hashAlgorithm == "sha512" && hash.count == 64)
        else { throw .incorrectFormat }
        return .init(
            namespace: namespace,
            hashAlgorithm: hashAlgorithm,
            hash: hash
        )
    }

    func sshConnectionPayload(from data: Data) throws(OpenSSHReaderError) -> SSHAgent.Request.SignatureRequestContext.SignaturePayload.DecodedPayload.SSHConnectionPayload {
        let payloadReader = OpenSSHReader(data: data)
        let sessionID = try payloadReader.readNextChunk()
        guard !sessionID.isEmpty, try payloadReader.readNextBytes(as: UInt8.self) == Constants.userAuthMagic
        else { throw .incorrectFormat }
        let username = try payloadReader.readNextChunkAsString()
        guard SSHAgent.validUsername(username),
              try payloadReader.readNextChunkAsString() == "ssh-connection" else { throw .incorrectFormat }
        let method = try payloadReader.readNextChunkAsString()
        guard method == "publickey" || method == "publickey-hostbound-v00@openssh.com",
              try payloadReader.readNextByteAsBool() else { throw .incorrectFormat }
        let algorithm = try payloadReader.readNextChunkAsString()
        let publicKey = try payloadReader.readNextChunk()
        let hostKey = method == "publickey" ? Data() : try payloadReader.readNextChunk()
        guard payloadReader.done, method == "publickey" || !hostKey.isEmpty else { throw .incorrectFormat }
        return .init(username: username, hasSignature: true, publicKeyAlgorithm: algorithm,
                     publicKey: publicKey, hostKey: hostKey, sessionID: sessionID)
    }

    func protocolExtension(from data: Data) throws(AgentParsingError) -> SSHAgent.ProtocolExtension {
        do {
            let reader = OpenSSHReader(data: data)
            let nameRaw = try reader.readNextChunkAsString()
            let nameSplit = nameRaw.split(separator: "@")
            guard nameSplit.count == 2 else {
                throw AgentParsingError.invalidData
            }
            let (name, domain) = (nameSplit[0], nameSplit[1])
            switch domain {
            case SSHAgent.ProtocolExtension.OpenSSHExtension.domain:
                switch name {
                case SSHAgent.ProtocolExtension.OpenSSHExtension.sessionBind(.empty).name:
                    do {
                        let blob = try reader.readNextChunk()
                        let sessionID = try reader.readNextChunk()
                        let signature = try reader.readNextChunk()
                        let forwarding = try reader.readNextByteAsBool()
                        guard reader.done, !sessionID.isEmpty,
                              try Self.validHostSignature(blob, signature: signature, session: sessionID)
                        else { throw AgentParsingError.incorrectSignature }
                        return .openSSH(.sessionBind(.init(hostKey: blob, sessionID: sessionID,
                                                          signature: signature, forwarding: forwarding)))
                    } catch is UnsupportedHostKey {
                        return .openSSH(.sessionBind(.unsupported))
                    } catch {
                        return .openSSH(.sessionBind(.empty))
                    }
                default:
                    return .openSSH(.unknown(String(name)))
                }
            default:
                return .unknown(nameRaw)
            }

        } catch let error as OpenSSHReaderError {
            throw .openSSHReader(error)
        } catch let error as AgentParsingError {
            throw error
        } catch {
            throw .unknownRequest
        }
    }

    private struct UnsupportedHostKey: Error {}

    private static func verifyRSA(_ key: OpenSSHReader, algorithm: String, raw: Data, session: Data) throws -> Bool {
        let verification: SecKeyAlgorithm
        switch algorithm {
        case "rsa-sha2-256": verification = .rsaSignatureMessagePKCS1v15SHA256
        case "rsa-sha2-512": verification = .rsaSignatureMessagePKCS1v15SHA512
        default: return false // Includes legacy ssh-rsa (SHA-1).
        }
        let (e, n) = try key.rsaComponents()
        let size = n.count - (n.first == 0 ? 1 : 0)
        guard key.done, raw.count <= size else { return false }

        // PKCS#1 RSAPublicKey is a DER sequence of modulus, then exponent.
        // Both components are already canonical signed integers bounded to 16384 bits.
        func der(_ tag: UInt8, _ bytes: Data) -> Data {
            let count = bytes.count
            if count < 128 { return Data([tag, UInt8(count)]) + bytes }
            if count < 256 { return Data([tag, 0x81, UInt8(count)]) + bytes }
            return Data([tag, 0x82, UInt8(count >> 8), UInt8(truncatingIfNeeded: count)]) + bytes
        }
        let encoded = der(0x30, der(2, n) + der(2, e))
        let attrs = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeyClass: kSecAttrKeyClassPublic]
        guard let rsa = SecKeyCreateWithData(encoded as CFData, attrs as CFDictionary, nil) else { return false }
        let signature = Data(repeating: 0, count: size - raw.count) + raw
        return SecKeyVerifySignature(rsa, verification, session as CFData, signature as CFData, nil)
    }

    static func validHostSignature(_ blob: Data, signature: Data, session: Data) throws -> Bool {
        let key = OpenSSHReader(data: blob)
        let sig = OpenSSHReader(data: signature)
        let type = try key.readNextChunkAsString()
        let algorithm = try sig.readNextChunkAsString()
        let raw = try sig.readNextChunk()
        guard sig.done, !raw.isEmpty, !key.done, !type.isEmpty, !algorithm.isEmpty,
              type.utf8.allSatisfy({ (33...126).contains($0) }),
              algorithm.utf8.allSatisfy({ (33...126).contains($0) }) else { return false }
        if type == "ssh-rsa" { return try verifyRSA(key, algorithm: algorithm, raw: raw, session: session) }
        guard ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"].contains(type)
        else { throw UnsupportedHostKey() }
        guard algorithm == type else { return false }
        if type == "ssh-ed25519" {
            let ed = try Curve25519.Signing.PublicKey(rawRepresentation: key.readNextChunk())
            return key.done && ed.isValidSignature(raw, for: session)
        }
        let curve = try key.readNextChunkAsString()
        guard type == "ecdsa-sha2-" + curve else { return false }
        let publicKey = try key.readNextChunk()
        let pair = OpenSSHReader(data: raw)
        let size = curve == "nistp256" ? 32 : (curve == "nistp384" ? 48 : 66)
        func component() throws -> Data {
            let bytes = try pair.positiveMPInt(maxBytes: size)
            let magnitude = bytes.drop(while: { $0 == 0 })
            return Data(repeating: 0, count: size - magnitude.count) + magnitude
        }
        let rs = try component() + component()
        guard key.done, pair.done else { return false }
        if size == 32 {
            return try P256.Signing.PublicKey(x963Representation: publicKey)
                .isValidSignature(.init(rawRepresentation: rs), for: session)
        }
        if size == 66 {
            return try P521.Signing.PublicKey(x963Representation: publicKey)
                .isValidSignature(.init(rawRepresentation: rs), for: session)
        }
        return try P384.Signing.PublicKey(x963Representation: publicKey)
            .isValidSignature(.init(rawRepresentation: rs), for: session)
    }

    func certificatePublicKeyBlob(from hash: Data) -> Data? {
        let reader = OpenSSHReader(data: hash)
        do {
            let certType = try reader.readNextChunkAsString()
            guard let certType = OpenSSHCertificate.CertificateType(rawValue: certType) else { return nil }
            _ = try reader.readNextChunk() // nonce
            let key = try reader.certificateKey(type: certType.keyIdentifier)
            return OpenSSHCertificateWriter().data(publicKey: key)
        } catch {
            return nil
        }
    }

}


extension SSHAgentInputParser {

    public enum AgentParsingError: Error, Codable {
        case unknownRequest
        case unhandledRequest
        case invalidData
        case incorrectSignature
        case openSSHReader(OpenSSHReaderError)
    }

}
