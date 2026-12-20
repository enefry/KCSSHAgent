import CertificateKit
import CryptoKit
import Foundation
import SecretKit
import Security
import SSHProtocolKit
import Testing
@testable import SecretAgentKit

@MainActor struct HostBindingTests: ApprovalFixture {
    private let session = Data(repeating: 27, count: 32)

    private func check(_ host: Data, _ algorithm: String, _ raw: Data,
                       limitation: SigningRequestTarget.Limitation?) async throws {
        let signature = algorithm.lengthAndData + raw.lengthAndData
        var message = Data([27]) + "session-bind@openssh.com".lengthAndData + host.lengthAndData
        message += session.lengthAndData + signature.lengthAndData + Data([0])
        let parsed = try SSHAgentInputParser().parse(data: message.lengthAndData)
        let bind = try JSONDecoder().decode(SSHAgent.Request.self, from: JSONEncoder().encode(parsed))
        let agent = Agent(storeList: .init(), certificateStore: .init(), authenticationHandler: try handler(.init()))
        let source = request()
        let result = await agent.handle(request: bind, provenance: source.provenance, hosts: nil)
        #expect(result.last == (limitation == nil ? 6 : 5))
        let blob = OpenSSHPublicKeyWriter().data(secret: source.secret)
        let input = SSHAgent.Request.SignatureRequestContext(keyBlob: blob, dataToSign: .init(
            raw: Data(), decoded: .sshConnection(.init(username: "git", hasSignature: true,
                publicKeyAlgorithm: "ssh-ed25519", publicKey: blob, hostKey: host, sessionID: session))))
        let target = try agent.resolve(input, hosts: nil)
        guard case .connection(let login) = target else { Issue.record("Missing login"); return }
        #expect(login.limitation == limitation)
        let item = SignatureRequest(secret: source.secret, provenance: source.provenance, target: target)
        #expect((PolicyRequest(item).authenticationScope != nil) == (limitation == nil))
        #expect(await agent.handle(request: bind, provenance: source.provenance, hosts: nil).last == 5)
        guard case .connection(let repeated) = try agent.resolve(input, hosts: nil) else {
            Issue.record("Missing login after repeated binding"); return
        }
        #expect(repeated.limitation == .invalidBinding)
    }

    @Test func rsaHostSignatures() async throws {
        let attributes: [CFString: Any] = [kSecAttrKeyType: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits: 2048]
        let key = try #require(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try #require(SecKeyCopyPublicKey(key))
        let der = try #require(SecKeyCopyExternalRepresentation(publicKey, nil)) as Data
        let host = OpenSSHPublicKeyWriter().data(secret: RSAKey(publicKey: der))
        for (name, algorithm) in [("rsa-sha2-256", SecKeyAlgorithm.rsaSignatureMessagePKCS1v15SHA256),
                                  ("rsa-sha2-512", .rsaSignatureMessagePKCS1v15SHA512),
                                  ("ssh-rsa", .rsaSignatureMessagePKCS1v15SHA1)] {
            var raw = try #require(SecKeyCreateSignature(key, algorithm, session as CFData, nil)) as Data
            try await check(host, name, raw, limitation: name == "ssh-rsa" ? .invalidBinding : nil)
            raw[0] ^= 1
            try await check(host, name, raw, limitation: .invalidBinding)
        }
    }

    @Test func p521HostSignatures() async throws {
        let key = P521.Signing.PrivateKey()
        let type = "ecdsa-sha2-nistp521"
        let host = type.lengthAndData + "nistp521".lengthAndData + key.publicKey.x963Representation.lengthAndData
        let raw = try key.signature(for: session).rawRepresentation
        func integer(_ bytes: Data) -> Data {
            let value = bytes.drop(while: { $0 == 0 })
            return (Data((value.first ?? 0) >= 128 ? [0] : []) + value).lengthAndData
        }
        var pair = integer(raw.prefix(66)) + integer(raw.suffix(66))
        try await check(host, type, pair, limitation: nil)
        pair[pair.count - 1] ^= 1
        try await check(host, type, pair, limitation: .invalidBinding)
    }

    @Test func unknownHostKeyIsRestricted() async throws {
        let name = "future-key@example.org"
        try await check(name.lengthAndData + session.lengthAndData, name, session, limitation: .unsupportedHostKey)
        try await check("ssh-rsa".lengthAndData + session.lengthAndData, name, session, limitation: .invalidBinding)
    }

    private struct RSAKey: Secret {
        let id = UUID()
        let name = "Host"
        let attributes = Attributes(keyType: .rsa2048, authentication: .presenceRequired)
        let publicKey: Data
    }
}
