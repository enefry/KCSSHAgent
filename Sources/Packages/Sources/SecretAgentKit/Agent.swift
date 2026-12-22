import Foundation
import SecretKit
import CertificateKit
import SSHProtocolKit

/// Create exactly one instance per socket. Only the policy, stores and grants are shared.
@MainActor public final class Agent {
    private let storeList: SecretStoreList
    private let authenticationHandler: AuthenticationHandler
    private let certificateStore: CertificateStore
    private let witness: SigningWitness?
    private let publicKeyWriter = OpenSSHPublicKeyWriter()
    private let signatureWriter = OpenSSHSignatureWriter()
    private var binding: SSHAgent.ProtocolExtension.OpenSSHExtension.SessionBindContext?
    private var bindingIssue: SigningRequestTarget.Limitation?

    public init(storeList: SecretStoreList, certificateStore: CertificateStore,
                authenticationHandler: AuthenticationHandler, witness: SigningWitness? = nil) {
        self.storeList = storeList
        self.certificateStore = certificateStore
        self.authenticationHandler = authenticationHandler
        self.witness = witness
    }

    /// Only identity lists can require more than a socket buffer. Keep signed
    /// responses synchronous so a revoked signature can never be flushed later.
    @discardableResult
    public func handle(request: SSHAgent.Request, session: SocketController.Session,
                       hosts: [Data: String]?, received: ContinuousClock.Instant = .now) async -> Data {
        if case .requestIdentities = request {
            let response = await handle(request: request, provenance: session.provenance, hosts: hosts, received: received)
            do { try await session.write(response) }
            catch { return SSHAgent.Response.agentFailure.data.lengthAndData }
            return response
        }
        return await handle(request: request, provenance: session.provenance, hosts: hosts, received: received,
                            connected: session.connected, deliver: session.writeImmediately)
    }

    /// Final validation and delivery share the same actor turn as revocation.
    @discardableResult
    public func handle(request: SSHAgent.Request, provenance: SigningRequestProvenance,
                       hosts: [Data: String]?, received: ContinuousClock.Instant = .now,
                       connected: () -> Bool = { true },
                       deliver: (Data) throws -> Void = { _ in }) async -> Data {
        let response: Data
        do {
            switch request {
            case .requestIdentities:
                await reloadEmptyStores()
                response = (SSHAgent.Response.agentIdentitiesAnswer.data + identities(localNames: false)).lengthAndData
            case .signRequest(let context):
                let generation = authenticationHandler.generation
                await reloadEmptyStores()
                guard generation == authenticationHandler.generation, connected() else { throw CancellationError() }
                let target = try resolve(context, hosts: hosts)
                return try await sign(context, provenance: provenance, target: target,
                                      received: received, connected: connected, deliver: deliver)
            case .protocolExtension(.openSSH(.sessionBind(let bind))):
                guard binding == nil, bindingIssue == nil else {
                    bindingIssue = .invalidBinding
                    throw BindingFailure()
                }
                if bind.unsupportedHostKey {
                    bindingIssue = .unsupportedHostKey
                    throw BindingFailure()
                }
                guard !bind.forwarding, !bind.sessionID.isEmpty,
                      !bind.signature.isEmpty, !bind.hostKey.isEmpty else {
                    bindingIssue = bind.forwarding ? .forwarded : .invalidBinding
                    throw BindingFailure()
                }
                binding = bind
                response = SSHAgent.Response.agentSuccess.data.lengthAndData
            default:
                throw UnhandledRequestError()
            }
        } catch {
            response = SSHAgent.Response.agentFailure.data.lengthAndData
        }
        try? deliver(response)
        return response
    }

    func resolve(_ context: SSHAgent.Request.SignatureRequestContext,
                 hosts: [Data: String]?) throws -> SigningRequestTarget? {
        switch context.dataToSign.decoded {
        case .sshConnection(let payload):
            if let binding {
                guard payload.sessionID == binding.sessionID,
                      payload.hostKey.isEmpty || payload.hostKey == binding.hostKey,
                      context.isCertificate || payload.publicKey == context.keyBlob else {
                    bindingIssue = .invalidBinding
                    throw BindingFailure()
                }
            }
            let hostKey = binding?.hostKey ?? payload.hostKey
            var limitation = bindingIssue
            if limitation == nil {
                if context.isCertificate { limitation = .certificate }
                else if binding == nil { limitation = .unbound }
                else if !payload.hasSignature || payload.publicKey != context.keyBlob ||
                        !context.keyBlob.starts(with: payload.publicKeyAlgorithm.lengthAndData) {
                    limitation = .mismatchedKey
                }
            }
            return .connection(.init(username: payload.username, hasSignature: payload.hasSignature,
                                     publicKeyAlgorithm: payload.publicKeyAlgorithm, publicKey: payload.publicKey,
                                     hostKey: hostKey, host: hosts?[hostKey], verified: limitation == nil, limitation: limitation))
        case .sshSig(let payload):
            let limitation = bindingIssue ?? (context.isCertificate ? .certificate : (binding == nil ? nil : .boundFileSignature))
            return .signature(.init(namespace: payload.namespace, hashAlgorithm: payload.hashAlgorithm,
                                    hash: payload.hash, limitation: limitation))
        default:
            return nil
        }
    }

    /// Only the in-process terminal receives local key names. Socket clients get public comments.
    public func terminalIdentities() async -> Data {
        await reloadEmptyStores()
        return identities(localNames: true)
    }

    private func identities(localNames: Bool) -> Data {
        let secrets = storeList.allSecrets
        let grouped = Dictionary(grouping: secrets) { publicKeyWriter.data(secret: $0) }
        var count = 0
        var keyData = Data()
        for secret in secrets {
            let keyBlob = publicKeyWriter.data(secret: secret)
            guard grouped[keyBlob]?.count == 1 else { continue }
            keyData.append(keyBlob.lengthAndData)
            let comment = localNames ? secret.name : publicKeyWriter.comment(secret: secret)
            keyData.append(comment.lengthAndData)
            count += 1
            for certificate in certificateStore.certificates(for: secret) {
                keyData.append(certificate.data.lengthAndData)
                keyData.append(certificate.name.lengthAndData)
                count += 1
            }
        }
        return withUnsafeBytes(of: UInt32(count).bigEndian) { unsafe Data($0) } + keyData
    }

    private func identity(for blob: Data) -> (AnySecret, AnySecretStore)? {
        let matches = storeList.allSecretsWithStores.filter { publicKeyWriter.data(secret: $0.0) == blob }
        return matches.count == 1 ? matches.first : nil
    }

    private func sign(_ input: SSHAgent.Request.SignatureRequestContext, provenance: SigningRequestProvenance,
                      target: SigningRequestTarget?, received: ContinuousClock.Instant, connected: () -> Bool, deliver: (Data) throws -> Void) async throws -> Data {
        guard let (secret, store) = identity(for: input.keyBlob) else { throw NoMatchingKeyError() }
        let generation = authenticationHandler.generation
        try await witness?.speakNowOrForeverHoldYourPeace(forAccessTo: secret, from: store, by: provenance, target: target)
        let request = SignatureRequest(secret: secret, provenance: provenance, target: target)
        guard generation == authenticationHandler.generation else { throw CancellationError() }
        authenticationHandler.begin(request, received: received)
        defer { authenticationHandler.end(request) }
        // A key may disappear, change, or introduce a duplicate while approval or
        // the signing operation is suspended. A matching public key alone is not enough.
        func requireSameIdentity() throws {
            guard let (current, owner) = identity(for: input.keyBlob), owner === store, current == secret else {
                authenticationHandler.revoke(AuthorizationScope(request))
                throw NoMatchingKeyError()
            }
        }
        var context = try await authenticationHandler.authenticatedContext(for: request,
            context: authenticationHandler.context(for: request))
        defer { authenticationHandler.release(context, for: request) }
        guard connected() else { throw CancellationError() }
        try requireSameIdentity()
        let signingGrant = try authenticationHandler.validate(request, context: context, generation: generation)
        let result: Data
        do {
            result = try await store.sign(data: input.dataToSign.raw, with: secret, for: provenance,
                                          target: target, context: context?.laContext)
        } catch is SigningAccessExpired {
            // The provider explicitly guarantees that signing has not started.
            // A socket write, hardware signing failure or unknown error never retries.
            guard connected() else { throw CancellationError() }
            try requireSameIdentity()
            context = try await authenticationHandler.recoverAccess(for: request, signingGrant: signingGrant,
                                                                    generation: generation)
            guard connected() else { throw CancellationError() }
            try requireSameIdentity()
            try authenticationHandler.validate(request, context: context, generation: generation)
            do {
                result = try await store.sign(data: input.dataToSign.raw, with: secret, for: provenance,
                                              target: target, context: context?.laContext)
            } catch {
                if !(error is CancellationError) { authenticationHandler.signingFailed(request, context: context) }
                throw error
            }
        } catch {
            // A failed signer may no longer accept this context. A disconnected
            // socket or an unsuccessful write only abandons this delivery.
            if !(error is CancellationError) { authenticationHandler.signingFailed(request, context: context) }
            throw error
        }
        let payload = signatureWriter.data(secret: secret, signature: result)
        try await witness?.witness(accessTo: secret, from: store, by: provenance, target: target,
                                   offerPersistence: false)
        let response = (SSHAgent.Response.agentSignResponse.data + payload).lengthAndData
        guard connected() else { throw CancellationError() }
        try requireSameIdentity()
        try authenticationHandler.validate(request, context: context, generation: generation)
        try authenticationHandler.prepareDelivery(request)
        // A write may have sent a partial frame. Don't append a second one.
        do { try deliver(response) }
        catch { return SSHAgent.Response.agentFailure.data.lengthAndData }
        authenticationHandler.signed(request)
        return response
    }

    private func reloadEmptyStores() async {
        for store in storeList.stores where store.secrets.isEmpty { await store.reloadSecrets() }
    }

    struct NoMatchingKeyError: Error {}
    struct UnhandledRequestError: Error {}
    struct BindingFailure: Error {}
}

extension SSHAgent.Response {
    var data: Data { Data([rawValue]) }
}
