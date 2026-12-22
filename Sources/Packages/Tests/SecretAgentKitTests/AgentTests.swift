import Foundation
import Testing
import CryptoKit
import CertificateKit
@testable import SSHProtocolKit
@testable import SecretKit
@testable import SecretAgentKit
@testable import SSHClient

@Suite @MainActor struct AgentTests {

    // MARK: Identity Listing

    @Test func emptyStores() async throws {
        let agent = Agent(storeList: SecretStoreList(), certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestIdentities)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestIdentitiesEmpty)
    }

    @Test func identitiesList() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestIdentities)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)

        #expect(response == Constants.Responses.requestIdentitiesMultiple)
    }

    @Test func onlyLocalTerminalGetsKeyNames() async throws {
        let key = Constants.Secrets.ecdsa256Secret
        let list = await storeList(with: [key])
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(),
                          authenticationHandler: handler)
        let local = try await KeyProvider(identities: agent.terminalIdentities).list()
        #expect(local.count == 1)
        #expect(local.first?.name == key.name)
        #expect(local.first?.blob == OpenSSHPublicKeyWriter().data(secret: key))
        for (identity, valid) in [("TEAM:client.Host", true), ("OTHER:client.Host", true), ("TEAM:client.Host", false)] {
            let peer = SigningRequestProvenance.Process(pid: 10, processName: "KCSSH", appName: nil, iconURL: nil,
                path: "", validSignature: valid, parentPID: nil, signingIdentity: identity)
            let response = await agent.handle(request: .requestIdentities, provenance: .init(root: peer), hosts: nil)
            #expect(response.range(of: Data(key.name.utf8)) == nil)
        }
    }

    // MARK: Signatures

    @Test func noMatchingIdentities() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignatureWithNoneMatching)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    @Test func ecdsaSignature() async throws {
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        guard case SSHAgent.Request.signRequest(let context) = request else { return }
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        let responseReader = OpenSSHReader(data: response)
        let length = try responseReader.readNextBytes(as: UInt32.self)
        let type = try responseReader.readNextBytes(as: UInt8.self)
        #expect(length == response.count - MemoryLayout<UInt32>.size)
        #expect(type == SSHAgent.Response.agentSignResponse.rawValue)
        let outer = OpenSSHReader(data: responseReader.remaining)
        let inner = try outer.readNextChunkAsSubReader()
        _ = try inner.readNextChunk()
        let rsData = try inner.readNextChunkAsSubReader()
        var r = try rsData.readNextChunk()
        var s = try rsData.readNextChunk()
        // This is fine IRL, but it freaks out CryptoKit
        if r[0] == 0 {
            r.removeFirst()
        }
        if s[0] == 0 {
            s.removeFirst()
        }
        // SSH mpints omit leading zero bytes. CryptoKit expects fixed-width components.
        let rs = Data(repeating: 0, count: 32 - r.count) + r + Data(repeating: 0, count: 32 - s.count) + s
        let signature = try P256.Signing.ECDSASignature(rawRepresentation: rs)
        // Correct signature
        #expect(try P256.Signing.PublicKey(x963Representation: Constants.Secrets.ecdsa256Secret.publicKey)
            .isValidSignature(signature, for: context.dataToSign.raw))
    }

    // MARK: Witness protocol

    @Test func witnessObjectionStopsRequest() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        let witness = StubWitness(speakNow: { _,_  in
            return true
        }, witness: { _, _ in })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []), witness: witness)
        let response = await agent.handle(request: .signRequest(.empty), provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    @Test func witnessSignature() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        nonisolated(unsafe) var witnessed = false
        let witness = StubWitness(speakNow: { _, trace  in
            return false
        }, witness: { _, trace in
            witnessed = true
        })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []), witness: witness)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        _ = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(witnessed)
    }

    @Test func requestTracing() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        nonisolated(unsafe) var speakNowTrace: SigningRequestProvenance?
        nonisolated(unsafe) var witnessTrace: SigningRequestProvenance?
        let witness = StubWitness(speakNow: { _, trace  in
            speakNowTrace = trace
            return false
        }, witness: { _, trace in
            witnessTrace = trace
        })
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []), witness: witness)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        _ = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(witnessTrace == speakNowTrace)
        #expect(witnessTrace == .test)
    }

    // MARK: Exception Handling

    @Test func failedDeliveryIsNotAnApprovedUse() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: handler)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        var writes = 0
        var sentSignature = false
        let response = await agent.handle(request: request, provenance: .test, hosts: nil, deliver: { data in
            writes += 1
            if data != Constants.Responses.requestFailure { sentSignature = true }
            throw CancellationError()
        })
        #expect(sentSignature && writes == 1)
        #expect(response == Constants.Responses.requestFailure)
        #expect(handler.uses == 0)
        #expect(handler.activity.isEmpty)
    }

    enum SharedFailure: CaseIterable {
        case cancelOne, cancelAll, firstWrite, allWrites, lock
    }

    @Test(arguments: SharedFailure.allCases)
    func sharedApprovalSurvivesOnlyLocalFailures(failure: SharedFailure) async throws {
        let key = Constants.Secrets.ecdsa256Secret
        let list = await storeList(with: [key])
        var peer = SigningRequestProvenance(root: .init(pid: 43, processName: "ssh-keygen", appName: nil,
            iconURL: nil, path: "/usr/bin/ssh-keygen", validSignature: true, parentPID: 42, signingIdentity: "apple:ssh-keygen"))
        peer.chain.append(.init(pid: 42, processName: "Test", appName: "Test", iconURL: nil, path: "/Test.app",
                                validSignature: true, parentPID: nil, signingIdentity: "team:Test"))
        let target = SigningRequestTarget.signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data()))
        var rule = AuthorizationRule(.init(secret: AnySecret(key), provenance: peer, target: target))
        rule.minutes = 15
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [rule], approvalTimeout: .seconds(5))
        let (approval, gate) = AsyncStream<Bool>.makeStream()
        defer { gate.finish(); handler.lock() }
        handler.challenge = { _, _, _ in
            var iterator = approval.makeAsyncIterator()
            return await iterator.next() ?? false
        }
        let blob = OpenSSHPublicKeyWriter().data(secret: key)
        let request = SSHAgent.Request.signRequest(.init(keyBlob: blob, dataToSign: .init(raw: Data([1]),
            decoded: .sshSig(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data())))))
        var started = 0
        var writes = 0
        let tasks = (0..<5).map { _ in
            let agent = Agent(storeList: list, certificateStore: .init(), authenticationHandler: handler)
            return Task { @MainActor in
                await agent.handle(request: request, provenance: peer, hosts: nil, connected: {
                    started += 1
                    return true
                }, deliver: { packet in
                    guard packet != Constants.Responses.requestFailure else { return }
                    writes += 1
                    if failure == .allWrites || (failure == .firstWrite && writes == 1) { throw SocketFailure.closed }
                })
            }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while (started < tasks.count || handler.confirmations == 0) && .now < deadline { await Task.yield() }
        try #require(started == tasks.count && handler.confirmations == 1)
        switch failure {
        case .cancelOne:
            tasks[0].cancel()
            #expect(await tasks[0].value == Constants.Responses.requestFailure)
            gate.yield(true)
        case .cancelAll: for task in tasks { task.cancel() }
        case .lock: handler.lock()
        case .firstWrite, .allWrites: gate.yield(true)
        }
        var successes = 0
        for task in tasks {
            if await task.value != Constants.Responses.requestFailure { successes += 1 }
        }
        let expected = failure == .cancelOne || failure == .firstWrite ? 4 : 0
        #expect(successes == expected)
        #expect(handler.uses == expected)
        #expect(handler.confirmations == (failure == .lock ? 0 : 1))
        if expected == 0 {
            #expect(handler.grants.isEmpty)
            #expect(writes == (failure == .allWrites ? tasks.count : 0))
            return
        }
        #expect(handler.grants[rule.scope]?.uses == expected)
        #expect(handler.reuses == expected - 1)

        // A signer rejecting the shared context after a successful use must
        // invalidate the grant. The next request needs a new approval.
        let store = try #require(list.stores.first?.base as? Stub.Store)
        let agent = Agent(storeList: list, certificateStore: .init(), authenticationHandler: handler)
        store.shouldThrow = true
        #expect(await agent.handle(request: request, provenance: peer, hosts: nil) == Constants.Responses.requestFailure)
        #expect(handler.grants.isEmpty)
        store.shouldThrow = false
        handler.challenge = { _, _, _ in true }
        #expect(await agent.handle(request: request, provenance: peer, hosts: nil) != Constants.Responses.requestFailure)
        #expect(handler.confirmations == 2)
    }

    @Test func lockBetweenSigningAndDeliveryDiscardsResult() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret])
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: handler)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        var checks = 0
        var responses = [Data]()
        _ = await agent.handle(request: request, provenance: .test, hosts: nil, connected: {
            checks += 1
            if checks == 3 { handler.lock() }
            return true
        }, deliver: { responses.append($0) })
        #expect(checks == 3)
        #expect(responses == [Constants.Responses.requestFailure])
        #expect(handler.uses == 0)
    }

    enum IdentityChange: CaseIterable, Sendable {
        case removed, duplicate, replaced
    }

    @Test(arguments: [2, 3], IdentityChange.allCases)
    func changedIdentityWithholdsSignature(check: Int, change: IdentityChange) async throws {
        let key = Constants.Secrets.ecdsa256Secret
        let list = await storeList(with: [key])
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [])
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: handler)
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        var checks = 0
        var responses = [Data]()
        _ = await agent.handle(request: request, provenance: .test, hosts: nil, connected: {
            checks += 1
            if checks == check {
                if change != .duplicate { list.stores.removeAll() }
                if change != .removed {
                    let other = Stub.Store()
                    other.secrets = [key]
                    list.add(store: other)
                }
            }
            return true
        }, deliver: { responses.append($0) })
        #expect(checks == check)
        #expect(responses == [Constants.Responses.requestFailure])
        #expect(handler.uses == 0)
    }

    @Test func signatureException() async throws {
        let list = await storeList(with: [Constants.Secrets.ecdsa256Secret, Constants.Secrets.ecdsa384Secret])
        let store = list.stores.first?.base as! Stub.Store
        store.shouldThrow = true
        let agent = Agent(storeList: list, certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let request = try SSHAgentInputParser().parse(data: Constants.Requests.requestSignature)
        let response = await agent.handle(request: request, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

    // MARK: Unsupported

    @Test func unhandledAdd() async throws {
        let agent = Agent(storeList: SecretStoreList(), certificateStore: CertificateStore(), authenticationHandler: AuthenticationHandler(settingsStore: .init(), testing: []))
        let response = await agent.handle(request: .addIdentity, provenance: .test, hosts: nil)
        #expect(response == Constants.Responses.requestFailure)
    }

}

extension AgentTests {
    @Test func retryOnlyWhenProviderConfirmsSigningNeverStarted() async throws {
        let key = Constants.Secrets.ecdsa256Secret
        let list = await storeList(with: [key])
        let store = try #require(list.stores.first?.base as? Stub.Store)
        var peer = SigningRequestProvenance(root: .init(pid: 43, processName: "ssh-keygen", appName: nil,
            iconURL: nil, path: "/usr/bin/ssh-keygen", validSignature: true, parentPID: 42, signingIdentity: "apple:ssh-keygen"))
        peer.chain.append(.init(pid: 42, processName: "Test", appName: "Test", iconURL: nil, path: "/Test.app",
                                validSignature: true, parentPID: nil, signingIdentity: "team:Test"))
        let target = SigningRequestTarget.signature(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data()))
        var rule = AuthorizationRule(.init(secret: AnySecret(key), provenance: peer, target: target))
        rule.minutes = 15
        let handler = AuthenticationHandler(settingsStore: .init(), testing: [rule])
        handler.challenge = { _, _, _ in true }
        let request = SSHAgent.Request.signRequest(.init(keyBlob: OpenSSHPublicKeyWriter().data(secret: key),
            dataToSign: .init(raw: Data([1]), decoded: .sshSig(.init(namespace: "git", hashAlgorithm: "sha512", hash: Data())))))
        let agent = Agent(storeList: list, certificateStore: .init(), authenticationHandler: handler)
        func sign() async -> Bool {
            await agent.handle(request: request, provenance: peer, hosts: nil) != Constants.Responses.requestFailure
        }
        #expect(await sign())
        let end = try #require(handler.grants[rule.scope]?.expiry)
        store.expiredBeforeSign = 1
        #expect(await sign())
        #expect(store.attempts == 3 && handler.confirmations == 2)
        #expect(handler.grants[rule.scope]?.expiry == end)
        store.expiredBeforeSign = 2
        #expect(await !sign())
        #expect(store.attempts == 5 && handler.grants.isEmpty)
        #expect(await sign())
        store.shouldThrow = true
        #expect(await !sign())
        #expect(store.attempts == 7 && handler.grants.isEmpty)
    }
}
